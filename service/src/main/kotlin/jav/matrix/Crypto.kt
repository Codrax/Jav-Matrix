package jav.matrix

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.NamedParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class CryptoException(message: String) : Exception(message)

/**
 * Matrix end-to-end encryption on the JDK alone (owner: no installs; Java 21 has X25519, Ed25519, AES and HMAC):
 * recovery keys, secret storage (SSSS), the key backup (m.megolm_backup.v1.curve25519-aes-sha2), Megolm (room messages)
 * both ways, and Olm pre-key messages to share our room keys with other devices. Formats follow libolm / the spec.
 */
object Crypto {
    val random = SecureRandom()
    fun bytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }

    // --- base64 the Matrix way (unpadded), lenient on input ---
    fun b64(b: ByteArray): String = Base64.getEncoder().withoutPadding().encodeToString(b)
    fun unb64(s: String): ByteArray = s.trim().replace('-', '+').replace('_', '/').trimEnd('=').let { Base64.getDecoder().decode(it + "=".repeat((4 - it.length % 4) % 4)) }

    // --- primitives ---
    fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }
    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    /** HKDF-SHA-256 (RFC 5869). An empty salt is HashLen zero bytes (libolm passes none, which HMAC pads the same). */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ByteArrayOutputStream(); var t = ByteArray(0); var i = 1
        while (out.size() < length) { t = hmac(prk, t + info + byteArrayOf(i.toByte())); out.write(t); i++ }
        return out.toByteArray().copyOf(length)
    }

    fun aesCtr(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/CTR/NoPadding").run { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv)); doFinal(data) }
    fun aesCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray = try {
        Cipher.getInstance("AES/CBC/PKCS5Padding").run { init(if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv)); doFinal(data) }
    } catch (e: javax.crypto.BadPaddingException) { throw CryptoException("wrong key (bad padding)") }

    /** A fixed "random" source: the JDK's key generators read the private key from it (keys from known bytes). */
    private class Fixed(private val seed: ByteArray) : SecureRandom() {
        override fun nextBytes(b: ByteArray) { System.arraycopy(seed, 0, b, 0, minOf(b.size, seed.size)) }
    }

    private val X_PUB = hex("302a300506032b656e032100"); private val X_PRIV = hex("302e020100300506032b656e04220420")
    private val E_PUB = hex("302a300506032b6570032100"); private val E_PRIV = hex("302e020100300506032b657004220420")
    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** Curve25519: the public key of a private one (both raw 32 bytes). */
    fun x25519Public(priv: ByteArray): ByteArray =
        KeyPairGenerator.getInstance("X25519").apply { initialize(NamedParameterSpec.X25519, Fixed(priv)) }.generateKeyPair().public.encoded.takeLast(32).toByteArray()
    fun x25519(priv: ByteArray, pub: ByteArray): ByteArray {
        val kf = KeyFactory.getInstance("X25519")
        return KeyAgreement.getInstance("X25519").run {
            init(kf.generatePrivate(PKCS8EncodedKeySpec(X_PRIV + priv)))
            doPhase(kf.generatePublic(X509EncodedKeySpec(X_PUB + pub)), true)
            generateSecret()
        }
    }
    fun ed25519Public(seed: ByteArray): ByteArray =
        KeyPairGenerator.getInstance("Ed25519").apply { initialize(NamedParameterSpec.ED25519, Fixed(seed)) }.generateKeyPair().public.encoded.takeLast(32).toByteArray()
    fun sign(seed: ByteArray, data: ByteArray): ByteArray = Signature.getInstance("Ed25519").run {
        initSign(KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(E_PRIV + seed))); update(data); sign()
    }
    fun verify(pub: ByteArray, data: ByteArray, sig: ByteArray): Boolean = runCatching {
        Signature.getInstance("Ed25519").run { initVerify(KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(E_PUB + pub))); update(data); verify(sig) }
    }.getOrDefault(false)

    // --- canonical JSON (signing) ---
    fun canonical(e: JsonElement): String = when (e) {
        is JsonObject -> e.entries.sortedBy { it.key }.joinToString(",", "{", "}") { (k, v) -> JsonPrimitive(k).toString() + ":" + canonical(v) }
        is JsonArray -> e.joinToString(",", "[", "]") { canonical(it) }
        JsonNull -> "null"
        is JsonPrimitive -> e.toString()
    }
    /** The bytes a Matrix signature covers: the object without "signatures" and "unsigned". */
    fun signable(o: JsonObject) = canonical(JsonObject(o - "signatures" - "unsigned")).toByteArray()

    // --- recovery key / secret storage ---
    private const val B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    fun base58(s: String): ByteArray {
        var n = BigInteger.ZERO
        for (c in s) { val i = B58.indexOf(c); if (i < 0) throw CryptoException("not a recovery key (letter '$c')"); n = n * BigInteger.valueOf(58) + BigInteger.valueOf(i.toLong()) }
        val raw = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(s.takeWhile { it == '1' }.length) + raw
    }

    /** Element's Security Key ("EsTc 9ZHg …") → the 32-byte secret storage key. */
    fun recoveryKey(text: String): ByteArray {
        val b = base58(text.filterNot { it.isWhitespace() })
        if (b.size != 35 || b[0] != 0x8B.toByte() || b[1] != 0x01.toByte()) throw CryptoException("not a recovery key (wrong length or prefix)")
        if (b.fold(0) { acc, x -> acc xor (x.toInt() and 0xff) } != 0) throw CryptoException("the recovery key has a typo (parity check failed)")
        return b.copyOfRange(2, 34)
    }

    /** A Security Phrase → the key (PBKDF2-SHA-512 with the key's own salt and rounds). */
    fun passphraseKey(phrase: String, salt: String, iterations: Int, bits: Int = 256): ByteArray =
        javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            .generateSecret(javax.crypto.spec.PBEKeySpec(phrase.toCharArray(), salt.toByteArray(), iterations, bits)).encoded

    /** m.secret_storage.v1.aes-hmac-sha2: (ciphertext, mac) of [plain] under [key] for the secret [name]. */
    fun ssssEncrypt(key: ByteArray, name: String, plain: ByteArray, iv: ByteArray): Pair<ByteArray, ByteArray> {
        val k = hkdf(key, ByteArray(32), name.toByteArray(), 64)
        val ct = aesCtr(k.copyOfRange(0, 32), iv, plain)
        return ct to hmac(k.copyOfRange(32, 64), ct)
    }
    /** Is [key] the key described by m.secret_storage.key.<id> (its iv + mac)? */
    fun ssssKeyMatches(key: ByteArray, iv: String, mac: String): Boolean =
        ssssEncrypt(key, "", ByteArray(32), unb64(iv)).second.contentEquals(unb64(mac))
    fun ssssDecrypt(key: ByteArray, name: String, iv: String, ciphertext: String, mac: String): ByteArray {
        val k = hkdf(key, ByteArray(32), name.toByteArray(), 64)
        val ct = unb64(ciphertext)
        if (!hmac(k.copyOfRange(32, 64), ct).contentEquals(unb64(mac))) throw CryptoException("the recovery key doesn't open \"$name\"")
        return aesCtr(k.copyOfRange(0, 32), unb64(iv), ct)
    }

    // --- the key backup (curve25519 + AES-CBC + HMAC) ---
    class Sealed(val ephemeral: String, val ciphertext: String, val mac: String)

    fun backupDecrypt(priv: ByteArray, s: Sealed): ByteArray {
        val k = hkdf(x25519(priv, unb64(s.ephemeral)), ByteArray(0), ByteArray(0), 80)
        val ct = unb64(s.ciphertext)
        // libolm's MAC covers an empty string (a known bug every client keeps); accept the correct one too.
        val mac = unb64(s.mac)
        val ok = hmac(k.copyOfRange(32, 64), ByteArray(0)).copyOf(8).contentEquals(mac) || hmac(k.copyOfRange(32, 64), ct).copyOf(8).contentEquals(mac)
        if (!ok) throw CryptoException("backup MAC doesn't match")
        return aesCbc(false, k.copyOfRange(0, 32), k.copyOfRange(64, 80), ct)
    }
    fun backupEncrypt(pub: ByteArray, plain: ByteArray): Sealed {
        val eph = bytes(32)
        val k = hkdf(x25519(eph, pub), ByteArray(0), ByteArray(0), 80)
        val ct = aesCbc(true, k.copyOfRange(0, 32), k.copyOfRange(64, 80), plain)
        return Sealed(b64(x25519Public(eph)), b64(ct), b64(hmac(k.copyOfRange(32, 64), ByteArray(0)).copyOf(8)))
    }

    // --- protobuf-ish fields of Olm / Megolm messages ---
    internal fun varint(out: ByteArrayOutputStream, v: Long) { var x = v; while (x >= 0x80) { out.write(((x and 0x7f) or 0x80).toInt()); x = x ushr 7 }; out.write(x.toInt()) }
    internal fun field(out: ByteArrayOutputStream, tag: Int, b: ByteArray) { out.write(tag); varint(out, b.size.toLong()); out.write(b) }

    /** (tag → value) of a message body after its version byte; varints as Long, length-delimited as ByteArray. */
    internal fun fields(b: ByteArray, from: Int, to: Int): Map<Int, Any> {
        val m = mutableMapOf<Int, Any>(); var i = from
        fun readVarint(): Long { var r = 0L; var s = 0; while (true) { val x = b[i++].toInt() and 0xff; r = r or ((x and 0x7f).toLong() shl s); if (x < 0x80) return r; s += 7 } }
        while (i < to) {
            val tag = b[i++].toInt() and 0xff
            when (tag and 7) {
                0 -> m[tag] = readVarint()
                2 -> { val n = readVarint().toInt(); m[tag] = b.copyOfRange(i, i + n); i += n }
                else -> throw CryptoException("bad message field $tag")
            }
        }
        return m
    }
}

/**
 * A Megolm ratchet (room messages): four 32-byte parts and a counter. [advanceTo] is libolm's megolm_advance_to.
 */
class Megolm(val data: Array<ByteArray>, var counter: Long) {
    fun copy() = Megolm(Array(4) { data[it].copyOf() }, counter)

    private fun rehash(from: Int, to: Int) { data[to] = Crypto.hmac(data[from], byteArrayOf(to.toByte())) }

    fun advance() {
        var mask = 0x00FFFFFFL; var h = 0
        counter = (counter + 1) and 0xFFFFFFFFL
        while (h < 4) { if (counter and mask == 0L) break; h++; mask = mask ushr 8 }
        for (i in 3 downTo h) rehash(h, i)
    }

    fun advanceTo(target: Long) {
        for (j in 0 until 4) {
            val shift = (3 - j) * 8
            val mask = (0xFFFFFFFFL shl shift) and 0xFFFFFFFFL
            var steps = (((target ushr shift) - (counter ushr shift)) and 0xff).toInt()
            if (steps == 0) continue
            while (steps > 1) { rehash(j, j); steps-- }
            for (k in 3 downTo j) rehash(j, k)
            counter = target and mask
        }
    }

    fun bytes(): ByteArray = data[0] + data[1] + data[2] + data[3]

    /** AES key, MAC key, IV for the current index. */
    fun keys(): Triple<ByteArray, ByteArray, ByteArray> {
        val k = Crypto.hkdf(bytes(), ByteArray(0), "MEGOLM_KEYS".toByteArray(), 80)
        return Triple(k.copyOfRange(0, 32), k.copyOfRange(32, 64), k.copyOfRange(64, 80))
    }

    companion object {
        fun of(ratchet: ByteArray, counter: Long) = Megolm(Array(4) { ratchet.copyOfRange(it * 32, it * 32 + 32) }, counter)
    }
}

/** Keys for reading one Megolm session: from the backup (export format v1) or a share (v2, signed). */
class InboundSession(val sessionId: String, private val first: Megolm, val signingKey: ByteArray) {
    val firstIndex get() = first.counter

    /** Decrypts a room event's ciphertext. Returns (plaintext JSON, message index). */
    fun decrypt(ciphertext: String): Pair<String, Long> {
        val b = Crypto.unb64(ciphertext)
        if (b.isEmpty() || b[0] != 3.toByte()) throw CryptoException("unknown Megolm version")
        val bodyEnd = b.size - 64 - 8
        if (bodyEnd < 1) throw CryptoException("message too short")
        if (!Crypto.verify(signingKey, b.copyOfRange(0, b.size - 64), b.copyOfRange(b.size - 64, b.size))) throw CryptoException("bad Megolm signature")
        val f = Crypto.fields(b, 1, bodyEnd)
        val index = f[0x08] as? Long ?: throw CryptoException("no message index")
        val ct = f[0x12] as? ByteArray ?: throw CryptoException("no ciphertext")
        if (index < first.counter) throw CryptoException("the key starts at message ${first.counter}, this is $index")
        val r = first.copy(); r.advanceTo(index)
        val (aes, mac, iv) = r.keys()
        if (!Crypto.hmac(mac, b.copyOfRange(0, bodyEnd)).copyOf(8).contentEquals(b.copyOfRange(bodyEnd, bodyEnd + 8))) throw CryptoException("bad Megolm MAC")
        return String(Crypto.aesCbc(false, aes, iv, ct), Charsets.UTF_8) to index
    }

    companion object {
        /** session_key from the backup (v1 export: version, index, ratchet, key) or a share (v2: + signature). */
        fun parse(sessionId: String, sessionKey: String): InboundSession {
            val b = Crypto.unb64(sessionKey)
            val v = b.getOrNull(0)?.toInt()
            if ((v != 1 || b.size < 165) && (v != 2 || b.size < 229)) throw CryptoException("unknown session key format")
            val counter = ((b[1].toLong() and 0xff) shl 24) or ((b[2].toLong() and 0xff) shl 16) or ((b[3].toLong() and 0xff) shl 8) or (b[4].toLong() and 0xff)
            return InboundSession(sessionId, Megolm.of(b.copyOfRange(5, 133), counter), b.copyOfRange(133, 165))
        }
    }
}

/** A Megolm session of ours (sending in an encrypted room). */
class OutboundSession(val ratchet: Megolm = Megolm.of(Crypto.bytes(128), 0), private val seed: ByteArray = Crypto.bytes(32),
                      val createdAt: Long = System.currentTimeMillis()) {
    val publicKey: ByteArray = Crypto.ed25519Public(seed)
    val sessionId: String = Crypto.b64(publicKey)
    private val initial = ratchet.copy()
    /** Devices (curve25519 key) this session was shared with. */
    val sharedWith = mutableSetOf<String>()
    var messages = 0

    /** The room key for others, at the current index (v2: signed). */
    fun sharingKey(): String {
        val head = byteArrayOf(2) + int32(ratchet.counter) + ratchet.bytes() + publicKey
        return Crypto.b64(head + Crypto.sign(seed, head))
    }
    /** From the first message on (v1 export), for our own key backup. */
    fun exportKey(): String = Crypto.b64(byteArrayOf(1) + int32(initial.counter) + initial.bytes() + publicKey)

    fun encrypt(plaintext: String): String {
        val (aes, mac, iv) = ratchet.keys()
        val ct = Crypto.aesCbc(true, aes, iv, plaintext.toByteArray(Charsets.UTF_8))
        val out = ByteArrayOutputStream(); out.write(3)
        out.write(0x08); Crypto.varint(out, ratchet.counter)
        Crypto.field(out, 0x12, ct)
        val body = out.toByteArray()
        val withMac = body + Crypto.hmac(mac, body).copyOf(8)
        ratchet.advance(); messages++
        return Crypto.b64(withMac + Crypto.sign(seed, withMac))
    }

    private fun int32(v: Long) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
}

/**
 * Olm, sending side only: a fresh session per share (a pre-key message, type 0) to hand a device our room key.
 * Jav reads room keys from the backup instead of receiving Olm (owner: "it needs a decrypt key to decrypt messages").
 */
object Olm {
    /**
     * Encrypts [plaintext] for a device with identity key [theirIdentity] and one-time key [theirOneTime], from our
     * identity key [ourIdentityPriv]. Returns the pre-key message body (base64).
     */
    fun preKeyMessage(ourIdentityPriv: ByteArray, theirIdentity: ByteArray, theirOneTime: ByteArray, plaintext: String): String {
        val base = Crypto.bytes(32); val ratchetKey = Crypto.bytes(32)
        val secret = Crypto.x25519(ourIdentityPriv, theirOneTime) + Crypto.x25519(base, theirIdentity) + Crypto.x25519(base, theirOneTime)
        val d = Crypto.hkdf(secret, ByteArray(0), "OLM_ROOT".toByteArray(), 64)
        val chainKey = d.copyOfRange(32, 64)
        val messageKey = Crypto.hmac(chainKey, byteArrayOf(1))
        val k = Crypto.hkdf(messageKey, ByteArray(0), "OLM_KEYS".toByteArray(), 80)
        val ct = Crypto.aesCbc(true, k.copyOfRange(0, 32), k.copyOfRange(64, 80), plaintext.toByteArray(Charsets.UTF_8))
        val m = ByteArrayOutputStream(); m.write(3)
        Crypto.field(m, 0x0A, Crypto.x25519Public(ratchetKey))
        m.write(0x10); Crypto.varint(m, 0)
        Crypto.field(m, 0x22, ct)
        val msg = m.toByteArray().let { it + Crypto.hmac(k.copyOfRange(32, 64), it).copyOf(8) }
        val p = ByteArrayOutputStream(); p.write(3)
        Crypto.field(p, 0x0A, theirOneTime)
        Crypto.field(p, 0x12, Crypto.x25519Public(base))
        Crypto.field(p, 0x1A, Crypto.x25519Public(ourIdentityPriv))
        Crypto.field(p, 0x22, msg)
        return Crypto.b64(p.toByteArray())
    }
}
