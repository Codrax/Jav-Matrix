package jav.matrix

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CryptoTest {
    private fun base58(b: ByteArray): String {
        val a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        var n = BigInteger(1, b); val sb = StringBuilder()
        while (n > BigInteger.ZERO) { val (q, r) = n.divideAndRemainder(BigInteger.valueOf(58)); sb.append(a[r.toInt()]); n = q }
        return sb.reverse().toString()
    }

    @Test fun recoveryKeyDecodesAndChecksParity() {
        val key = Crypto.bytes(32)
        val raw = byteArrayOf(0x8B.toByte(), 0x01) + key
        val full = raw + byteArrayOf(raw.fold(0) { a, x -> a xor (x.toInt() and 0xff) }.toByte())
        val text = base58(full).chunked(4).joinToString(" ")
        assertContentEquals(key, Crypto.recoveryKey(text))
        val typo = text.replaceFirst(text[6], if (text[6] == 'a') 'b' else 'a')
        assertFailsWith<CryptoException> { Crypto.recoveryKey(typo) }
    }

    @Test fun secretStorageRoundTrip() {
        val key = Crypto.bytes(32); val iv = Crypto.bytes(16).also { it[8] = (it[8].toInt() and 0x7f).toByte() }
        val (_, checkMac) = Crypto.ssssEncrypt(key, "", ByteArray(32), iv)
        assertTrue(Crypto.ssssKeyMatches(key, Crypto.b64(iv), Crypto.b64(checkMac)))
        assertTrue(!Crypto.ssssKeyMatches(Crypto.bytes(32), Crypto.b64(iv), Crypto.b64(checkMac)))
        val secret = Crypto.b64(Crypto.bytes(32)).toByteArray()
        val (ct, mac) = Crypto.ssssEncrypt(key, "m.megolm_backup.v1", secret, iv)
        assertContentEquals(secret, Crypto.ssssDecrypt(key, "m.megolm_backup.v1", Crypto.b64(iv), Crypto.b64(ct), Crypto.b64(mac)))
        assertFailsWith<CryptoException> { Crypto.ssssDecrypt(key, "m.cross_signing.master", Crypto.b64(iv), Crypto.b64(ct), Crypto.b64(mac)) }
    }

    @Test fun backupRoundTrip() {
        val priv = Crypto.bytes(32); val pub = Crypto.x25519Public(priv)
        val s = Crypto.backupEncrypt(pub, """{"session_key":"x"}""".toByteArray())
        assertEquals("""{"session_key":"x"}""", String(Crypto.backupDecrypt(priv, s)))
        assertFailsWith<Exception> { Crypto.backupDecrypt(Crypto.bytes(32), s) }
    }

    @Test fun x25519AgreesBothWays() {
        val a = Crypto.bytes(32); val b = Crypto.bytes(32)
        assertContentEquals(Crypto.x25519(a, Crypto.x25519Public(b)), Crypto.x25519(b, Crypto.x25519Public(a)))
    }

    @Test fun ed25519SignsAndCanonicalJsonSorts() {
        val seed = Crypto.bytes(32)
        val o = Json.parseToJsonElement("""{"b":1,"a":{"z":"é","y":[1,2]},"signatures":{"x":1},"unsigned":{}}""").jsonObject
        assertEquals("""{"a":{"y":[1,2],"z":"é"},"b":1}""", String(Crypto.signable(o)))
        val sig = Crypto.sign(seed, Crypto.signable(o))
        assertTrue(Crypto.verify(Crypto.ed25519Public(seed), Crypto.signable(o), sig))
        assertTrue(!Crypto.verify(Crypto.ed25519Public(Crypto.bytes(32)), Crypto.signable(o), sig))
    }

    @Test fun megolmAdvanceToMatchesStepByStep() {
        val start = Megolm.of(Crypto.bytes(128), 0)
        for (target in listOf(1L, 255L, 256L, 257L, 0x10000L, 0x1000105L)) {
            val step = start.copy(); repeat(minOf(target, 70_000L).toInt()) { step.advance() }
            if (target > 70_000L) continue
            val jump = start.copy(); jump.advanceTo(target)
            assertEquals(step.counter, jump.counter)
            assertContentEquals(step.bytes(), jump.bytes(), "index $target")
        }
        // Jumping in two hops = one hop.
        val a = start.copy(); a.advanceTo(0x1000105L)
        val b = start.copy(); b.advanceTo(0x10000L); b.advanceTo(0x1000105L)
        assertContentEquals(a.bytes(), b.bytes())
    }

    @Test fun megolmOurMessagesReadBack() {
        val out = OutboundSession()
        val shareAt0 = out.sharingKey()
        val m0 = out.encrypt("""{"type":"m.room.message","content":{"body":"zero"},"room_id":"!r"}""")
        val m1 = out.encrypt("""{"type":"m.room.message","content":{"body":"one"},"room_id":"!r"}""")
        val shareAt2 = out.sharingKey()
        val m2 = out.encrypt("""{"type":"m.room.message","content":{"body":"two"},"room_id":"!r"}""")
        val fromStart = InboundSession.parse(out.sessionId, shareAt0)
        assertTrue("one" in fromStart.decrypt(m1).first)
        assertEquals(2L, fromStart.decrypt(m2).second)
        val export = InboundSession.parse(out.sessionId, out.exportKey())
        assertTrue("zero" in export.decrypt(m0).first)
        val late = InboundSession.parse(out.sessionId, shareAt2)
        assertTrue("two" in late.decrypt(m2).first)
        assertFailsWith<CryptoException> { late.decrypt(m1) }   // keys from message 2 on can't read message 1
        // A tampered message fails its signature.
        val bad = Crypto.unb64(m1).also { it[5] = (it[5] + 1).toByte() }
        assertFailsWith<CryptoException> { fromStart.decrypt(Crypto.b64(bad)) }
    }

    /** Bob's side of an Olm pre-key message (what Element does), written out here to check ours. */
    @Test fun olmPreKeyMessageDecryptsOnTheOtherSide() {
        val aliceId = Crypto.bytes(32)
        val bobId = Crypto.bytes(32); val bobOtk = Crypto.bytes(32)
        val body = Olm.preKeyMessage(aliceId, Crypto.x25519Public(bobId), Crypto.x25519Public(bobOtk), """{"type":"m.room_key"}""")
        val b = Crypto.unb64(body)
        assertEquals(3, b[0].toInt())
        val outer = Crypto.fields(b, 1, b.size)
        assertContentEquals(Crypto.x25519Public(bobOtk), outer[0x0A] as ByteArray)
        assertContentEquals(Crypto.x25519Public(aliceId), outer[0x1A] as ByteArray)
        val base = outer[0x12] as ByteArray
        val msg = outer[0x22] as ByteArray
        // Bob: S = ECDH(E_B, I_A) ‖ ECDH(I_B, E_A) ‖ ECDH(E_B, E_A)
        val secret = Crypto.x25519(bobOtk, Crypto.x25519Public(aliceId)) + Crypto.x25519(bobId, base) + Crypto.x25519(bobOtk, base)
        val chain = Crypto.hkdf(secret, ByteArray(0), "OLM_ROOT".toByteArray(), 64).copyOfRange(32, 64)
        val k = Crypto.hkdf(Crypto.hmac(chain, byteArrayOf(1)), ByteArray(0), "OLM_KEYS".toByteArray(), 80)
        val inner = Crypto.fields(msg, 1, msg.size - 8)
        assertEquals(0L, inner[0x10])
        assertContentEquals(Crypto.hmac(k.copyOfRange(32, 64), msg.copyOfRange(0, msg.size - 8)).copyOf(8), msg.copyOfRange(msg.size - 8, msg.size))
        val plain = Crypto.aesCbc(false, k.copyOfRange(0, 32), k.copyOfRange(64, 80), inner[0x22] as ByteArray)
        assertEquals("""{"type":"m.room_key"}""", String(plain))
    }

    @Test fun hkdfMatchesRfc5869Case1() {
        fun h(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val okm = Crypto.hkdf(h("0b".repeat(22)), h("000102030405060708090a0b0c"), h("f0f1f2f3f4f5f6f7f8f9"), 42)
        assertContentEquals(h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), okm)
    }
}
