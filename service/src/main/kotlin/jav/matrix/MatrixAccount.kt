package jav.matrix

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/** One account from matrix-accounts.conf. */
data class AccountConfig(val id: String, val user: String, val password: String, val recoveryKey: String, val homeserver: String = "")

/** What Jav keeps for an account (data_matrix/<id>.json, private): its device and that device's keys. */
@Serializable
data class DeviceState(val userId: String, val homeserver: String, val deviceId: String, val accessToken: String,
                       val curvePriv: String, val edSeed: String)

/** A chat as the room list shows it. */
data class Room(val id: String, var name: String = "", var alias: String = "", var encrypted: Boolean = false, var lastTs: Long = 0,
                var lastEventId: String = "", var unread: Int = 0, var heroes: List<String> = emptyList(), var direct: Boolean = false,
                var members: Int = 0, var rotationMs: Long = 7 * 86_400_000L, var rotationMsgs: Int = 100)

/**
 * One Matrix account (owner: "uses the Matrix login account; it needs a decrypt key to decrypt messages, else we won't
 * accept the login and no account reset"): logs in with the password as a new device "Jav", opens secret storage with
 * the recovery key and checks it opens the key backup; if it doesn't, the device is logged out again and the account
 * refused. Nothing is ever reset (no new backup, no new cross-signing). With the self-signing key from secret storage
 * Jav's device signs itself, so other clients see it as verified.
 * Room keys come from the key backup (the owner's other clients back up every key they get); Jav's own room keys go
 * to the room's devices by Olm and into the backup.
 */
class MatrixAccount(val config: AccountConfig, private val dir: File, private val log: (String) -> Unit) {
    @Volatile var problem: String? = "starting"; internal set
    @Volatile var state: DeviceState? = null; internal set
    val rooms = ConcurrentHashMap<String, Room>()
    private val names = ConcurrentHashMap<String, String>()   // user id → display name
    private val inbound = ConcurrentHashMap<String, InboundSession?>()
    private val outbound = ConcurrentHashMap<String, OutboundSession>()
    private var backupPriv: ByteArray? = null
    private var backupPub: ByteArray? = null
    private var backupVersion: String? = null
    @Volatile private var since: String? = null
    private lateinit var http: Http
    private val stateFile get() = File(dir, "${config.id}.json")
    val userId get() = state?.userId ?: config.user

    /** Login (or the saved device), the recovery key check, device keys. Throws with the reason it can't be used. */
    fun open() {
        val saved = runCatching { MJson.decodeFromString(DeviceState.serializer(), stateFile.readText()) }.getOrNull()
            ?.takeIf { it.userId.equals(config.user, true) }
        val base = config.homeserver.ifBlank { saved?.homeserver ?: Http.discover(config.user) }.trimEnd('/')
        http = Http(base)
        var st = saved
        if (st != null) {
            http.token = st.accessToken
            if (runCatching { http.get("/_matrix/client/v3/account/whoami") }.isFailure) { st = null; http.token = null }
        }
        val fresh = st == null
        if (st == null) {
            val r = try {
                http.post("/_matrix/client/v3/login", buildJsonObject {
                    put("type", "m.login.password")
                    putJsonObject("identifier") { put("type", "m.id.user"); put("user", config.user) }
                    put("password", config.password); put("initial_device_display_name", "Jav")
                })
            } catch (e: MatrixException) { throw IllegalStateException("login refused: ${e.message}") }
            st = DeviceState(r.s("user_id") ?: config.user, base, r.s("device_id")!!, r.s("access_token")!!, Crypto.b64(Crypto.bytes(32)), Crypto.b64(Crypto.bytes(32)))
            http.token = st.accessToken
        }
        state = st
        // The recovery key must open the backup, or the account isn't used (and a new login is undone).
        try { unlock() } catch (e: Exception) {
            if (fresh) runCatching { http.post("/_matrix/client/v3/logout", JsonObject(emptyMap())) }
            state = null
            throw IllegalStateException(e.message ?: "the recovery key doesn't work")
        }
        log("${config.id}: recovery key ok, the key backup is open")
        dir.mkdirs()
        stateFile.writeText(MJson.encodeToString(DeviceState.serializer(), st))
        runCatching { java.nio.file.Files.setPosixFilePermissions(stateFile.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")) }
        if (fresh) { uploadDeviceKeys(); runCatching { crossSign() }.onFailure { log("${config.id}: couldn't verify Jav's device: ${it.message}") } }
        runCatching { loadDirect() }
        problem = null
        log("${config.id}: signed in as ${st.userId} (device ${st.deviceId})" + if (fresh) ", new device" else "")
    }

    private fun accountData(type: String): JsonObject? = runCatching {
        http.get("/_matrix/client/v3/user/${Http.enc(userId0())}/account_data/${Http.enc(type)}")
    }.getOrNull()
    private fun userId0() = state?.userId ?: config.user

    private var ssssKey: ByteArray? = null

    /** Secret storage key from the recovery key (or phrase), then the backup's private key, checked against the backup. */
    private fun unlock() {
        val keyId = accountData("m.secret_storage.default_key")?.s("key") ?: throw IllegalStateException("this account has no secret storage: set up Secure Backup in Element first")
        val desc = accountData("m.secret_storage.key.$keyId") ?: throw IllegalStateException("secret storage key $keyId is missing")
        val text = config.recoveryKey.trim()
        val key = runCatching { Crypto.recoveryKey(text) }.getOrElse { e ->
            val pp = desc.o("passphrase") ?: throw IllegalStateException("not a recovery key: ${e.message}")
            Crypto.passphraseKey(text, pp.s("salt").orEmpty(), (pp["iterations"] as? JsonPrimitive)?.intOrNull ?: 500_000, (pp["bits"] as? JsonPrimitive)?.intOrNull ?: 256)
        }
        val iv = desc.s("iv"); val mac = desc.s("mac")
        if (iv != null && mac != null && !Crypto.ssssKeyMatches(key, iv, mac)) throw IllegalStateException("the recovery key is wrong for this account")
        ssssKey = key
        val backup = secret("m.megolm_backup.v1") ?: throw IllegalStateException("the key backup's key isn't in secret storage")
        val priv = Crypto.unb64(String(backup).trim())
        val v = try { http.get("/_matrix/client/v3/room_keys/version") } catch (e: MatrixException) { throw IllegalStateException("this account has no key backup: turn it on in Element first") }
        if (v.s("algorithm") != "m.megolm_backup.v1.curve25519-aes-sha2") throw IllegalStateException("unknown key backup kind ${v.s("algorithm")}")
        val pub = Crypto.unb64(v.o("auth_data")?.s("public_key") ?: "")
        if (!Crypto.x25519Public(priv).contentEquals(pub)) throw IllegalStateException("the recovery key doesn't open the current key backup")
        backupPriv = priv; backupPub = pub; backupVersion = v.s("version")
    }

    private fun secret(name: String): ByteArray? {
        val enc = accountData(name)?.o("encrypted") ?: return null
        val (kid, e) = enc.entries.firstOrNull()?.let { it.key to it.value.jsonObject } ?: return null
        val k = ssssKey ?: return null
        @Suppress("UNUSED_VARIABLE") val unusedKid = kid
        return Crypto.ssssDecrypt(k, name, e.s("iv")!!, e.s("ciphertext")!!, e.s("mac")!!)
    }

    private val curvePriv get() = Crypto.unb64(state!!.curvePriv)
    private val curvePub get() = Crypto.b64(Crypto.x25519Public(curvePriv))
    private val edSeed get() = Crypto.unb64(state!!.edSeed)
    private val edPub get() = Crypto.b64(Crypto.ed25519Public(edSeed))

    private fun deviceKeys(): JsonObject {
        val st = state!!
        val unsigned = buildJsonObject {
            put("user_id", st.userId); put("device_id", st.deviceId)
            put("algorithms", JsonArray(listOf(JsonPrimitive("m.olm.v1.curve25519-aes-sha2"), JsonPrimitive("m.megolm.v1.aes-sha2"))))
            putJsonObject("keys") { put("curve25519:${st.deviceId}", curvePub); put("ed25519:${st.deviceId}", edPub) }
        }
        val sig = Crypto.b64(Crypto.sign(edSeed, Crypto.signable(unsigned)))
        return JsonObject(unsigned + ("signatures" to buildJsonObject { putJsonObject(st.userId) { put("ed25519:${st.deviceId}", sig) } }))
    }

    private fun uploadDeviceKeys() { http.post("/_matrix/client/v3/keys/upload", buildJsonObject { put("device_keys", deviceKeys()) }) }

    /** Signs Jav's device with the account's self-signing key (from secret storage): verified for every other client. */
    private fun crossSign() {
        val seed = secret("m.cross_signing.self_signing")?.let { Crypto.unb64(String(it).trim()) } ?: return
        val pub = Crypto.b64(Crypto.ed25519Public(seed))
        val keys = JsonObject(deviceKeys() - "signatures")
        val sig = Crypto.b64(Crypto.sign(seed, Crypto.signable(keys)))
        val st = state!!
        http.post("/_matrix/client/v3/keys/signatures/upload", buildJsonObject {
            putJsonObject(st.userId) { put(st.deviceId, JsonObject(keys + ("signatures" to buildJsonObject { putJsonObject(st.userId) { put("ed25519:$pub", sig) } }))) }
        })
        log("${config.id}: Jav's device is verified (signed with the account's self-signing key)")
    }

    private fun loadDirect() {
        val d = accountData("m.direct") ?: return
        for ((user, list) in d) (list as? JsonArray)?.forEach { r -> (r as? JsonPrimitive)?.contentOrNull?.let { id ->
            rooms.getOrPut(id) { Room(id) }.apply { direct = true; if (heroes.isEmpty()) heroes = listOf(user) }
        } }
    }

    // --- sync: the room list (names, last message time, unread counts) ---

    private val filter = """{"room":{"timeline":{"limit":1},"state":{"lazy_load_members":true,"types":["m.room.name","m.room.canonical_alias","m.room.encryption","m.room.member"]},"ephemeral":{"not_types":["*"]},"account_data":{"not_types":["*"]}},"presence":{"not_types":["*"]},"account_data":{"types":["m.direct"]}}"""

    /** A new message from someone else (after the first sync): for the notifications. */
    @Volatile var onNew: ((Room, JsonObject) -> Unit)? = null

    /** One /sync; [waitMs] = how long the server may wait for news. */
    fun sync(waitMs: Long) {
        val wasSynced = since != null
        val q = mutableMapOf("filter" to filter, "timeout" to waitMs.toString())
        since?.let { q["since"] = it } ?: run { q["full_state"] = "true" }
        val r = http.get("/_matrix/client/v3/sync", q, timeoutS = waitMs / 1000 + 30)
        r.o("rooms")?.o("join")?.forEach { (id, v) ->
            val o = v.jsonObject
            val room = rooms.getOrPut(id) { Room(id) }
            (o.o("unread_notifications")?.get("notification_count") as? JsonPrimitive)?.intOrNull?.let { room.unread = it }
            o.o("summary")?.let { s ->
                (s["m.heroes"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotEmpty() }?.let { room.heroes = it }
                (s["m.joined_member_count"] as? JsonPrimitive)?.intOrNull?.let { room.members = it }
            }
            val events = (o.o("state")?.get("events") as? JsonArray).orEmpty() + (o.o("timeline")?.get("events") as? JsonArray).orEmpty()
            for (e in events) {
                val ev = e as? JsonObject ?: continue
                val c = ev.o("content") ?: JsonObject(emptyMap())
                when (ev.s("type")) {
                    "m.room.name" -> room.name = c.s("name").orEmpty()
                    "m.room.canonical_alias" -> room.alias = c.s("alias").orEmpty()
                    "m.room.encryption" -> { room.encrypted = true
                        (c["rotation_period_ms"] as? JsonPrimitive)?.longOrNull?.let { room.rotationMs = it }
                        (c["rotation_period_msgs"] as? JsonPrimitive)?.intOrNull?.let { room.rotationMsgs = it } }
                    "m.room.member" -> ev.s("state_key")?.let { u -> c.s("displayname")?.let { names[u] = it } }
                }
            }
            (o.o("timeline")?.get("events") as? JsonArray)?.lastOrNull()?.jsonObject?.let { last ->
                (last["origin_server_ts"] as? JsonPrimitive)?.longOrNull?.let { if (it >= room.lastTs) { room.lastTs = it; room.lastEventId = last.s("event_id").orEmpty() } }
            }
            if (wasSynced) (o.o("timeline")?.get("events") as? JsonArray)?.forEach { e ->
                val ev = e as? JsonObject ?: return@forEach
                if (ev.s("type") in setOf("m.room.message", "m.room.encrypted") && ev.s("sender") != userId) runCatching { onNew?.invoke(room, ev) }
            }
        }
        r.o("rooms")?.o("leave")?.keys?.forEach { rooms.remove(it) }
        (r.o("account_data")?.get("events") as? JsonArray)?.forEach { e ->
            if ((e as? JsonObject)?.s("type") == "m.direct") e.o("content")?.forEach { (user, list) ->
                (list as? JsonArray)?.forEach { rid -> rooms[(rid as JsonPrimitive).content]?.apply { direct = true; if (heroes.isEmpty()) heroes = listOf(user) } }
            }
        }
        since = r.s("next_batch")
    }

    val synced get() = since != null

    fun displayName(user: String): String = names[user] ?: runCatching {
        http.get("/_matrix/client/v3/profile/${Http.enc(user)}/displayname").s("displayname")
    }.getOrNull()?.also { names[user] = it } ?: user.removePrefix("@").substringBefore(':')

    /** What a chat is called: its name, its alias, else the people in it. */
    fun roomName(r: Room): String = r.name.ifBlank { r.alias.ifBlank {
        r.heroes.filter { it != userId }.take(3).joinToString(", ") { displayName(it) }.ifBlank { "Empty chat" } } }

    // --- reading ---

    /** The room key for a session: memory, else the backup. Null = not there (yet). */
    private fun session(roomId: String, sessionId: String): InboundSession? {
        inbound["$roomId|$sessionId"]?.let { return it }
        outbound[roomId]?.takeIf { it.sessionId == sessionId }?.let { o -> return InboundSession.parse(sessionId, o.exportKey()).also { inbound["$roomId|$sessionId"] = it } }
        val v = backupVersion ?: return null
        val s = runCatching { http.get("/_matrix/client/v3/room_keys/keys/${Http.enc(roomId)}/${Http.enc(sessionId)}", mapOf("version" to v)) }.getOrNull()
        val data = s?.o("session_data") ?: return null
        val plain = runCatching {
            MJson.parseToJsonElement(String(Crypto.backupDecrypt(backupPriv!!, Crypto.Sealed(data.s("ephemeral")!!, data.s("ciphertext")!!, data.s("mac")!!)))).jsonObject
        }.getOrNull() ?: return null
        val sess = runCatching { InboundSession.parse(sessionId, plain.s("session_key")!!) }.getOrNull()
        if (sess != null) inbound["$roomId|$sessionId"] = sess
        return sess
    }

    /** An event as (type, content): decrypted when it's encrypted and the key is there; else a note. */
    fun open(roomId: String, ev: JsonObject): Pair<String, JsonObject> {
        if (ev.s("type") != "m.room.encrypted") return (ev.s("type") ?: "") to (ev.o("content") ?: JsonObject(emptyMap()))
        val c = ev.o("content") ?: return "m.room.encrypted" to JsonObject(emptyMap())
        if (c.s("algorithm") != "m.megolm.v1.aes-sha2") return "m.undecryptable" to JsonObject(emptyMap())
        val s = session(roomId, c.s("session_id").orEmpty()) ?: return "m.undecryptable" to buildJsonObject { put("why", "no key in the backup yet") }
        return try {
            val p = MJson.parseToJsonElement(s.decrypt(c.s("ciphertext").orEmpty()).first).jsonObject
            (p.s("type") ?: "") to (p.o("content") ?: JsonObject(emptyMap()))
        } catch (e: CryptoException) { "m.undecryptable" to buildJsonObject { put("why", e.message ?: "") } }
    }

    /**
     * A message's file (m.file / m.image / m.video / m.audio content): downloaded from the media repository (authenticated
     * media first, the old unauthenticated path for servers before Matrix 1.11) and, in an encrypted room, decrypted with the
     * key in the message (`file`: AES-256-CTR, the SHA-256 checked).
     */
    fun media(c: JsonObject, max: Int): ByteArray {
        val file = c.o("file")
        val url = (file?.s("url") ?: c.s("url")) ?: throw MatrixException(404, "M_NOT_FOUND", "the message has no file")
        val (server, id) = url.removePrefix("mxc://").split('/', limit = 2).takeIf { url.startsWith("mxc://") && it.size == 2 }
            ?: throw MatrixException(400, "M_INVALID", "not a Matrix file address: $url")
        val tail = "${Http.enc(server)}/${Http.enc(id)}"
        val data = try { http.bytes("/_matrix/client/v1/media/download/$tail", max) }
            catch (e: MatrixException) { if (e.status == 404 || e.status == 400 || e.code == "M_UNRECOGNIZED") http.bytes("/_matrix/media/v3/download/$tail", max) else throw e }
        return if (file == null) data else decryptFile(file, data)
    }

    companion object {
        /** An encrypted attachment (`file` of the message: JWK key, iv, sha256 of the ciphertext) → the plain file. */
        fun decryptFile(file: JsonObject, data: ByteArray): ByteArray {
            val key = file.o("key")?.s("k")?.let(Crypto::unb64) ?: throw MatrixException(400, "M_INVALID", "the file's key is missing")
            val iv = file.s("iv")?.let(Crypto::unb64) ?: throw MatrixException(400, "M_INVALID", "the file's iv is missing")
            file.o("hashes")?.s("sha256")?.let { want ->
                if (!Crypto.sha256(data).contentEquals(Crypto.unb64(want))) throw MatrixException(400, "M_INVALID", "the file doesn't match its hash (damaged or changed)")
            }
            return Crypto.aesCtr(key, iv, data)
        }
    }

    /** The latest [limit] events of a room, oldest first. */
    fun messages(roomId: String, limit: Int): List<JsonObject> {
        val r = http.get("/_matrix/client/v3/rooms/${Http.enc(roomId)}/messages", mapOf("dir" to "b", "limit" to limit.toString(),
            "filter" to """{"lazy_load_members":true}"""))
        (r["state"] as? JsonArray)?.forEach { e -> (e as? JsonObject)?.takeIf { it.s("type") == "m.room.member" }?.let { m ->
            m.s("state_key")?.let { u -> m.o("content")?.s("displayname")?.let { names[u] = it } } } }
        return (r["chunk"] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }.reversed()
    }

    fun markRead(r: Room) {
        if (r.lastEventId.isEmpty()) return
        http.post("/_matrix/client/v3/rooms/${Http.enc(r.id)}/read_markers", buildJsonObject { put("m.fully_read", r.lastEventId); put("m.read", r.lastEventId) })
        r.unread = 0
    }

    // --- sending ---

    fun send(r: Room, text: String): String {
        val content = buildJsonObject { put("msgtype", "m.text"); put("body", text) }
        val txn = "jav" + System.currentTimeMillis() + Crypto.b64(Crypto.bytes(6))
        val res = if (!r.encrypted) http.put("/_matrix/client/v3/rooms/${Http.enc(r.id)}/send/m.room.message/${Http.enc(txn)}", content)
        else {
            var out = outbound[r.id]
            if (out == null || out.messages >= r.rotationMsgs || System.currentTimeMillis() - out.createdAt > r.rotationMs) {
                out = OutboundSession(); outbound[r.id] = out
                runCatching { backup(r.id, out) }.onFailure { log("${config.id}: room key not backed up: ${it.message}") }
            }
            share(r.id, out)
            val plain = buildJsonObject { put("type", "m.room.message"); put("content", content); put("room_id", r.id) }
            http.put("/_matrix/client/v3/rooms/${Http.enc(r.id)}/send/m.room.encrypted/${Http.enc(txn)}", buildJsonObject {
                put("algorithm", "m.megolm.v1.aes-sha2"); put("sender_key", curvePub); put("ciphertext", out.encrypt(plain.toString()))
                put("session_id", out.sessionId); put("device_id", state!!.deviceId)
            })
        }
        return res.s("event_id").orEmpty()
    }

    /** Removes an event for everyone (a redaction): the owner's own messages (owner: "delete messages", off by default). */
    fun redact(r: Room, eventId: String, reason: String = "") {
        val txn = "jav" + System.currentTimeMillis() + Crypto.b64(Crypto.bytes(6))
        http.put("/_matrix/client/v3/rooms/${Http.enc(r.id)}/redact/${Http.enc(eventId)}/${Http.enc(txn)}",
            buildJsonObject { if (reason.isNotBlank()) put("reason", reason) })
    }

    /** Our room key into the backup, so the owner's other clients (and Jav after a restart) can read what Jav wrote. */
    private fun backup(roomId: String, out: OutboundSession) {
        val pub = backupPub ?: return; val v = backupVersion ?: return
        val plain = buildJsonObject {
            put("algorithm", "m.megolm.v1.aes-sha2"); put("sender_key", curvePub); put("session_key", out.exportKey())
            putJsonObject("sender_claimed_keys") { put("ed25519", edPub) }; put("forwarding_curve25519_key_chain", JsonArray(emptyList()))
        }
        val s = Crypto.backupEncrypt(pub, plain.toString().toByteArray())
        http.put("/_matrix/client/v3/room_keys/keys/${Http.enc(roomId)}/${Http.enc(out.sessionId)}", buildJsonObject {
            put("first_message_index", 0); put("forwarded_count", 0); put("is_verified", true)
            putJsonObject("session_data") { put("ephemeral", s.ephemeral); put("ciphertext", s.ciphertext); put("mac", s.mac) }
        }, mapOf("version" to v))
    }

    /** Hands the room key to every device in the room that doesn't have it yet (Olm, one pre-key message each). */
    private fun share(roomId: String, out: OutboundSession) {
        val st = state!!
        val members = http.get("/_matrix/client/v3/rooms/${Http.enc(roomId)}/joined_members").o("joined")?.keys.orEmpty()
        val q = http.post("/_matrix/client/v3/keys/query", buildJsonObject { putJsonObject("device_keys") { members.forEach { put(it, JsonArray(emptyList())) } } })
        data class Dev(val user: String, val id: String, val curve: String, val ed: String)
        val devices = q.o("device_keys")?.flatMap { (user, ds) -> (ds as? JsonObject)?.mapNotNull { (id, d) ->
            val o = d as? JsonObject ?: return@mapNotNull null
            if (user == st.userId && id == st.deviceId) return@mapNotNull null
            val keys = o.o("keys") ?: return@mapNotNull null
            val curve = keys.s("curve25519:$id") ?: return@mapNotNull null; val ed = keys.s("ed25519:$id") ?: return@mapNotNull null
            val sig = o.o("signatures")?.o(user)?.s("ed25519:$id") ?: return@mapNotNull null
            if (!Crypto.verify(Crypto.unb64(ed), Crypto.signable(o), Crypto.unb64(sig))) return@mapNotNull null   // a forged device
            Dev(user, id, curve, ed)
        }.orEmpty() }.orEmpty().filter { it.curve !in out.sharedWith }
        if (devices.isEmpty()) return
        val claimed = http.post("/_matrix/client/v3/keys/claim", buildJsonObject {
            putJsonObject("one_time_keys") { devices.groupBy { it.user }.forEach { (u, ds) -> putJsonObject(u) { ds.forEach { put(it.id, "signed_curve25519") } } } }
            put("timeout", 10_000)
        }).o("one_time_keys")
        val key = buildJsonObject { put("algorithm", "m.megolm.v1.aes-sha2"); put("room_id", roomId); put("session_id", out.sessionId); put("session_key", out.sharingKey()) }
        val messages = mutableMapOf<String, MutableMap<String, JsonObject>>()
        for (d in devices) {
            val otk = claimed?.o(d.user)?.o(d.id)?.entries?.firstOrNull()?.value as? JsonObject ?: continue
            val otkSig = otk.o("signatures")?.o(d.user)?.s("ed25519:${d.id}") ?: continue
            if (!Crypto.verify(Crypto.unb64(d.ed), Crypto.signable(otk), Crypto.unb64(otkSig))) continue
            val payload = buildJsonObject {
                put("type", "m.room_key"); put("content", key); put("sender", st.userId); put("sender_device", st.deviceId)
                putJsonObject("keys") { put("ed25519", edPub) }; put("recipient", d.user); putJsonObject("recipient_keys") { put("ed25519", d.ed) }
            }
            val body = Olm.preKeyMessage(curvePriv, Crypto.unb64(d.curve), Crypto.unb64(otk.s("key")!!), payload.toString())
            messages.getOrPut(d.user) { mutableMapOf() }[d.id] = buildJsonObject {
                put("algorithm", "m.olm.v1.curve25519-aes-sha2"); put("sender_key", curvePub)
                putJsonObject("ciphertext") { putJsonObject(d.curve) { put("type", 0); put("body", body) } }
            }
            out.sharedWith += d.curve
        }
        if (messages.isEmpty()) return
        http.put("/_matrix/client/v3/sendToDevice/m.room.encrypted/${Http.enc("jav" + System.nanoTime())}", buildJsonObject {
            putJsonObject("messages") { messages.forEach { (u, ds) -> putJsonObject(u) { ds.forEach { (id, c) -> put(id, c) } } } }
        })
    }
}
