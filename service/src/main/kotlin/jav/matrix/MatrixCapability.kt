package jav.matrix

import jav.dcm.ActionException
import jav.dcm.Capability
import jav.dcm.act
import jav.dcm.intOr
import jav.dcm.result
import jav.dcm.str
import jav.dcm.strOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlin.concurrent.thread

/**
 * matrix-accounts.conf (private: passwords and recovery keys), one [section] per account, `default =` on top.
 *   [me]
 *   user = @you:matrix.org
 *   password = …
 *   recovery_key = EsTc 9ZHg …      (Element's Security Key; a Security Phrase works too)
 *   # homeserver = https://matrix-client.matrix.org   (else found from the user id)
 */
class Accounts(val file: File, private val dataDir: File, private val log: (String) -> Unit) {
    @Volatile var all: List<MatrixAccount> = emptyList(); private set
    @Volatile var defaultId = ""; private set
    @Volatile var problems: List<String> = emptyList(); private set
    private var stamp = -1L
    /** New messages from others, every account (Main batches them into notifications). */
    @Volatile var onNew: ((MatrixAccount, Room, JsonObject) -> Unit)? = null

    init {
        if (!file.exists()) {
            file.writeText(TEMPLATE)
            runCatching { java.nio.file.Files.setPosixFilePermissions(file.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")) }
        }
        dataDir.mkdirs()
        runCatching { java.nio.file.Files.setPosixFilePermissions(dataDir.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")) }
    }

    /** Reads the file again when it changed; new or changed accounts sign in in the background. */
    @Synchronized fun reload() {
        if (file.lastModified() == stamp) return
        stamp = file.lastModified()
        val top = mutableMapOf<String, String>(); val sections = linkedMapOf<String, MutableMap<String, String>>()
        var cur: MutableMap<String, String> = top
        for (raw in file.readLines()) {
            val l = raw.trim()
            if (l.isEmpty() || l.startsWith("#")) continue
            if (l.startsWith("[") && l.endsWith("]")) { cur = sections.getOrPut(l.drop(1).dropLast(1).trim().lowercase()) { mutableMapOf() }; continue }
            val i = l.indexOf('='); if (i > 0) cur[l.substring(0, i).trim().lowercase()] = l.substring(i + 1).trim()
        }
        val bad = mutableListOf<String>()
        val configs = sections.mapNotNull { (id, m) ->
            val user = m["user"]?.takeIf { it.startsWith("@") && ':' in it } ?: run { bad += "[$id]: user must look like @you:server.org"; return@mapNotNull null }
            val pw = m["password"]?.takeIf { it.isNotEmpty() } ?: run { bad += "[$id]: no password"; return@mapNotNull null }
            // Owner: no recovery key, no account (messages couldn't be read).
            val rk = m["recovery_key"]?.takeIf { it.isNotEmpty() } ?: run { bad += "[$id]: no recovery_key: Jav can't read encrypted chats without it, so the account isn't used"; return@mapNotNull null }
            AccountConfig(id, user, pw, rk, m["homeserver"].orEmpty())
        }
        defaultId = top["default"]?.lowercase().orEmpty()
        problems = bad
        val old = all.associateBy { it.config }
        // The account list (owner: "see all the accounts"), then each one's sign-in as it goes.
        log(if (configs.isEmpty()) "No usable accounts in ${file.name}" + (if (bad.isEmpty()) ": add one" else "")
            else "Accounts (${configs.size}): " + configs.joinToString { "${it.id} ${it.user}" + if (it.id == (defaultId.ifEmpty { configs.first().id })) " (default)" else "" })
        bad.forEach { log("${file.name}: $it") }
        all = configs.map { c -> old[c] ?: MatrixAccount(c, dataDir, log).also { acc -> acc.onNew = { r, e -> onNew?.invoke(acc, r, e) }; start(acc) } }
    }

    private fun start(a: MatrixAccount) = thread(isDaemon = true, name = "matrix-${a.config.id}") {
        var wait = 5_000L
        while (a in all) {
            if (a.state == null) {
                log("${a.config.id}: signing in as ${a.config.user}…")
                try { a.open(); wait = 5_000L } catch (e: Throwable) {
                    val why = e.message ?: "can't reach ${a.config.user.substringAfter(':')} (${e.javaClass.simpleName})"
                    log("${a.config.id}: sign-in FAILED: $why" + when (e) { is IllegalStateException -> " (fix ${file.name}, then it tries again)"; is Error -> " (this install is broken: update or reinstall it)"; else -> " (trying again in ${wait / 1000} s)" })
                    if (e is Error && e !is OutOfMemoryError) { a.problem = why; return@thread }   // a broken install: no point retrying
                    a.problem = why
                    // A refused account (wrong recovery key, no backup) only tries again when the file changes.
                    if (e is IllegalStateException) return@thread
                    Thread.sleep(wait); wait = (wait * 2).coerceAtMost(300_000L); continue
                }
            }
            try {
                val first = !a.synced
                a.sync(if (a.synced) 30_000 else 0); wait = 5_000L
                if (first) log("${a.config.id}: ready · ${a.rooms.size} chats")
            }
            catch (e: MatrixException) {
                if (e.code == "M_UNKNOWN_TOKEN") { log("${a.config.id}: signed out by the server: ${e.message}"); a.state = null }
                Thread.sleep(wait); wait = (wait * 2).coerceAtMost(120_000L)
            } catch (e: Exception) { Thread.sleep(wait); wait = (wait * 2).coerceAtMost(120_000L) }
        }
    }

    val default get() = all.firstOrNull { it.config.id == defaultId } ?: all.firstOrNull()

    /** The named account ("work", the user id or a part of it); null name = [fallback]. */
    fun pick(named: String?, fallback: () -> List<MatrixAccount>): List<MatrixAccount> {
        reload()
        if (all.isEmpty()) throw ActionException("no Matrix accounts yet: add one to ${file.name}")
        val n = named?.trim()?.lowercase()?.removePrefix("my ")?.removeSuffix(" account")?.takeIf { it.isNotEmpty() } ?: return fallback()
        if (n in setOf("all", "every", "everything", "any")) return all
        return listOfNotNull(all.firstOrNull { it.config.id == n } ?: all.firstOrNull { it.config.user.equals(n, true) }
            ?: all.firstOrNull { it.config.id.contains(n) || it.config.user.lowercase().contains(n) })
            .ifEmpty { throw ActionException("no Matrix account called \"$named\" (accounts: ${all.joinToString { it.config.id }})") }
    }

    companion object {
        const val TEMPLATE = """# Jav's Matrix accounts (private: passwords and recovery keys; never share or commit this file).
# One [section] per account; its name is what you call it. Jav signs in as a new device "Jav" and needs the
# account's recovery key (Element: Settings → Security → Secure Backup) to read encrypted chats: without one, or with
# a wrong one, the account isn't used. Jav never resets the backup or the account's keys.
#
# default = me
#
# [me]
# user = @you:matrix.org
# password = your password
# recovery_key = EsTc 9ZHg …
# homeserver = https://matrix-client.matrix.org   (optional: found from the user id)
"""
    }
}

/**
 * The "message" capability (owner): viewaccounts, viewchats {search?, account?, unread?} (latest message first, every
 * account unless one is named), readchat {chat, account?}, markallasread {account?} (the default account unless one is
 * named, "all" = every one), send {chat, text, account?} (off by default; at Ask the brain shows the text on the owner's
 * screen first, at Enable it's sent at once).
 */
class MatrixCapability(private val accounts: Accounts) : Capability("message", "Matrix chats", "Read and send the owner's Matrix messages") {
    private val time = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
    private fun ts(ms: Long) = Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault()).format(time)
    private fun given(a: JsonObject, k: String) = a.strOrNull(k)?.trim()?.takeIf { it.isNotEmpty() && it.lowercase() != "none" }

    override fun unavailableReason(): String? = if (accounts.all.isEmpty()) "no accounts in ${accounts.file.name}" else null

    private fun ready(list: List<MatrixAccount>): List<MatrixAccount> {
        val ok = list.filter { it.state != null && it.synced }
        if (ok.isEmpty()) throw ActionException(list.joinToString("; ") { "${it.config.id}: ${it.problem ?: "still loading its chats"}" })
        return ok
    }

    /** Names compared the forgiving way (owner: case, spaces, symbols, accents, "&" / "and" don't matter): jav.dcm.SearchText. */
    private fun norm(s: String) = jav.dcm.SearchText.key(s)

    /** A chat by name (or a person's name for a direct chat), across [list]. */
    private fun chat(list: List<MatrixAccount>, name: String): Pair<MatrixAccount, Room> {
        val w = norm(name.removePrefix("#").substringBefore(':').ifEmpty { name })
        val all = list.flatMap { acc -> acc.rooms.values.map { acc to it } }
        val named = all.map { (acc, r) -> Triple(acc, r, norm(acc.roomName(r))) }
        val exact = named.filter { it.third == w || norm(it.second.alias.removePrefix("#").substringBefore(':')) == w }
        val pool = exact.ifEmpty { named.filter { t -> jav.dcm.SearchText.matches(t.third, name) } }
            .sortedByDescending { it.second.lastTs }
        return when {
            pool.isEmpty() -> throw ActionException("no chat called \"$name\"")
            pool.size > 1 && exact.size != 1 && pool.map { it.third }.distinct().size > 1 ->
                throw ActionException("several chats match \"$name\": ${pool.take(6).joinToString { it.first.roomName(it.second).ifEmpty { "?" } }}. Which one?")
            else -> pool.first().let { it.first to it.second }
        }
    }

    private fun text(acc: MatrixAccount, roomId: String, ev: JsonObject): String? {
        val (type, c) = acc.open(roomId, ev)
        return when (type) {
            "m.room.message" -> when (c.s("msgtype")) {
                "m.image" -> "[a picture: ${fileName(c)}]"; "m.file" -> "[a file: ${fileName(c)}]"; "m.video" -> "[a video: ${fileName(c)}]"
                "m.audio" -> "[${if (c.o("org.matrix.msc3245.voice") != null) "a voice message" else "an audio file"}: ${fileName(c)}]"
                else -> c.s("body")?.let { b -> if (c.o("m.relates_to")?.s("rel_type") == "m.replace") null else b.lines().filterNot { it.startsWith("> ") }.joinToString("\n").trim() }
            }
            "m.undecryptable" -> "[can't decrypt: ${c.s("why") ?: "unknown"}]"
            else -> null
        }
    }

    private companion object {
        /** Files handed to the brain at once (base64 in one reply), like email attachments. */
        const val MAX_BYTES = 20 shl 20
        const val MAX_COUNT = 10
    }

    /** A file message's name: `filename` (when the body is a caption), else the body. */
    private fun fileName(c: JsonObject): String = (c.s("filename") ?: c.s("body"))?.trim()?.lineSequence()?.firstOrNull()?.take(120)?.ifEmpty { null } ?: "file"

    private class Attachment(val name: String, val kind: String, val bytes: Long?, val mime: String?, val from: String, val at: String, val content: JsonObject)

    /** The files in a chat's last [window] messages, newest first. */
    private fun attachments(acc: MatrixAccount, room: Room, window: Int): List<Attachment> = acc.messages(room.id, window).mapNotNull { ev ->
        val (type, c) = acc.open(room.id, ev)
        val kind = when (c.s("msgtype")) { "m.image" -> "picture"; "m.file" -> "file"; "m.video" -> "video"; "m.audio" -> "audio"; else -> null }
        if (type != "m.room.message" || kind == null || (c.o("file") == null && c.s("url") == null)) return@mapNotNull null
        val sender = ev.s("sender").orEmpty()
        val info = c.o("info")
        Attachment(fileName(c), kind, (info?.get("size") as? JsonPrimitive)?.longOrNull, info?.s("mimetype"),
            if (sender == acc.userId) "you" else acc.displayName(sender), (ev["origin_server_ts"] as? JsonPrimitive)?.longOrNull?.let(::ts) ?: "", c)
    }.reversed()

    private fun Attachment.info() = buildMap<String, Any?> {
        put("name", name); put("kind", kind); put("from", from); put("at", at)
        mime?.let { put("type", it) }; bytes?.let { put("size", readable(it)) }
    }

    private fun readable(b: Long) = when { b >= 1 shl 30 -> "%.1f GB".format(b / 1073741824.0); b >= 1 shl 20 -> "%.1f MB".format(b / 1048576.0); b >= 1024 -> "${b / 1024} KB"; else -> "$b bytes" }

    override val actions = mapOf(
        "viewaccounts" to act { _ ->
            accounts.reload()
            result("accounts" to accounts.all.map { a -> buildMap<String, Any?> {
                put("name", a.config.id); put("user", a.userId)
                if (a == accounts.default) put("default", true)
                if (a.problem != null) put("problem", a.problem) else put("chats", a.rooms.size)
                a.rooms.values.sumOf { it.unread }.takeIf { it > 0 }?.let { put("unread", it) }
            } }, "problems" to accounts.problems.ifEmpty { null })
        },
        "viewchats" to act { a ->
            val list = ready(accounts.pick(given(a, "account")) { accounts.all })
            val q = given(a, "search")
            val unreadOnly = a.strOrNull("unread")?.trim()?.lowercase() == "true"
            val limit = a.intOr("limit", 15).coerceIn(1, 60)
            val rows = withContext(Dispatchers.IO) {
                list.flatMap { acc -> acc.rooms.values.filter { !unreadOnly || it.unread > 0 }.map { acc to it } }
                    .sortedByDescending { it.second.lastTs }
                    .let { l -> if (q == null) l else l.filter { (acc, r) -> jav.dcm.SearchText.matches(acc.roomName(r), q) } }
                    .take(limit).map { (acc, r) -> buildMap<String, Any?> {
                        put("chat", acc.roomName(r))
                        if (r.lastTs > 0) put("last", ts(r.lastTs))
                        if (r.unread > 0) put("unread", r.unread)
                        if (r.direct) put("direct", true)
                        if (list.size > 1) put("account", acc.config.id)
                    } }
            }
            result("chats" to rows, "total" to list.sumOf { it.rooms.size })
        },
        "readchat" to act { a ->
            val (acc, room) = chat(ready(accounts.pick(given(a, "account")) { accounts.all }), a.str("chat"))
            val limit = a.intOr("limit", 15).coerceIn(1, 50)
            val lines = withContext(Dispatchers.IO) {
                acc.messages(room.id, limit * 2).mapNotNull { ev ->
                    val t = text(acc, room.id, ev) ?: return@mapNotNull null
                    val sender = ev.s("sender").orEmpty()
                    mapOf("from" to if (sender == acc.userId) "you" else acc.displayName(sender),
                        "at" to ((ev["origin_server_ts"] as? JsonPrimitive)?.longOrNull?.let(::ts) ?: ""), "text" to t.take(1500))
                }.takeLast(limit)
            }
            withContext(Dispatchers.IO) { runCatching { acc.markRead(room) } }
            result("chat" to acc.roomName(room), "account" to acc.config.id, "messages" to lines)
        },
        // Owner: "can I download files from matrix?": what was sent in a chat, and the files themselves.
        "attachments" to act { a ->
            val (acc, room) = chat(ready(accounts.pick(given(a, "account")) { accounts.all }), a.str("chat"))
            val list = withContext(Dispatchers.IO) { attachments(acc, room, a.intOr("limit", 50).coerceIn(1, 200)) }
            result("chat" to acc.roomName(room), "count" to list.size, "attachments" to list.take(20).map { it.info() })
        },
        // The files (base64): the brain writes them on the device the owner is at (~/Downloads), as for email attachments.
        // name: one file's name (words of it), "all" = every file of the last messages; empty = the newest one.
        "saveattachments" to act { a ->
            val (acc, room) = chat(ready(accounts.pick(given(a, "account")) { accounts.all }), a.str("chat"))
            val want = given(a, "name")
            val files = withContext(Dispatchers.IO) {
                val all = attachments(acc, room, a.intOr("limit", 50).coerceIn(1, 200))
                if (all.isEmpty()) throw ActionException("no files in the last messages of ${acc.roomName(room)}")
                val pick = when {
                    want == null -> all.take(1)
                    want.lowercase() in setOf("all", "everything", "all of them") -> all.take(MAX_COUNT)
                    else -> all.filter { jav.dcm.SearchText.matches(it.name, want) }.ifEmpty {
                        all.filter { it.kind == want.lowercase().removeSuffix("s").replace("photo", "picture").replace("image", "picture") }.take(1) }
                        .ifEmpty { throw ActionException("no file called \"$want\" (the chat has: ${all.take(8).joinToString { it.name }})") }
                }
                var total = 0
                pick.map { f ->
                    val data = try { acc.media(f.content, MAX_BYTES - total) } catch (e: MatrixException) {
                        throw ActionException(if (e.code == "M_TOO_LARGE") "${f.name} is too large together with the others (over ${MAX_BYTES shr 20} MB): save it alone" else "couldn't get ${f.name}: ${e.message}") }
                    total += data.size
                    f.info() + ("base64" to java.util.Base64.getEncoder().encodeToString(data))
                }
            }
            result("chat" to acc.roomName(room), "files" to files)
        },
        // Owner: "the ability to delete messages … no by default" (message.delete is off in Jav-DCM's Levels.DEFAULTS; at Ask the
        // brain shows what goes). The owner's own messages only: the newest one, or the newest whose text has these words.
        "delete" to act { a ->
            val (acc, room) = chat(ready(accounts.pick(given(a, "account")) { listOfNotNull(accounts.default) + accounts.all }.distinct()), a.str("chat"))
            val words = given(a, "text")
            val (ev, t) = withContext(Dispatchers.IO) {
                acc.messages(room.id, 60).asReversed().asSequence().filter { it.s("sender") == acc.userId }
                    .mapNotNull { ev -> text(acc, room.id, ev)?.let { ev to it } }
                    .firstOrNull { (_, t) -> words == null || jav.dcm.SearchText.matches(t, words) }
            } ?: throw ActionException(if (words == null) "you haven't written anything lately in ${acc.roomName(room)}" else "none of your recent messages in ${acc.roomName(room)} has \"$words\"")
            val id = ev.s("event_id") ?: throw ActionException("that message has no id")
            withContext(Dispatchers.IO) { try { acc.redact(room, id) } catch (e: MatrixException) { throw ActionException("not deleted: ${e.message}") } }
            result("deleted" to t.take(200), "chat" to acc.roomName(room), "account" to acc.config.id)
        },
        "markallasread" to act { a ->
            val list = ready(accounts.pick(given(a, "account")) { listOfNotNull(accounts.default) })
            val done = withContext(Dispatchers.IO) { list.associate { acc ->
                val unread = acc.rooms.values.filter { it.unread > 0 }
                unread.forEach { runCatching { acc.markRead(it) } }
                acc.config.id to unread.size
            } }
            result("marked" to done)
        },
        "send" to act { a ->
            val chatName = given(a, "chat") ?: throw ActionException("which chat?")
            val text = a.str("text").trim().ifEmpty { throw ActionException("the message is empty") }
            val (acc, room) = chat(ready(accounts.pick(given(a, "account")) { listOfNotNull(accounts.default) + accounts.all }.distinct()), chatName)
            val id = withContext(Dispatchers.IO) { try { acc.send(room, text) } catch (e: MatrixException) { throw ActionException("not sent: ${e.message}") } }
            result("sent" to true, "chat" to acc.roomName(room), "account" to acc.config.id, "encrypted" to room.encrypted, "event" to id)
        },
    )
}
