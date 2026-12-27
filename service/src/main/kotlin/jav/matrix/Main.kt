package jav.matrix

import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import jav.dcm.DcmConfigFile
import jav.dcm.DcmEngine
import jav.dcm.LogLevel
import jav.dcm.debugui.DcmDebugScreen
import jav.link.TlsIdentity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import java.time.LocalTime
import kotlin.system.exitProcess

private const val USAGE = """
Jav Matrix: the owner's Matrix chats (end-to-end encrypted ones too), for every brain.
It links to the proxy (CAP) like a device and offers the "message" capability: view accounts and chats, read a chat,
mark all as read; send (off until switched on in matrix.conf's [levels], and always confirmed on the owner's screen by
Jav first). Each account needs its recovery key: Jav reads room keys from the account's key backup.

  --dir <folder>          where matrix.conf (+ its TLS identity), matrix-accounts.conf (the accounts, hand-edited) and
                          data_matrix/ (Jav's device per account) live (default: the current folder)
  --proxy <url>           the proxy to dial, e.g. https://proxy.example (default on first start: https://127.0.0.1:7720)
  --listen <port>         also wait for the proxy to connect here (default 0 = off)
  --name <name>           name on the proxy (default "matrix")
  --check                 sign in to every account, check its recovery key and list its chats, then exit
  --pairing               print the block for the proxy's cap.conf and exit
  --update                install the latest GitHub release over this one, then exit
  --version               print the version and exit
"""
private const val DEBUG_USAGE = """
  --debug-ui              open the realtime debug window
  --render-png <file>     after 3 s, render the debug UI offscreen to a PNG and exit
"""

fun main(args: Array<String>) {
    val opts = parseArgs(args)
    val release = System.getProperty("jav.release") == "true"
    if ("help" in opts) { println(USAGE.trimIndent() + if (release) "" else "\n" + DEBUG_USAGE.trimIndent()); return }
    val version = System.getProperty("jav.version") ?: "dev"
    if ("version" in opts) { println(version); return }
    if ("update" in opts) {
        try { jav.link.SelfUpdate.run("Codrax/Jav-Matrix", version) } catch (e: Exception) { println("Update failed: ${e.message}"); exitProcess(1) }
        return
    }
    if (release && ("debug-ui" in opts || "render-png" in opts)) { println("This is a release build: no debug window."); exitProcess(2) }

    val dir = File(opts["dir"] ?: ".").canonicalFile.also { it.mkdirs() }
    lateinit var engine: DcmEngine
    val accounts = Accounts(File(dir, "matrix-accounts.conf"), File(dir, "data_matrix")) { msg ->
        if (runCatching { engine.log(LogLevel.INFO, msg) }.isFailure) println(msg)
    }
    if ("check" in opts) { check(accounts); return }
    accounts.reload()
    accounts.problems.forEach { println("matrix-accounts.conf: $it") }

    val confFile = File(dir, "matrix.conf")
    var (config, created) = DcmConfigFile.load(confFile, opts["name"] ?: "matrix")
    if (created) config = config.copy(proxyHost = "127.0.0.1", proxyPort = 7720, listenPort = 0)
    opts["name"]?.let { config = config.copy(name = it) }
    opts["listen"]?.toIntOrNull()?.let { config = config.copy(listenPort = it) }
    opts["proxy"]?.let { p -> config = try { config.withProxyUrl(p) } catch (e: IllegalArgumentException) { println(e.message); exitProcess(2) } }

    val caps = listOf(MatrixCapability(accounts))
    // Rewritten when an action isn't in the file yet (owner: every action listed, commented with its default), keeping the values set.
    val listed = confFile.takeIf { it.isFile }?.readText().orEmpty()
    val missing = caps.any { c -> c.actions.keys.any { "${c.id}.$it=" !in listed } }
    if (created || missing || listOf("name", "listen", "proxy").any { it in opts }) DcmConfigFile.save(confFile, config, caps, ask = true)
    if ("pairing" in opts) { print(config.proxyEntry()); return }
    val identity = TlsIdentity.loadOrCreate(File(dir, "matrix-tls.p12"), "jav-matrix ${config.uuid}")
    engine = DcmEngine(config, identity, "matrix", caps, saveConfig = { DcmConfigFile.save(confFile, it, caps, ask = true) })
    engine.askThroughClient = true   // "ask" actions are confirmed on the owner's screen by the brain
    if (created) {
        engine.log(LogLevel.INFO, "First start: made a new identity in $confFile")
        println("\nAdd this to the proxy's device list (cap.conf), or paste it in Javy's Settings → Proxy → Manage clients:\n\n" + config.proxyEntry())
    }
    engine.log(LogLevel.INFO, "Accounts in ${accounts.file}: ${accounts.all.joinToString { it.config.id }.ifEmpty { "none yet" }}")

    CoroutineScope(Dispatchers.Default).launch {
        engine.logEvents.collect { e -> if (e.level != LogLevel.DEBUG || "verbose" in opts) println("${LocalTime.now().toString().take(12)} ${e.level.name.padEnd(5)} ${e.message}") }
    }
    engine.start()
    Runtime.getRuntime().addShutdownHook(Thread { engine.close() })

    opts["render-png"]?.let { out ->
        Thread.sleep(3_000)
        val scene = androidx.compose.ui.ImageComposeScene(760, 1000, androidx.compose.ui.unit.Density(1f)) { DcmDebugScreen(engine) }
        scene.render(0)
        File(out).writeBytes(scene.render(1_000_000_000).encodeToData(org.jetbrains.skia.EncodedImageFormat.PNG)!!.bytes)
        println("Rendered $out"); exitProcess(0)
    }
    if ("debug-ui" in opts) {
        application {
            Window(onCloseRequest = ::exitApplication, title = "Jav · matrix · debug", state = rememberWindowState(width = 760.dp, height = 960.dp)) { DcmDebugScreen(engine) }
        }
        exitProcess(0)
    } else Thread.currentThread().join()
}

/** --check: every account signs in, its recovery key is checked against the key backup, then its chats are listed. */
private fun check(accounts: Accounts) {
    accounts.reload()
    accounts.problems.forEach { println("matrix-accounts.conf: $it") }
    if (accounts.all.isEmpty()) { println("No usable accounts in ${accounts.file}"); return }
    val deadline = System.currentTimeMillis() + 90_000
    while (System.currentTimeMillis() < deadline && accounts.all.any { it.problem == "starting" || (it.state != null && !it.synced) }) Thread.sleep(500)
    for (a in accounts.all) {
        if (a.state == null) { println("${a.config.id}: FAILED: ${a.problem}"); continue }
        println("${a.config.id} (${a.userId}): ok · ${a.rooms.size} chats, ${a.rooms.values.count { it.encrypted }} encrypted")
        a.rooms.values.sortedByDescending { it.lastTs }.take(5).forEach { println("   ${a.roomName(it)}" + if (it.unread > 0) " (${it.unread} unread)" else "") }
    }
}

private fun parseArgs(args: Array<String>): Map<String, String> {
    val flags = setOf("debug-ui", "help", "update", "version", "pairing", "verbose", "check")
    val out = mutableMapOf<String, String>()
    var i = 0
    while (i < args.size) {
        val a = args[i].removePrefix("--")
        if (a in flags || a == "h") { out[if (a == "h") "help" else a] = ""; i++ } else { out[a] = args.getOrElse(i + 1) { "" }; i += 2 }
    }
    return out
}
