package jav.matrix

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/** The server said no: [code] is Matrix's errcode ("M_FORBIDDEN"), [status] the HTTP status. */
class MatrixException(val status: Int, val code: String, message: String) : Exception(message)

val MJson = Json { ignoreUnknownKeys = true; encodeDefaults = false }

/** The client-server API over the JDK's HTTP client; waits out rate limits (429). */
class Http(val base: String, @Volatile var token: String? = null) {
    private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).followRedirects(HttpClient.Redirect.NORMAL).build()

    fun call(method: String, path: String, body: JsonElement? = null, query: Map<String, String> = emptyMap(), timeoutS: Long = 40): JsonObject {
        val q = if (query.isEmpty()) "" else "?" + query.entries.joinToString("&") { (k, v) -> enc(k) + "=" + enc(v) }
        repeat(5) { attempt ->
            val b = HttpRequest.newBuilder(URI.create(base.trimEnd('/') + path + q)).timeout(Duration.ofSeconds(timeoutS))
                .header("User-Agent", "Jav/0.1 (voice assistant)")
            token?.let { b.header("Authorization", "Bearer $it") }
            val req = when {
                body != null -> b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body.toString()))
                method == "GET" -> b.GET()
                else -> b.method(method, HttpRequest.BodyPublishers.ofString("{}")).header("Content-Type", "application/json")
            }.build()
            val r = client.send(req, HttpResponse.BodyHandlers.ofString())
            val o = runCatching { MJson.parseToJsonElement(r.body()).jsonObject }.getOrElse { JsonObject(emptyMap()) }
            if (r.statusCode() == 429 && attempt < 4) {
                Thread.sleep(((o["retry_after_ms"] as? JsonPrimitive)?.longOrNull ?: 2000L).coerceIn(200, 30_000)); return@repeat
            }
            if (r.statusCode() !in 200..299) {
                val code = (o["errcode"] as? JsonPrimitive)?.contentOrNull ?: "HTTP_${r.statusCode()}"
                throw MatrixException(r.statusCode(), code, (o["error"] as? JsonPrimitive)?.contentOrNull ?: "${r.statusCode()} from ${path.substringBefore('?')}")
            }
            return o
        }
        throw MatrixException(429, "M_LIMIT_EXCEEDED", "the server keeps rate-limiting")
    }

    fun get(path: String, query: Map<String, String> = emptyMap(), timeoutS: Long = 40) = call("GET", path, null, query, timeoutS)
    fun post(path: String, body: JsonElement) = call("POST", path, body)
    fun put(path: String, body: JsonElement, query: Map<String, String> = emptyMap()) = call("PUT", path, body, query)

    companion object {
        fun enc(s: String): String = URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")

        /** The client API address for a user's server (.well-known), else https://<server>. */
        fun discover(userId: String): String {
            val server = userId.substringAfter(':')
            return runCatching {
                val o = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("https://$server/.well-known/matrix/client")).timeout(Duration.ofSeconds(10)).build(),
                    HttpResponse.BodyHandlers.ofString()).body().let { MJson.parseToJsonElement(it).jsonObject }
                (o["m.homeserver"]?.jsonObject?.get("base_url") as? JsonPrimitive)?.contentOrNull?.trimEnd('/')
            }.getOrNull() ?: "https://$server"
        }
    }
}

internal fun JsonObject.s(k: String): String? = (this[k] as? JsonPrimitive)?.contentOrNull
internal fun JsonObject.o(k: String): JsonObject? = this[k] as? JsonObject
