package jav.matrix

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

// Owner: "can I download files from matrix?": encrypted attachments as Element sends them (v2: AES-256-CTR, JWK key,
// the counter half of the iv zero, sha256 of the ciphertext, all unpadded base64; the key base64url).
class AttachmentTest {
    private val plain = "a PDF, more or less".repeat(50).toByteArray()
    private val key = ByteArray(32) { (it * 7 + 3).toByte() }
    private val iv = ByteArray(16).also { for (i in 0 until 8) it[i] = (0xA0 + i).toByte() }
    private val cipher = Crypto.aesCtr(key, iv, plain)

    private fun file(hash: ByteArray = Crypto.sha256(cipher)) = Json.parseToJsonElement("""{"v":"v2","url":"mxc://example.org/abc",
        "key":{"kty":"oct","alg":"A256CTR","ext":true,"key_ops":["encrypt","decrypt"],"k":"${Base64.getUrlEncoder().withoutPadding().encodeToString(key)}"},
        "iv":"${Crypto.b64(iv)}","hashes":{"sha256":"${Crypto.b64(hash)}"}}""").jsonObject

    @Test fun decrypts() = assertContentEquals(plain, MatrixAccount.decryptFile(file(), cipher))

    @Test fun refusesAChangedFile() {
        val bad = cipher.copyOf().also { it[5] = (it[5] + 1).toByte() }
        assertFailsWith<MatrixException> { MatrixAccount.decryptFile(file(), bad) }
    }
}
