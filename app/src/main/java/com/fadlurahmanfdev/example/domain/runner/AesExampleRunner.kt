package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice: see the best-practice example of this algorithm.
 */
class AesExampleRunner(
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val cryptoVaultAESAndroidKeyStore: CryptoVaultAESAndroidKeyStore =
        CryptoVaultAESAndroidKeyStore.create(),
) {
    private val plainText = "Passw0rd!"

    // Optional. Any bytes that both sides agree on. A best-practice layout is in AesBestPracticeRunner.
    private val aad = "aes-demo/note-1".toByteArray()

    fun runKeystore(): ExampleResult = scenario("AES-256-GCM via Android Keystore") {
        val alias = "example_aes_gcm"
        // generateKey refuses an alias that is taken, so a key is never replaced by mistake.
        if (cryptoVaultAESAndroidKeyStore.isKeyExist(alias)) cryptoVaultAESAndroidKeyStore.deleteKey(alias)
        cryptoVaultAESAndroidKeyStore.generateKey(alias)
        val payload = cryptoVaultAESAndroidKeyStore.encrypt(alias, plainText.toByteArray(), aad)
        val decrypted = String(cryptoVaultAESAndroidKeyStore.decrypt(alias, payload, aad))
        listOf(
            ResultLine("keystore alias", alias),
            ResultLine("plain text", plainText),
            ResultLine("payload", payload.base64()),
            ResultLine("decrypted text", decrypted),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
        )
    }

    fun runSoftware(): ExampleResult = scenario("Software AES-256-GCM") {
        val key = cryptoVaultAES.generateKey()
        val payload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        val decrypted = String(cryptoVaultAES.decrypt(key, payload, aad))
        listOf(
            ResultLine("secret key", key.base64()),
            ResultLine("plain text", plainText),
            ResultLine("payload", payload.base64()),
            ResultLine("decrypted text", decrypted),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
        )
    }

    fun runPayloadLayout(): ExampleResult = scenario("Payload layout") {
        val key = cryptoVaultAES.generateKey()
        val payload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        val tagStart = payload.size - TAG_BYTES
        listOf(
            ResultLine("payload length", "${payload.size} bytes = $NONCE_BYTES + ${tagStart - NONCE_BYTES} + $TAG_BYTES"),
            ResultLine("nonce (12 bytes)", payload.copyOfRange(0, NONCE_BYTES).base64()),
            ResultLine("cipher text", payload.copyOfRange(NONCE_BYTES, tagStart).base64()),
            ResultLine("tag (16 bytes)", payload.copyOfRange(tagStart, payload.size).base64()),
            ResultLine("version and key ID", "none: add your own in front, see the best practice example"),
            ResultLine(
                "second payload, same input",
                cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad).base64(),
            ),
        )
    }

    fun runFailures(): ExampleResult = scenario("Failures look the same") {
        val key = cryptoVaultAES.generateKey()
        val payload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        val changed = payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }
        listOf(
            ResultLine("wrong aad", failureOf { cryptoVaultAES.decrypt(key, payload, "other".toByteArray()) }),
            ResultLine("wrong key", failureOf { cryptoVaultAES.decrypt(cryptoVaultAES.generateKey(), payload, aad) }),
            ResultLine("changed byte", failureOf { cryptoVaultAES.decrypt(key, changed, aad) }),
            ResultLine("short payload", failureOf { cryptoVaultAES.decrypt(key, ByteArray(5), aad) }),
            ResultLine("empty aad", failureOf { cryptoVaultAES.decrypt(key, payload, ByteArray(0)) }),
        )
    }

    private fun failureOf(block: () -> Unit): String =
        try {
            block()
            "no error"
        } catch (e: CryptoVaultException) {
            "${e.code.name}: ${e.message}"
        }

    private companion object {
        const val NONCE_BYTES = 12
        const val TAG_BYTES = 16
    }
}
