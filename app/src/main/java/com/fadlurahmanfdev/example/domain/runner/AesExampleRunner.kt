package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.example.data.ExampleResult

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
        val log = DemoLog()
        val alias = "example_aes_gcm"

        // generateKey refuses an alias that is taken, so a key is never replaced by mistake.
        if (cryptoVaultAESAndroidKeyStore.isKeyExist(alias)) cryptoVaultAESAndroidKeyStore.deleteKey(alias)
        cryptoVaultAESAndroidKeyStore.generateKey(alias)
        log.add("key created in Keystore, alias", alias)

        val payload = cryptoVaultAESAndroidKeyStore.encrypt(alias, plainText.toByteArray(), aad)
        log.add("encrypted \"$plainText\" (base64)", payload.base64())

        val decrypted = String(cryptoVaultAESAndroidKeyStore.decrypt(alias, payload, aad))
        log.add("decrypted", decrypted)
        log.add("decrypted == plain text", plainText == decrypted)

        // The key stays in Keystore. Call deleteKey(alias) when you no longer need it.
        log.lines
    }

    fun runSoftware(): ExampleResult = scenario("Software AES-256-GCM") {
        val log = DemoLog()

        val key = cryptoVaultAES.generateKey()
        log.add("key created in memory (base64)", key.base64())

        val payload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        log.add("encrypted \"$plainText\" (base64)", payload.base64())

        val decrypted = String(cryptoVaultAES.decrypt(key, payload, aad))
        log.add("decrypted", decrypted)
        log.add("decrypted == plain text", plainText == decrypted)

        log.lines
    }

    fun runPayloadLayout(): ExampleResult = scenario("Payload layout") {
        val log = DemoLog()
        val key = cryptoVaultAES.generateKey()

        val payload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        val tagStart = payload.size - TAG_BYTES
        log.add("payload length", "${payload.size} bytes = $NONCE_BYTES + ${tagStart - NONCE_BYTES} + $TAG_BYTES")
        log.add("nonce (12 bytes)", payload.copyOfRange(0, NONCE_BYTES).base64())
        log.add("cipher text", payload.copyOfRange(NONCE_BYTES, tagStart).base64())
        log.add("tag (16 bytes)", payload.copyOfRange(tagStart, payload.size).base64())
        log.add("version and key ID", "none: add your own in front, see the best practice example")

        // A new nonce every time, so the same input gives another payload.
        val secondPayload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        log.add("second payload, same input", secondPayload.base64())

        log.lines
    }

    fun runFailures(): ExampleResult = scenario("Failures look the same") {
        val log = DemoLog()
        val key = cryptoVaultAES.generateKey()
        val payload = cryptoVaultAES.encrypt(key, plainText.toByteArray(), aad)
        val changed = payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

        log.add("wrong aad", failureOf { cryptoVaultAES.decrypt(key, payload, "other".toByteArray()) })
        log.add("wrong key", failureOf { cryptoVaultAES.decrypt(cryptoVaultAES.generateKey(), payload, aad) })
        log.add("changed byte", failureOf { cryptoVaultAES.decrypt(key, changed, aad) })
        log.add("short payload", failureOf { cryptoVaultAES.decrypt(key, ByteArray(5), aad) })
        log.add("empty aad", failureOf { cryptoVaultAES.decrypt(key, payload, ByteArray(0)) })

        log.lines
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
