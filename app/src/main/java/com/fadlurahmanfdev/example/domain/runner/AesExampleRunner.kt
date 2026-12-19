package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.ExampleContract

class AesExampleRunner(
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val cryptoVaultAESAndroidKeyStore: CryptoVaultAESAndroidKeyStore =
        CryptoVaultAESAndroidKeyStore.create(),
) {
    private val plainText = "Passw0rd!"

    // Says what the message is for. Both sides must use the same bytes.
    private val aad = ExampleContract.aad("com.fadlurahmanfdev.example/v1/aes-demo", "note-1")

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
        val nonceEnd = VERSION_BYTES + NONCE_BYTES
        val tagStart = payload.size - TAG_BYTES
        listOf(
            ResultLine("payload length", "${payload.size} bytes = $VERSION_BYTES + $NONCE_BYTES + " +
                "${tagStart - nonceEnd} + $TAG_BYTES"),
            ResultLine("version", payload[0].toString()),
            ResultLine("nonce (12 bytes)", payload.copyOfRange(VERSION_BYTES, nonceEnd).base64()),
            ResultLine("cipher text", payload.copyOfRange(nonceEnd, tagStart).base64()),
            ResultLine("tag (16 bytes)", payload.copyOfRange(tagStart, payload.size).base64()),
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
        const val VERSION_BYTES = 1
        const val NONCE_BYTES = 12
        const val TAG_BYTES = 16
    }
}
