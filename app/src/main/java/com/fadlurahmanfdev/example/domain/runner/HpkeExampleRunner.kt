package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice: see the best-practice example of this algorithm.
 */
class HpkeExampleRunner(
    private val hpke: CryptoVaultHPKE = CryptoVaultHPKE.create(),
) {
    private val plainText = "Passw0rd!Sus4hB9t"

    // Optional context. Any bytes that both sides agree on. A best-practice layout is in HpkeBestPracticeRunner.
    private val info = "com.fadlurahmanfdev.example/hpke/v1/message".toByteArray()

    fun runX25519(): ExampleResult = scenario("HPKE with X25519") {
        // The recipient shares only the public key. A real app makes a new pair for each request and deletes the
        // private key after use: see the best practice example.
        val recipient = hpke.generateKey(HPKESuite.X25519)

        // The sender needs only the public key. Every call makes a new ephemeral key.
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X25519)
        val second = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X25519)

        listOf(
            ResultLine("plain text", plainText),
            ResultLine("public key (32 bytes)", recipient.publicKeyBytes.base64()),
            ResultLine("payload size", "${payload.size} bytes (enc 32 + cipher text + tag 16)"),
            ResultLine("payload", payload.base64()),
            ResultLine("second payload, same input", second.base64()),
            ResultLine("decrypted", String(hpke.decrypt(recipient, payload, info, HPKESuite.X25519))),
        )
    }

    /** The challenge and the user are part of `info`, so a payload cannot be moved to another request. */
    fun runBoundToRequest(): ExampleResult = scenario("HPKE bound to a request") {
        // Short on purpose: RFC 9180 recommends at most 64 bytes. Hash longer context, see the best practice.
        val request = "example/hpke/v1/login/user-42/challenge-8f3a".toByteArray()
        val recipient = hpke.generateKey()
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), request)

        // Another `info` does not open it: see "Failures look the same".
        listOf(
            ResultLine("info (not in the payload)", String(request)),
            ResultLine("same request", String(hpke.decrypt(recipient, payload, request))),
        )
    }

    fun runFailures(): ExampleResult = scenario("Failures look the same") {
        val recipient = hpke.generateKey()
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info)
        val changed = payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

        // The first four fail while opening and must look the same. A bad public key is refused before anything
        // is encrypted, so it has its own error.
        val rows = listOf(
            "wrong info" to runCatching { hpke.decrypt(recipient, payload, "other".toByteArray()) },
            "wrong recipient key" to runCatching { hpke.decrypt(hpke.generateKey(), payload, info) },
            "changed byte" to runCatching { hpke.decrypt(recipient, changed, info) },
            "short payload" to runCatching { hpke.decrypt(recipient, ByteArray(5), info) },
            "public key of wrong size" to runCatching { hpke.encrypt(ByteArray(31), plainText.toByteArray(), info) },
            "public key of small order" to runCatching { hpke.encrypt(ByteArray(32), plainText.toByteArray(), info) },
        ).map { (label, result) -> ResultLine(label, result.exceptionOrNull()?.message ?: "no error") }

        rows.take(4) +
            ResultLine("same error for all", (rows.take(4).map { it.value }.distinct().size == 1).toString()) +
            rows.drop(4)
    }

    fun runXWing(): ExampleResult = scenario("HPKE with X-Wing") {
        if (!hpke.isSupported(HPKESuite.X_WING)) {
            return@scenario listOf(
                ResultLine("not supported", "X-Wing needs Android 17, or Android 12+ with SDK extension 22."),
            )
        }
        val recipient = hpke.generateKey(HPKESuite.X_WING)
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X_WING)

        listOf(
            ResultLine("plain text", plainText),
            ResultLine("public key size", "${recipient.publicKeyBytes.size} bytes"),
            ResultLine("payload size", "${payload.size} bytes (enc 1120 + cipher text + tag 16)"),
            ResultLine("decrypted", String(hpke.decrypt(recipient, payload, info, HPKESuite.X_WING))),
        )
    }
}
