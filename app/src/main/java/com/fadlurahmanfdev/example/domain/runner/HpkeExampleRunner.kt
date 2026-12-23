package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import com.fadlurahmanfdev.example.data.ExampleResult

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
        val log = DemoLog()

        // The recipient shares only the public key. A real app makes a new pair for each request and deletes the
        // private key after use: see the best practice example.
        val recipient = hpke.generateKey(HPKESuite.X25519)
        log.add("recipient key pair created, public key, 32 bytes (base64)", recipient.publicKeyBytes.base64())

        // The sender needs only the public key. Every call makes a new ephemeral key.
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X25519)
        log.add("encrypted \"$plainText\" (base64)", payload.base64())
        log.add("payload size", "${payload.size} bytes (enc 32 + cipher text + tag 16)")

        val second = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X25519)
        log.add("second payload, same input", second.base64())

        val decrypted = hpke.decrypt(recipient, payload, info, HPKESuite.X25519)
        log.add("decrypted", String(decrypted))

        log.lines
    }

    /** The challenge and the user are part of `info`, so a payload cannot be moved to another request. */
    fun runBoundToRequest(): ExampleResult = scenario("HPKE bound to a request") {
        val log = DemoLog()

        // Short on purpose: RFC 9180 recommends at most 64 bytes. Hash longer context, see the best practice.
        val request = "example/hpke/v1/login/user-42/challenge-8f3a".toByteArray()
        log.add("info (not in the payload)", String(request))

        val recipient = hpke.generateKey()
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), request)
        log.add("encrypted for this request, size", "${payload.size} bytes")

        // Another `info` does not open it: see "Failures look the same".
        val decrypted = hpke.decrypt(recipient, payload, request)
        log.add("same request", String(decrypted))

        log.lines
    }

    fun runFailures(): ExampleResult = scenario("Failures look the same") {
        val log = DemoLog()
        val recipient = hpke.generateKey()
        val otherRecipient = hpke.generateKey()
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info)
        val changed = payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

        // These four fail while opening and must look the same.
        val wrongInfo = errorOf { hpke.decrypt(recipient, payload, "other".toByteArray()) }
        log.add("wrong info", wrongInfo)

        val wrongKey = errorOf { hpke.decrypt(otherRecipient, payload, info) }
        log.add("wrong recipient key", wrongKey)

        val changedByte = errorOf { hpke.decrypt(recipient, changed, info) }
        log.add("changed byte", changedByte)

        val shortPayload = errorOf { hpke.decrypt(recipient, ByteArray(5), info) }
        log.add("short payload", shortPayload)
        log.add("same error for all", setOf(wrongInfo, wrongKey, changedByte, shortPayload).size == 1)

        // A bad public key is refused before anything is encrypted, so it has its own error.
        val wrongSize = errorOf { hpke.encrypt(ByteArray(31), plainText.toByteArray(), info) }
        log.add("public key of wrong size", wrongSize)

        val smallOrder = errorOf { hpke.encrypt(ByteArray(32), plainText.toByteArray(), info) }
        log.add("public key of small order", smallOrder)

        log.lines
    }

    fun runXWing(): ExampleResult = scenario("HPKE with X-Wing") {
        val log = DemoLog()
        if (!hpke.isSupported(HPKESuite.X_WING)) {
            log.add("not supported", "X-Wing needs Android 17, or Android 12+ with SDK extension 22.")
            return@scenario log.lines
        }

        val recipient = hpke.generateKey(HPKESuite.X_WING)
        log.add("public key size", "${recipient.publicKeyBytes.size} bytes")

        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X_WING)
        log.add("encrypted \"$plainText\", size", "${payload.size} bytes (enc 1120 + cipher text + tag 16)")

        val decrypted = hpke.decrypt(recipient, payload, info, HPKESuite.X_WING)
        log.add("decrypted", String(decrypted))

        log.lines
    }

    private fun errorOf(block: () -> Unit): String =
        runCatching(block).exceptionOrNull()?.message ?: "no error"
}
