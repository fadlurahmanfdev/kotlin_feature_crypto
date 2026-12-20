package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hpke.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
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

    fun runX25519(): ExampleResult = scenario("HPKE with X25519") {
        val info = "com.fadlurahmanfdev.example/hpke/v1/message".toByteArray()
        // Recipient: creates the key pair and shares only the public key. A real app must store the
        // private key encrypted, for example with CryptoVaultAESAndroidKeyStore.
        val recipient = hpke.generateKey(HPKESuite.X25519)

        // Sender: needs only the recipient's public key.
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X25519)

        // Recipient: opens the payload.
        val decrypted = hpke.decrypt(recipient, payload, info, HPKESuite.X25519)

        listOf(
            ResultLine("plain text", plainText),
            ResultLine("public key (32 bytes)", recipient.publicKeyBytes.base64()),
            ResultLine("payload size", "${payload.size} bytes (enc 32 + cipher text + tag 16)"),
            ResultLine("payload", payload.base64()),
            ResultLine("decrypted", String(decrypted)),
        )
    }

    /** The challenge and the user are part of `info`, so a payload cannot be moved to another request. */
    fun runBoundToRequest(): ExampleResult = scenario("HPKE bound to a request") {
        val recipient = hpke.generateKey()
        val request = "com.fadlurahmanfdev.example/hpke/v1/login/user-42/challenge-8f3a".toByteArray()
        val otherRequest = "com.fadlurahmanfdev.example/hpke/v1/login/user-42/challenge-9b1c".toByteArray()
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), request)

        listOf(
            ResultLine("same request", String(hpke.decrypt(recipient, payload, request))),
            ResultLine("other request", openOrCode { hpke.decrypt(recipient, payload, otherRequest) }),
            ResultLine(
                "changed payload",
                openOrCode {
                    hpke.decrypt(recipient, payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }, request)
                },
            ),
            ResultLine(
                "other recipient",
                openOrCode { hpke.decrypt(hpke.generateKey(), payload, request) },
            ),
        )
    }

    fun runXWing(): ExampleResult = scenario("HPKE with X-Wing") {
        if (!hpke.isSupported(HPKESuite.X_WING)) {
            return@scenario listOf(
                ResultLine("not supported", "X-Wing needs Android 17, or Android 12+ with SDK extension 22."),
            )
        }
        val info = "com.fadlurahmanfdev.example/hpke/v1/message".toByteArray()
        val recipient = hpke.generateKey(HPKESuite.X_WING)
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), info, HPKESuite.X_WING)
        val decrypted = hpke.decrypt(recipient, payload, info, HPKESuite.X_WING)

        listOf(
            ResultLine("plain text", plainText),
            ResultLine("public key size", "${recipient.publicKeyBytes.size} bytes"),
            ResultLine("payload size", "${payload.size} bytes (enc 1120 + cipher text + tag 16)"),
            ResultLine("decrypted", String(decrypted)),
        )
    }

    private fun openOrCode(open: () -> ByteArray): String =
        try {
            String(open())
        } catch (e: CryptoVaultException) {
            "rejected: ${e.code.name}"
        }
}
