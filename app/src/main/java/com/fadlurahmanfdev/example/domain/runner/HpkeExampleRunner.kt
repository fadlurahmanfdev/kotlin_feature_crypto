package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hpke.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class HpkeExampleRunner(
    private val hpke: CryptoVaultHPKE = CryptoVaultHPKE.create(),
) {
    private val plainText = "Passw0rd!Sus4hB9t"
    private val messageInfo = "com.fadlurahmanfdev.example/hpke/message".toByteArray()

    fun runX25519(): ExampleResult = encryptToRecipient("HPKE with X25519", HPKESuite.X25519)

    fun runXWing(): ExampleResult = encryptToRecipient("HPKE with X-Wing", HPKESuite.X_WING)

    private fun encryptToRecipient(title: String, suite: HPKESuite): ExampleResult = scenario(title) {
        // Recipient: creates the key pair and shares only the public key. A real app must store the
        // private key encrypted, for example with CryptoVaultAESAndroidKeyStore.
        val recipient = hpke.generateKey(suite)

        // Sender: needs only the recipient's public key.
        val payload = hpke.encrypt(recipient.publicKeyBytes, plainText.toByteArray(), messageInfo, suite)

        // Recipient: opens the payload.
        val decrypted = hpke.decrypt(recipient, payload, messageInfo, suite)

        listOf(
            ResultLine("plain text", plainText),
            ResultLine("public key size", "${recipient.publicKeyBytes.size} bytes"),
            ResultLine("payload size", "${payload.size} bytes"),
            ResultLine("payload", payload.base64()),
            ResultLine("decrypted", String(decrypted)),
        )
    }
}
