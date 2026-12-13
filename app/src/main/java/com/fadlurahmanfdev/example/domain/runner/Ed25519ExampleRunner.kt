package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class Ed25519ExampleRunner(
    private val cryptoVaultED25519: CryptoVaultED25519 = CryptoVaultED25519.create(),
    private val ed25519KeyStore: CryptoVaultED25519AndroidKeyStore =
        CryptoVaultED25519AndroidKeyStore.create(),
    private val x25519KeyStore: CryptoVaultX25519AndroidKeyStore =
        CryptoVaultX25519AndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val plainText = "Passw0rd!Sus4hB9t"

    fun runSignAndVerify(): ExampleResult = scenario("ED25519 sign and verify") {
        val data = plainText.toByteArray()
        val key = cryptoVaultED25519.generateKey()
        val signature = cryptoVaultED25519.sign(key.privateKeyBytes, data)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("private key", key.privateKeyBytes.base64()),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature", signature.base64()),
            ResultLine(
                "signature verified",
                cryptoVaultED25519.verify(key.publicKeyBytes, data, signature).toString(),
            ),
        )
    }

    fun runKeyStoreSignAndVerify(): ExampleResult = scenario("ED25519 Keystore sign and verify") {
        val alias = "ed25519_example"
        val data = plainText.toByteArray()
        val publicKey = ed25519KeyStore.generateKey(alias)
        val signature = ed25519KeyStore.sign(alias, data)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("alias", alias),
            ResultLine("public key", publicKey.base64()),
            ResultLine("signature", signature.base64()),
            ResultLine("signature verified", ed25519KeyStore.verify(alias, data, signature).toString()),
        )
    }

    fun runX25519KeyAgreement(): ExampleResult = scenario("X25519 Keystore agreement") {
        val recipientAlias = "x25519_example_recipient"
        val senderAlias = "x25519_example_sender"
        val recipientPublicKey = x25519KeyStore.generateKey(recipientAlias)
        val senderPublicKey = x25519KeyStore.generateKey(senderAlias)
        val senderKey = x25519KeyStore.deriveAESKey(senderAlias, recipientPublicKey)
        val recipientKey = x25519KeyStore.deriveAESKey(recipientAlias, senderPublicKey)
        val encrypted = cryptoVaultAES.encrypt(senderKey, plainText.toByteArray())
        val decrypted = cryptoVaultAES.decrypt(recipientKey, encrypted.encryptedBytes, encrypted.ivBytes)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("recipient public key", recipientPublicKey.base64()),
            ResultLine("sender public key", senderPublicKey.base64()),
            ResultLine("derived keys match", senderKey.contentEquals(recipientKey).toString()),
            ResultLine("decrypted", String(decrypted)),
        )
    }
}
