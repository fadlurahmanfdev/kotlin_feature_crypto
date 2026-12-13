package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSA
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAAndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class RsaExampleRunner(
    private val cryptoVaultRSA: CryptoVaultRSA = CryptoVaultRSA.create(),
    private val cryptoVaultRSAAndroidKeyStore: CryptoVaultRSAAndroidKeyStore =
        CryptoVaultRSAAndroidKeyStore.create(),
) {
    private val plainText = "Passw0rd!"
    private val keystoreAlias = "example_rsa"

    fun runSimpleKeyEncryptDecryptSignVerify(): ExampleResult = scenario("RSA with software key pair") {
        val data = plainText.toByteArray()
        val key = cryptoVaultRSA.generateKey()
        val encrypted = cryptoVaultRSA.encrypt(key.publicKeyBytes, data)
        val decrypted = String(cryptoVaultRSA.decrypt(key.privateKeyBytes, encrypted))
        val signature = cryptoVaultRSA.sign(key.privateKeyBytes, data)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("private key", key.privateKeyBytes.base64()),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("encrypted text", encrypted.base64()),
            ResultLine("decrypted text", decrypted),
            ResultLine("signature", signature.base64()),
            ResultLine("signature verified", cryptoVaultRSA.verify(key.publicKeyBytes, data, signature).toString()),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
        )
    }

    fun runKeystoreEncryptDecrypt(): ExampleResult = scenario("RSA encrypt/decrypt via Android Keystore") {
        cryptoVaultRSAAndroidKeyStore.generateKey(keystoreAlias)
        val encrypted = cryptoVaultRSAAndroidKeyStore.encrypt(keystoreAlias, plainText.toByteArray())
        val decrypted = String(cryptoVaultRSAAndroidKeyStore.decrypt(keystoreAlias, encrypted))
        listOf(
            ResultLine("keystore alias", keystoreAlias),
            ResultLine("plain text", plainText),
            ResultLine("encrypted text", encrypted.base64()),
            ResultLine("decrypted text", decrypted),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
        )
    }

    fun runKeystoreSignVerify(): ExampleResult = scenario("RSA sign/verify via Android Keystore") {
        val data = plainText.toByteArray()
        if (!cryptoVaultRSAAndroidKeyStore.isKeyExist(keystoreAlias)) {
            cryptoVaultRSAAndroidKeyStore.generateKey(keystoreAlias)
        }
        val signature = cryptoVaultRSAAndroidKeyStore.sign(keystoreAlias, data)
        listOf(
            ResultLine("keystore alias", keystoreAlias),
            ResultLine("plain text", plainText),
            ResultLine("signature", signature.base64()),
            ResultLine(
                "signature verified",
                cryptoVaultRSAAndroidKeyStore.verify(keystoreAlias, data, signature).toString(),
            ),
        )
    }
}
