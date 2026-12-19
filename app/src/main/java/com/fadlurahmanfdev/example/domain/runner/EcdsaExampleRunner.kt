package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.ecdsa.CryptoVaultECDSA
import com.fadlurahmanfdev.crypto_vault.api.ecdsa.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.ExampleContract

class EcdsaExampleRunner(
    private val cryptoVaultECDSA: CryptoVaultECDSA = CryptoVaultECDSA.create(),
    private val cryptoVaultECDSAAndroidKeyStore: CryptoVaultECDSAAndroidKeyStore =
        CryptoVaultECDSAAndroidKeyStore.create(),
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) {
    private val message = "Transfer 10 to account 42"
    private fun signedMessage(
        content: ByteArray,
        label: String = "com.fadlurahmanfdev.example/ecdsa/v1/transfer",
    ) = ExampleContract.signedMessage(label, keyId = "key-1", identifier = "account-42", content = content)

    fun runSignAndVerify(): ExampleResult = scenario("ECDSA sign and verify") {
        val data = message.toByteArray()
        val key = cryptoVaultECDSA.generateKey()
        val signature = cryptoVaultECDSA.sign(key.privateKeyBytes, signedMessage(data))
        listOf(
            ResultLine("message", message),
            ResultLine("private key", key.privateKeyBytes.base64()),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature (64 bytes, r|s)", signature.base64()),
            ResultLine(
                "signature verified",
                cryptoVaultECDSA.verify(key.publicKeyBytes, signedMessage(data), signature).toString(),
            ),
        )
    }

    fun runTamperChecks(): ExampleResult = scenario("ECDSA other label and changed data") {
        val data = message.toByteArray()
        val key = cryptoVaultECDSA.generateKey()
        val signature = cryptoVaultECDSA.sign(key.privateKeyBytes, signedMessage(data))
        val otherLabel = "com.fadlurahmanfdev.example/ecdsa/v1/login"
        val changedData = "Transfer 99 to account 42".toByteArray()
        listOf(
            ResultLine("message", message),
            ResultLine(
                "same label and data",
                cryptoVaultECDSA.verify(key.publicKeyBytes, signedMessage(data), signature).toString(),
            ),
            ResultLine(
                "other label",
                cryptoVaultECDSA.verify(key.publicKeyBytes, signedMessage(data, otherLabel), signature).toString(),
            ),
            ResultLine(
                "changed data",
                cryptoVaultECDSA.verify(key.publicKeyBytes, signedMessage(changedData), signature).toString(),
            ),
            ResultLine(
                "changed signature",
                cryptoVaultECDSA.verify(
                    key.publicKeyBytes,
                    signedMessage(data),
                    signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() },
                ).toString(),
            ),
        )
    }

    fun runKeyStoreSignAndVerify(appContext: Context): ExampleResult =
        scenario("ECDSA Keystore sign and verify") {
            val alias = "ecdsa_example"
            val data = message.toByteArray()
            if (cryptoVaultECDSAAndroidKeyStore.isKeyExist(alias)) cryptoVaultECDSAAndroidKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = cryptoVaultECDSAAndroidKeyStore.generateKey(alias, ECKeyOptions(protection = protection))
            val signature = cryptoVaultECDSAAndroidKeyStore.sign(alias, signedMessage(data))
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("protection level", cryptoVaultECDSAAndroidKeyStore.getKeyInfo(alias).protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("signature (64 bytes, r|s)", signature.base64()),
                ResultLine(
                    "verified by Keystore key",
                    cryptoVaultECDSAAndroidKeyStore.verify(alias, signedMessage(data), signature).toString(),
                ),
                ResultLine(
                    "verified by software vault",
                    cryptoVaultECDSA.verify(publicKey, signedMessage(data), signature).toString(),
                ),
            )
        }
}
