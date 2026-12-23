package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSA
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice: see the best-practice example of this algorithm.
 */
class EcdsaExampleRunner(
    private val cryptoVaultECDSA: CryptoVaultECDSA = CryptoVaultECDSA.create(),
    private val cryptoVaultECDSAAndroidKeyStore: CryptoVaultECDSAAndroidKeyStore =
        CryptoVaultECDSAAndroidKeyStore.create(),
    private val keyManager: CryptoVaultKeyStoreManager = CryptoVaultKeyStoreManager.create(),
) {
    private val message = "Transfer 10 to account 42"
    fun runSignAndVerify(): ExampleResult = scenario("ECDSA sign and verify") {
        val data = message.toByteArray()
        val key = cryptoVaultECDSA.generateKey()
        val signature = cryptoVaultECDSA.sign(key.privateKeyBytes, data)
        listOf(
            ResultLine("message", message),
            ResultLine("private key", key.privateKeyBytes.base64()),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature (64 bytes, r|s)", signature.base64()),
            ResultLine(
                "signature verified",
                cryptoVaultECDSA.verify(key.publicKeyBytes, data, signature).toString(),
            ),
        )
    }

    fun runTamperChecks(): ExampleResult = scenario("ECDSA changed data") {
        val data = message.toByteArray()
        val key = cryptoVaultECDSA.generateKey()
        val signature = cryptoVaultECDSA.sign(key.privateKeyBytes, data)
        val changedData = "Transfer 99 to account 42".toByteArray()
        listOf(
            ResultLine("message", message),
            ResultLine(
                "same data",
                cryptoVaultECDSA.verify(key.publicKeyBytes, data, signature).toString(),
            ),
            ResultLine(
                "changed data",
                cryptoVaultECDSA.verify(key.publicKeyBytes, changedData, signature).toString(),
            ),
            ResultLine(
                "changed signature",
                cryptoVaultECDSA.verify(
                    key.publicKeyBytes,
                    data,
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
            val signature = cryptoVaultECDSAAndroidKeyStore.sign(alias, data)
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("protection level", cryptoVaultECDSAAndroidKeyStore.getKeyInfo(alias).protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("signature (64 bytes, r|s)", signature.base64()),
                ResultLine(
                    "verified by Keystore key",
                    cryptoVaultECDSAAndroidKeyStore.verify(alias, data, signature).toString(),
                ),
                ResultLine(
                    "verified by software vault",
                    cryptoVaultECDSA.verify(publicKey, data, signature).toString(),
                ),
            )
        }
}
