package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import android.util.Log
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSA
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult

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
        val log = DemoLog()
        val data = message.toByteArray()

        val key = cryptoVaultECDSA.generateKey()
        log.add("private key (base64)", key.privateKeyBytes.base64())
        log.add("public key (base64)", key.publicKeyBytes.base64())

        val signature = cryptoVaultECDSA.sign(key.privateKeyBytes, data)
        log.add("signed \"$message\", 64 bytes r|s (base64)", signature.base64())

        val verified = cryptoVaultECDSA.verify(key.publicKeyBytes, data, signature)
        log.add("signature verified", verified)

        log.lines
    }

    fun runTamperChecks(): ExampleResult = scenario("ECDSA changed data") {
        val log = DemoLog()
        val data = message.toByteArray()
        val key = cryptoVaultECDSA.generateKey()
        val signature = cryptoVaultECDSA.sign(key.privateKeyBytes, data)
        log.add("signed", message)

        val sameData = cryptoVaultECDSA.verify(key.publicKeyBytes, data, signature)
        log.add("same data", sameData)

        val changedData = "Transfer 99 to account 42".toByteArray()
        val changedDataVerified = cryptoVaultECDSA.verify(key.publicKeyBytes, changedData, signature)
        log.add("changed data", changedDataVerified)

        val changedSignature = signature.copyOf()
        changedSignature[0] = (changedSignature[0].toInt() xor 1).toByte()
        val changedSignatureVerified = cryptoVaultECDSA.verify(key.publicKeyBytes, data, changedSignature)
        log.add("changed signature", changedSignatureVerified)

        log.lines
    }

    fun runKeyStoreSignAndVerify(appContext: Context): ExampleResult =
        scenario("ECDSA Keystore sign and verify") {
            val log = DemoLog()
            val alias = "ecdsa_example"
            val data = message.toByteArray()
            if (cryptoVaultECDSAAndroidKeyStore.isKeyExist(alias)) cryptoVaultECDSAAndroidKeyStore.deleteKey(alias)

            val strongBox = keyManager.isStrongBoxSupported(appContext)
            log.add("StrongBox supported", strongBox)

            val options = ECKeyOptions(protection = KeyProtection(strongBoxBacked = strongBox))
            val publicKey = cryptoVaultECDSAAndroidKeyStore.generateKey(alias, options)
            try {
                log.add("key created in Keystore, alias", alias)

                val keyInfo = cryptoVaultECDSAAndroidKeyStore.getKeyInfo(alias)
                Log.d(TAG, "StrongBox supported: $strongBox, key info: $keyInfo")
                log.add("protection level", keyInfo.protectionLevel.name)
                log.add("public key (base64)", publicKey.base64())

                val signature = cryptoVaultECDSAAndroidKeyStore.sign(alias, data)
                log.add("signed \"$message\", 64 bytes r|s (base64)", signature.base64())

                val byKeyStore = cryptoVaultECDSAAndroidKeyStore.verify(alias, data, signature)
                log.add("verified by Keystore key", byKeyStore)

                val bySoftware = cryptoVaultECDSA.verify(publicKey, data, signature)
                log.add("verified by software vault", bySoftware)

                log.lines
            } finally {
                // Best practice for a one-time key: delete it when you are done. Keep it if you reuse it.
                cryptoVaultECDSAAndroidKeyStore.deleteKey(alias)
            }
        }

    private companion object {
        const val TAG = "EcdsaExampleRunner"
    }
}
