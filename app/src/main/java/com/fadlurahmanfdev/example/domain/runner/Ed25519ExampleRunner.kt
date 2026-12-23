package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice: see the best-practice example of this algorithm.
 */
class Ed25519ExampleRunner(
    private val cryptoVaultED25519: CryptoVaultED25519 = CryptoVaultED25519.create(),
    private val ed25519KeyStore: CryptoVaultED25519AndroidKeyStore =
        CryptoVaultED25519AndroidKeyStore.create(),
) {
    private val message = "Transfer 10 to account 42"

    fun runSignAndVerify(): ExampleResult = scenario("ED25519 sign and verify") {
        val log = DemoLog()
        val data = message.toByteArray()

        val key = cryptoVaultED25519.generateKey()
        log.add("private key, 32-byte seed (base64)", key.privateKeyBytes.base64())
        log.add("public key, 32 bytes (base64)", key.publicKeyBytes.base64())

        val signature = cryptoVaultED25519.sign(key.privateKeyBytes, data)
        log.add("signed \"$message\", 64 bytes (base64)", signature.base64())

        val verified = cryptoVaultED25519.verify(key.publicKeyBytes, data, signature)
        log.add("signature verified", verified)

        log.lines
    }

    fun runTamperChecks(): ExampleResult = scenario("ED25519 changed data") {
        val log = DemoLog()
        val data = message.toByteArray()
        val key = cryptoVaultED25519.generateKey()
        val signature = cryptoVaultED25519.sign(key.privateKeyBytes, data)
        log.add("signed", message)

        val sameData = cryptoVaultED25519.verify(key.publicKeyBytes, data, signature)
        log.add("same data", sameData)

        val changedData = "Transfer 99 to account 42".toByteArray()
        val changedDataVerified = cryptoVaultED25519.verify(key.publicKeyBytes, changedData, signature)
        log.add("changed data", changedDataVerified)

        val changedSignature = signature.copyOf()
        changedSignature[0] = (changedSignature[0].toInt() xor 1).toByte()
        val changedSignatureVerified = cryptoVaultED25519.verify(key.publicKeyBytes, data, changedSignature)
        log.add("changed signature", changedSignatureVerified)

        log.lines
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreSignAndVerify(): ExampleResult = scenario("ED25519 Keystore sign and verify") {
        val log = DemoLog()
        val alias = "ed25519_example"
        val data = message.toByteArray()
        if (ed25519KeyStore.isKeyExist(alias)) ed25519KeyStore.deleteKey(alias)

        val publicKey = ed25519KeyStore.generateKey(alias)
        log.add("key created in Keystore, alias", alias)
        log.add("protection level", ed25519KeyStore.getKeyInfo(alias).protectionLevel.name)
        log.add("public key, 32 bytes (base64)", publicKey.base64())

        val signature = ed25519KeyStore.sign(alias, data)
        log.add("signed \"$message\", 64 bytes (base64)", signature.base64())

        val byKeyStore = ed25519KeyStore.verify(alias, data, signature)
        log.add("verified by Keystore key", byKeyStore)

        val bySoftware = cryptoVaultED25519.verify(publicKey, data, signature)
        log.add("verified by software vault", bySoftware)

        // The key stays in Keystore. Call deleteKey(alias) when you no longer need it.
        log.lines
    }
}
