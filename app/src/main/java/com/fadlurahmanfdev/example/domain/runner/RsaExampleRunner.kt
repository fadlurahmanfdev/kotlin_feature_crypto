package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.example.data.ExampleResult

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice: see the best-practice example of this algorithm, which also shows how RSA-OAEP
 * and AES work together.
 */
class RsaExampleRunner(
    private val oaep: CryptoVaultRSAOAEP = CryptoVaultRSAOAEP.create(),
    private val oaepKeyStore: CryptoVaultRSAOAEPAndroidKeyStore = CryptoVaultRSAOAEPAndroidKeyStore.create(),
    private val pss: CryptoVaultRSAPSS = CryptoVaultRSAPSS.create(),
    private val pssKeyStore: CryptoVaultRSAPSSAndroidKeyStore = CryptoVaultRSAPSSAndroidKeyStore.create(),
    private val keyManager: CryptoVaultKeyStoreManager = CryptoVaultKeyStoreManager.create(),
) {
    private val message = "Transfer 10 to account 42"

    fun runEncryptDecrypt(): ExampleResult = scenario("RSA-OAEP encrypt and decrypt") {
        val log = DemoLog()

        val key = oaep.generateKey()
        log.add("key pair created, public key (base64)", key.publicKeyBytes.base64())

        val encrypted = oaep.encrypt(key.publicKeyBytes, message.toByteArray())
        log.add("encrypted \"$message\", ${encrypted.size} bytes = modulus size (base64)", encrypted.base64())

        val second = oaep.encrypt(key.publicKeyBytes, message.toByteArray())
        log.add("second encrypted, same input", second.base64())

        val decrypted = oaep.decrypt(key.privateKeyBytes, encrypted)
        log.add("decrypted", String(decrypted))

        log.lines
    }

    fun runLimitsAndFailures(): ExampleResult = scenario("RSA-OAEP limits and failures") {
        val log = DemoLog()
        // 2048-bit keys are quicker to make. OAEP encrypts at most the modulus size minus 66 bytes: 190 bytes.
        val key = oaep.generateKey(2048)
        val otherKey = oaep.generateKey(2048)
        val encrypted = oaep.encrypt(key.publicKeyBytes, message.toByteArray())
        val changed = encrypted.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }
        log.add("most that fits", "190 bytes = 256 (modulus) - 66")

        // These three fail while decrypting and must look the same.
        val wrongKey = errorOf { oaep.decrypt(otherKey.privateKeyBytes, encrypted) }
        log.add("wrong key", wrongKey)

        val changedByte = errorOf { oaep.decrypt(key.privateKeyBytes, changed) }
        log.add("changed byte", changedByte)

        val shortInput = errorOf { oaep.decrypt(key.privateKeyBytes, ByteArray(5)) }
        log.add("short input", shortInput)
        log.add("same error for all", wrongKey == changedByte && changedByte == shortInput)

        log.add("191 bytes to encrypt", errorOf { oaep.encrypt(key.publicKeyBytes, ByteArray(191)) })

        log.lines
    }

    fun runSignVerify(): ExampleResult = scenario("RSA-PSS sign and verify") {
        val log = DemoLog()
        val data = message.toByteArray()

        val key = pss.generateKey()
        log.add("key pair created, public key (base64)", key.publicKeyBytes.base64())

        val signature = pss.sign(key.privateKeyBytes, data)
        log.add("signed \"$message\", ${signature.size} bytes (base64)", signature.base64())

        val verified = pss.verify(key.publicKeyBytes, data, signature)
        log.add("signature verified", verified)

        val changedData = "Transfer 99 to account 42".toByteArray()
        log.add("changed data", pss.verify(key.publicKeyBytes, changedData, signature))

        log.lines
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    fun runKeystoreEncryptDecrypt(appContext: Context): ExampleResult =
        scenario("RSA-OAEP decrypt with an Android Keystore key") {
            val log = DemoLog()
            val alias = "example_rsa_oaep"
            if (oaepKeyStore.isKeyExist(alias)) oaepKeyStore.deleteKey(alias)

            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = oaepKeyStore.generateKey(alias, RSAKeyOptions(protection = protection))
            val info = oaepKeyStore.getKeyInfo(alias)
            log.add("key created in Keystore, alias", alias)
            log.add("key size", "${info.keySize} bits")
            log.add("protection level", info.protectionLevel.name)
            log.add("public key (base64)", publicKey.base64())

            val encrypted = oaep.encrypt(publicKey, message.toByteArray())
            log.add("software vault encrypted \"$message\" (base64)", encrypted.base64())

            val decrypted = oaepKeyStore.decrypt(alias, encrypted)
            log.add("decrypted with the Keystore key", String(decrypted))

            // The key stays in Keystore. Call deleteKey(alias) when you no longer need it.
            log.lines
        }

    fun runKeystoreSignVerify(appContext: Context): ExampleResult =
        scenario("RSA-PSS sign with an Android Keystore key") {
            val log = DemoLog()
            val alias = "example_rsa_pss"
            val data = message.toByteArray()
            if (pssKeyStore.isKeyExist(alias)) pssKeyStore.deleteKey(alias)

            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = pssKeyStore.generateKey(alias, RSAKeyOptions(protection = protection))
            val info = pssKeyStore.getKeyInfo(alias)
            log.add("key created in Keystore, alias", alias)
            log.add("key size", "${info.keySize} bits")
            log.add("protection level", info.protectionLevel.name)
            log.add("public key (base64)", publicKey.base64())

            val signature = pssKeyStore.sign(alias, data)
            log.add("signed \"$message\", ${signature.size} bytes (base64)", signature.base64())

            log.add("verified by Keystore key", pssKeyStore.verify(alias, data, signature))
            log.add("verified by software vault", pss.verify(publicKey, data, signature))

            // The key stays in Keystore. Call deleteKey(alias) when you no longer need it.
            log.lines
        }

    private fun errorOf(block: () -> Unit): String =
        runCatching(block).exceptionOrNull()?.message ?: "no error"
}
