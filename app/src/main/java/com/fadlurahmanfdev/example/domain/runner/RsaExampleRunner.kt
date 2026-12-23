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
import com.fadlurahmanfdev.example.data.ResultLine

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
        val key = oaep.generateKey()
        val encrypted = oaep.encrypt(key.publicKeyBytes, message.toByteArray())
        val second = oaep.encrypt(key.publicKeyBytes, message.toByteArray())
        listOf(
            ResultLine("message", message),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("encrypted (${encrypted.size} bytes, the size of the modulus)", encrypted.base64()),
            ResultLine("second encrypted, same input", second.base64()),
            ResultLine("decrypted", String(oaep.decrypt(key.privateKeyBytes, encrypted))),
        )
    }

    fun runLimitsAndFailures(): ExampleResult = scenario("RSA-OAEP limits and failures") {
        // 2048-bit keys are quicker to make. OAEP encrypts at most the modulus size minus 66 bytes: 190 bytes.
        val key = oaep.generateKey(2048)
        val encrypted = oaep.encrypt(key.publicKeyBytes, message.toByteArray())
        val changed = encrypted.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

        // The first three fail while decrypting and must look the same.
        val rows = listOf(
            "wrong key" to runCatching { oaep.decrypt(oaep.generateKey(2048).privateKeyBytes, encrypted) },
            "changed byte" to runCatching { oaep.decrypt(key.privateKeyBytes, changed) },
            "short input" to runCatching { oaep.decrypt(key.privateKeyBytes, ByteArray(5)) },
            "191 bytes to encrypt" to runCatching { oaep.encrypt(key.publicKeyBytes, ByteArray(191)) },
        ).map { (label, result) -> ResultLine(label, result.exceptionOrNull()?.message ?: "no error") }

        listOf(ResultLine("most that fits", "190 bytes = 256 (modulus) - 66")) +
            rows.take(3) +
            ResultLine("same error for all", (rows.take(3).map { it.value }.distinct().size == 1).toString()) +
            rows.drop(3)
    }

    fun runSignVerify(): ExampleResult = scenario("RSA-PSS sign and verify") {
        val data = message.toByteArray()
        val key = pss.generateKey()
        val signature = pss.sign(key.privateKeyBytes, data)
        listOf(
            ResultLine("message", message),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature (${signature.size} bytes)", signature.base64()),
            ResultLine("signature verified", pss.verify(key.publicKeyBytes, data, signature).toString()),
            ResultLine(
                "changed data",
                pss.verify(key.publicKeyBytes, "Transfer 99 to account 42".toByteArray(), signature)
                    .toString(),
            ),
        )
    }

    @RequiresApi(Build.VERSION_CODES.VANILLA_ICE_CREAM)
    fun runKeystoreEncryptDecrypt(appContext: Context): ExampleResult =
        scenario("RSA-OAEP decrypt with an Android Keystore key") {
            val alias = "example_rsa_oaep"
            if (oaepKeyStore.isKeyExist(alias)) oaepKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = oaepKeyStore.generateKey(alias, RSAKeyOptions(protection = protection))
            val info = oaepKeyStore.getKeyInfo(alias)
            val encrypted = oaep.encrypt(publicKey, message.toByteArray())
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("key size", "${info.keySize} bits"),
                ResultLine("protection level", info.protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("encrypted by software vault", encrypted.base64()),
                ResultLine("decrypted with the Keystore key", String(oaepKeyStore.decrypt(alias, encrypted))),
            )
        }

    fun runKeystoreSignVerify(appContext: Context): ExampleResult =
        scenario("RSA-PSS sign with an Android Keystore key") {
            val alias = "example_rsa_pss"
            val data = message.toByteArray()
            if (pssKeyStore.isKeyExist(alias)) pssKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = pssKeyStore.generateKey(alias, RSAKeyOptions(protection = protection))
            val info = pssKeyStore.getKeyInfo(alias)
            val signature = pssKeyStore.sign(alias, data)
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("key size", "${info.keySize} bits"),
                ResultLine("protection level", info.protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("signature (${signature.size} bytes)", signature.base64()),
                ResultLine("verified by Keystore key", pssKeyStore.verify(alias, data, signature).toString()),
                ResultLine("verified by software vault", pss.verify(publicKey, data, signature).toString()),
            )
        }
}
