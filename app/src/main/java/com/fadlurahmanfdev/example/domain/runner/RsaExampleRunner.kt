package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class RsaExampleRunner(
    private val oaep: CryptoVaultRSAOAEP = CryptoVaultRSAOAEP.create(),
    private val oaepKeyStore: CryptoVaultRSAOAEPAndroidKeyStore = CryptoVaultRSAOAEPAndroidKeyStore.create(),
    private val pss: CryptoVaultRSAPSS = CryptoVaultRSAPSS.create(),
    private val pssKeyStore: CryptoVaultRSAPSSAndroidKeyStore = CryptoVaultRSAPSSAndroidKeyStore.create(),
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) {
    private val message = "Transfer 10 to account 42"
    private val aad = "com.fadlurahmanfdev.example/rsa-oaep/v1/key-1".toByteArray()
    private val context = "com.fadlurahmanfdev.example/rsa-pss/v1/transfer-8f3a".toByteArray()

    fun runEncryptDecrypt(): ExampleResult = scenario("RSA-OAEP encrypt and decrypt") {
        val key = oaep.generateKey()
        val payload = oaep.encrypt(key.publicKeyBytes, message.toByteArray(), aad)
        listOf(
            ResultLine("message", message),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("payload (version | wrapped key | AES payload)", payload.base64()),
            ResultLine("payload size", "${payload.size} bytes"),
            ResultLine("decrypted", String(oaep.decrypt(key.privateKeyBytes, payload, aad))),
        )
    }

    fun runSignVerify(): ExampleResult = scenario("RSA-PSS sign and verify") {
        val data = message.toByteArray()
        val key = pss.generateKey()
        val signature = pss.sign(key.privateKeyBytes, context, data)
        listOf(
            ResultLine("message", message),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature (${signature.size} bytes)", signature.base64()),
            ResultLine("signature verified", pss.verify(key.publicKeyBytes, context, data, signature).toString()),
            ResultLine(
                "changed data",
                pss.verify(key.publicKeyBytes, context, "Transfer 99 to account 42".toByteArray(), signature).toString(),
            ),
            ResultLine(
                "other context",
                pss.verify(key.publicKeyBytes, "other".toByteArray(), data, signature).toString(),
            ),
        )
    }

    fun runKeystoreEncryptDecrypt(appContext: Context): ExampleResult =
        scenario("RSA-OAEP decrypt with an Android Keystore key") {
            val alias = "example_rsa_oaep"
            if (oaepKeyStore.isKeyExist(alias)) oaepKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = oaepKeyStore.generateKey(alias, RSAKeyOptions(protection = protection))
            val info = oaepKeyStore.getKeyInfo(alias)
            val payload = oaep.encrypt(publicKey, message.toByteArray(), aad)
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("key size", "${info.keySize} bits"),
                ResultLine("protection level", info.protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("encrypted by software vault", payload.base64()),
                ResultLine("decrypted by Keystore key", String(oaepKeyStore.decrypt(alias, payload, aad))),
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
            val signature = pssKeyStore.sign(alias, context, data)
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("key size", "${info.keySize} bits"),
                ResultLine("protection level", info.protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("signature (${signature.size} bytes)", signature.base64()),
                ResultLine("verified by Keystore key", pssKeyStore.verify(alias, context, data, signature).toString()),
                ResultLine("verified by software vault", pss.verify(publicKey, context, data, signature).toString()),
            )
        }
}
