package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.ExampleContract

class RsaExampleRunner(
    private val oaep: CryptoVaultRSAOAEP = CryptoVaultRSAOAEP.create(),
    private val oaepKeyStore: CryptoVaultRSAOAEPAndroidKeyStore = CryptoVaultRSAOAEPAndroidKeyStore.create(),
    private val pss: CryptoVaultRSAPSS = CryptoVaultRSAPSS.create(),
    private val pssKeyStore: CryptoVaultRSAPSSAndroidKeyStore = CryptoVaultRSAPSSAndroidKeyStore.create(),
    private val aes: CryptoVaultAES = CryptoVaultAES.create(),
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) {
    private val message = "Transfer 10 to account 42"
    private val aad = ExampleContract.aad("com.fadlurahmanfdev.example/rsa-oaep/v1", "key-1")

    private fun signedMessage(
        content: ByteArray,
        label: String = "com.fadlurahmanfdev.example/rsa-pss/v1/transfer",
    ) = ExampleContract.signedMessage(label, keyId = "key-1", identifier = "account-42", content = content)

    /**
     * RSA wraps a small key and AES encrypts the data. How the two are packed is this app's own contract: here
     * the payload is the wrapped key (as long as the modulus) followed by the AES payload.
     */
    private fun seal(
        publicKey: ByteArray,
        plainText: ByteArray,
    ): ByteArray {
        val aesKey = aes.generateKey()
        return oaep.wrapKey(publicKey, aesKey) + aes.encrypt(aesKey, plainText, aad)
    }

    private fun open(
        unwrap: (ByteArray) -> ByteArray,
        modulusBytes: Int,
        payload: ByteArray,
    ): ByteArray {
        val aesKey = unwrap(payload.copyOfRange(0, modulusBytes))
        return aes.decrypt(aesKey, payload.copyOfRange(modulusBytes, payload.size), aad)
    }

    fun runEncryptDecrypt(): ExampleResult = scenario("RSA-OAEP wrap a key and encrypt with AES") {
        val key = oaep.generateKey()
        val payload = seal(key.publicKeyBytes, message.toByteArray())
        val decrypted = open({ oaep.unwrapKey(key.privateKeyBytes, it) }, 384, payload)
        listOf(
            ResultLine("message", message),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("payload (wrapped key | AES payload)", payload.base64()),
            ResultLine("payload size", "${payload.size} bytes"),
            ResultLine("decrypted", String(decrypted)),
        )
    }

    fun runSignVerify(): ExampleResult = scenario("RSA-PSS sign and verify") {
        val data = message.toByteArray()
        val key = pss.generateKey()
        val signature = pss.sign(key.privateKeyBytes, signedMessage(data))
        listOf(
            ResultLine("message", message),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("signature (${signature.size} bytes)", signature.base64()),
            ResultLine("signature verified", pss.verify(key.publicKeyBytes, signedMessage(data), signature).toString()),
            ResultLine(
                "changed data",
                pss.verify(key.publicKeyBytes, signedMessage("Transfer 99 to account 42".toByteArray()), signature)
                    .toString(),
            ),
            ResultLine(
                "other label",
                pss.verify(key.publicKeyBytes, signedMessage(data, "other"), signature).toString(),
            ),
        )
    }

    fun runKeystoreEncryptDecrypt(appContext: Context): ExampleResult =
        scenario("RSA-OAEP unwrap with an Android Keystore key") {
            val alias = "example_rsa_oaep"
            if (oaepKeyStore.isKeyExist(alias)) oaepKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(appContext))
            val publicKey = oaepKeyStore.generateKey(alias, RSAKeyOptions(protection = protection))
            val info = oaepKeyStore.getKeyInfo(alias)
            val payload = seal(publicKey, message.toByteArray())
            val decrypted = open({ oaepKeyStore.unwrapKey(alias, it) }, info.keySize / 8, payload)
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("key size", "${info.keySize} bits"),
                ResultLine("protection level", info.protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("encrypted by software vault", payload.base64()),
                ResultLine("decrypted with the Keystore key", String(decrypted)),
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
            val signature = pssKeyStore.sign(alias, signedMessage(data))
            listOf(
                ResultLine("message", message),
                ResultLine("alias", alias),
                ResultLine("key size", "${info.keySize} bits"),
                ResultLine("protection level", info.protectionLevel.name),
                ResultLine("public key", publicKey.base64()),
                ResultLine("signature (${signature.size} bytes)", signature.base64()),
                ResultLine("verified by Keystore key", pssKeyStore.verify(alias, signedMessage(data), signature).toString()),
                ResultLine("verified by software vault", pss.verify(publicKey, signedMessage(data), signature).toString()),
            )
        }
}
