package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultEC
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class EcExampleRunner(
    private val cryptoVaultEC: CryptoVaultEC = CryptoVaultEC.create(),
    private val cryptoVaultECAndroidKeyStore: CryptoVaultECAndroidKeyStore =
        CryptoVaultECAndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) {
    private val plainText = "Passw0rd!"
    private val sessionInfo = "com.fadlurahmanfdev.example/ecdh/session".toByteArray()

    fun runFullFlow(): ExampleResult = scenario("EC full flow (keygen, ECIES, sign)") {
        val data = plainText.toByteArray()
        val key = cryptoVaultEC.generateKey()
        val encrypted = cryptoVaultEC.encrypt(key.publicKeyBytes, data)
        val decrypted = String(cryptoVaultEC.decrypt(key.privateKeyBytes, encrypted))
        val signature = cryptoVaultEC.sign(key.privateKeyBytes, data)
        listOf(
            ResultLine("plain text", plainText),
            ResultLine("private key", key.privateKeyBytes.base64()),
            ResultLine("public key", key.publicKeyBytes.base64()),
            ResultLine("encrypted", encrypted.base64()),
            ResultLine("decrypted", decrypted),
            ResultLine("round-trip success", (plainText == decrypted).toString()),
            ResultLine("signature", signature.base64()),
            ResultLine("signature verified", cryptoVaultEC.verify(key.publicKeyBytes, data, signature).toString()),
        )
    }

    fun runKeyExchange(): ExampleResult = scenario("ECDH key exchange (Alice & Bob, HKDF + AES-GCM)") {
        val alice = cryptoVaultEC.generateKey()
        val bob = cryptoVaultEC.generateKey()
        exchangeResult(
            bobKey = cryptoVaultEC.deriveAESKey(bob.privateKeyBytes, alice.publicKeyBytes, infoBytes = sessionInfo),
            aliceKey = cryptoVaultEC.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, infoBytes = sessionInfo),
        )
    }

    @RequiresApi(Build.VERSION_CODES.S)
    fun runKeyExchangeViaKeyStore(context: Context): ExampleResult =
        scenario("ECDH Keystore exchange (Alice & Bob, HKDF + AES-GCM)") {
            val bobAlias = "ecdh_example_bob"
            val aliceAlias = "ecdh_example_alice"
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(context))
            val bobPublicKey = cryptoVaultECAndroidKeyStore.generateKey(bobAlias, protection)
            val alicePublicKey = cryptoVaultECAndroidKeyStore.generateKey(aliceAlias, protection)
            exchangeResult(
                bobKey = cryptoVaultECAndroidKeyStore.deriveAESKey(bobAlias, alicePublicKey, infoBytes = sessionInfo),
                aliceKey = cryptoVaultECAndroidKeyStore.deriveAESKey(aliceAlias, bobPublicKey, infoBytes = sessionInfo),
            )
        }

    private fun exchangeResult(bobKey: ByteArray, aliceKey: ByteArray): List<ResultLine> {
        val encrypted = cryptoVaultAES.encrypt(bobKey, plainText.toByteArray())
        val decrypted = cryptoVaultAES.decrypt(aliceKey, encrypted.encryptedBytes, encrypted.ivBytes)
        return listOf(
            ResultLine("plain text", plainText),
            ResultLine("bob derived key", bobKey.base64()),
            ResultLine("alice derived key", aliceKey.base64()),
            ResultLine("derived keys match", bobKey.contentEquals(aliceKey).toString()),
            ResultLine("bob encrypted text", encrypted.encryptedBytes.base64()),
            ResultLine("alice decrypted text", String(decrypted)),
        )
    }
}
