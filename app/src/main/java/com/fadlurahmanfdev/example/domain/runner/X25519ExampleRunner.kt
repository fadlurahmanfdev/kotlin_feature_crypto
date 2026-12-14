package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

class X25519ExampleRunner(
    private val x25519: CryptoVaultX25519 = CryptoVaultX25519.create(),
    private val x25519KeyStore: CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val plainText = "Passw0rd!Sus4hB9t"
    private val sessionInfo = "com.fadlurahmanfdev.example/x25519/session".toByteArray()

    fun runKeyAgreement(): ExampleResult = scenario("X25519 agreement") {
        val alice = x25519.generateKey()
        val bob = x25519.generateKey()
        exchangeResult(
            alicePublicKey = alice.publicKeyBytes,
            bobPublicKey = bob.publicKeyBytes,
            aliceKey = x25519.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, infoBytes = sessionInfo),
            bobKey = x25519.deriveAESKey(bob.privateKeyBytes, alice.publicKeyBytes, infoBytes = sessionInfo),
        )
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreKeyAgreement(): ExampleResult = scenario("X25519 Keystore agreement") {
        val aliceAlias = "x25519_example_alice"
        val bobAlias = "x25519_example_bob"
        val alicePublicKey = x25519KeyStore.generateKey(aliceAlias)
        val bobPublicKey = x25519KeyStore.generateKey(bobAlias)
        exchangeResult(
            alicePublicKey = alicePublicKey,
            bobPublicKey = bobPublicKey,
            aliceKey = x25519KeyStore.deriveAESKey(aliceAlias, bobPublicKey, infoBytes = sessionInfo),
            bobKey = x25519KeyStore.deriveAESKey(bobAlias, alicePublicKey, infoBytes = sessionInfo),
        )
    }

    private fun exchangeResult(
        alicePublicKey: ByteArray,
        bobPublicKey: ByteArray,
        aliceKey: ByteArray,
        bobKey: ByteArray,
    ): List<ResultLine> {
        val encrypted = cryptoVaultAES.encrypt(aliceKey, plainText.toByteArray())
        val decrypted = cryptoVaultAES.decrypt(bobKey, encrypted.encryptedBytes, encrypted.ivBytes)
        return listOf(
            ResultLine("plain text", plainText),
            ResultLine("alice public key", alicePublicKey.base64()),
            ResultLine("bob public key", bobPublicKey.base64()),
            ResultLine("derived keys match", aliceKey.contentEquals(bobKey).toString()),
            ResultLine("decrypted", String(decrypted)),
        )
    }
}
