package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.withEphemeralKey

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice. For a contract around key agreement, read the ECDH best-practice example: it
 * uses P-256, and the same steps apply to X25519 with 32-byte public keys in `info`.
 */
class X25519ExampleRunner(
    private val x25519: CryptoVaultX25519 = CryptoVaultX25519.create(),
    private val x25519KeyStore: CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val plainText = "Passw0rd!"
    private val messageAad = "message-1".toByteArray()

    /** Both parties pass the same bytes, or they derive different keys. */
    private val info = "x25519-demo/first-to-second".toByteArray()

    fun runKeyAgreement(): ExampleResult = scenario("X25519 agreement") {
        val alice = x25519.generateKey()
        val bob = x25519.generateKey()
        exchangeResult(
            aliceKey = x25519.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, info),
            bobKey = x25519.deriveAESKey(bob.privateKeyBytes, alice.publicKeyBytes, info),
        )
    }

    /** An app that stored only the private key gets the public key back. */
    fun runDerivePublicKey(): ExampleResult = scenario("X25519 public key from the private key") {
        val pair = x25519.generateKey()
        val derived = x25519.derivePublicKey(pair.privateKeyBytes)
        listOf(
            ResultLine("public key from generateKey", pair.publicKeyBytes.base64()),
            ResultLine("public key from derivePublicKey", derived.base64()),
            ResultLine("same key", pair.publicKeyBytes.contentEquals(derived).toString()),
        )
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreKeyAgreement(): ExampleResult = scenario("X25519 Keystore agreement") {
        val alias = "x25519_example"
        if (x25519KeyStore.isKeyExist(alias)) x25519KeyStore.deleteKey(alias)
        val devicePublicKey = x25519KeyStore.generateKey(alias)
        val peer = x25519.generateKey()
        val peerKey = x25519.deriveAESKey(peer.privateKeyBytes, devicePublicKey, info)
        val deviceKey = x25519KeyStore.deriveAESKey(alias, peer.publicKeyBytes, info)
        listOf(
            ResultLine("protection level", x25519KeyStore.getKeyInfo(alias).protectionLevel.name),
        ) + exchangeResult(aliceKey = peerKey, bobKey = deviceKey)
    }

    /**
     * Best practice: the sample contract deletes the Keystore key when the block ends, also when it fails. The
     * library only makes the key (`generateKey`) and deletes it (`deleteKey`).
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runEphemeralKeyStoreKey(): ExampleResult = scenario("Best practice: X25519 one-time Keystore key") {
        val peer = x25519.generateKey()
        var usedAlias = ""
        val deviceKey =
            withEphemeralKey(
                generate = { x25519KeyStore.generateKey(it) },
                delete = x25519KeyStore::deleteKey,
            ) { alias, publicKey ->
                usedAlias = alias
                val peerKey = x25519.deriveAESKey(peer.privateKeyBytes, publicKey, info)
                val key = x25519KeyStore.deriveAESKey(alias, peer.publicKeyBytes, info)
                check(peerKey.contentEquals(key)) { "The two keys must match" }
                key
            }
        listOf(
            ResultLine("derived key", deviceKey.base64()),
            ResultLine("key still in Keystore", x25519KeyStore.isKeyExist(usedAlias).toString()),
        )
    }

    private fun exchangeResult(
        aliceKey: ByteArray,
        bobKey: ByteArray,
    ): List<ResultLine> {
        val encrypted = cryptoVaultAES.encrypt(aliceKey, plainText.toByteArray(), messageAad)
        val decrypted = cryptoVaultAES.decrypt(bobKey, encrypted, messageAad)
        return listOf(
            ResultLine("plain text", plainText),
            ResultLine("first derived key", aliceKey.base64()),
            ResultLine("second derived key", bobKey.base64()),
            ResultLine("derived keys match", aliceKey.contentEquals(bobKey).toString()),
            ResultLine("first encrypted payload", encrypted.base64()),
            ResultLine("second decrypted text", String(decrypted)),
        )
    }
}
