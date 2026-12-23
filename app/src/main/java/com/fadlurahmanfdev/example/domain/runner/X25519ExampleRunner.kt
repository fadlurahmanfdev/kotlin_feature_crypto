package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.withEphemeralKey

/**
 * Flow only: X25519 and HKDF give both sides the same AES key, and AES-GCM encrypts with it. What `info` and `aad`
 * hold is the app's choice: see the best-practice example of this algorithm.
 */
class X25519ExampleRunner(
    private val x25519: CryptoVaultX25519 = CryptoVaultX25519.create(),
    private val x25519KeyStore: CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val message = "Transfer 10 to account 42"

    /** Both sides must pass the same bytes, or they derive different keys. */
    private val info = "x25519-demo/v1/peer-to-device".toByteArray()
    private val aad = "message-1".toByteArray()

    fun runKeyAgreement(): ExampleResult = scenario("X25519 key agreement and AES-GCM") {
        val device = x25519.generateKey()
        val peer = x25519.generateKey()
        encryptAndDecrypt(
            peerKey = x25519.deriveAESKey(peer.privateKeyBytes, device.publicKeyBytes, info),
            deviceKey = x25519.deriveAESKey(device.privateKeyBytes, peer.publicKeyBytes, info),
        )
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreKeyAgreement(): ExampleResult = scenario("X25519 Keystore agreement") {
        val alias = "x25519_example"
        if (x25519KeyStore.isKeyExist(alias)) x25519KeyStore.deleteKey(alias)
        val devicePublicKey = x25519KeyStore.generateKey(alias)
        // The peer uses a new key pair for this exchange only.
        val peer = x25519.generateKey()
        val level = x25519KeyStore.getKeyInfo(alias).protectionLevel.name
        listOf(ResultLine("protection level", level)) + encryptAndDecrypt(
            peerKey = x25519.deriveAESKey(peer.privateKeyBytes, devicePublicKey, info),
            deviceKey = x25519KeyStore.deriveAESKey(alias, peer.publicKeyBytes, info),
        )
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

    /** The peer encrypts with its key, and the device decrypts with the key it derived on its own. */
    private fun encryptAndDecrypt(
        peerKey: ByteArray,
        deviceKey: ByteArray,
    ): List<ResultLine> {
        val encrypted = cryptoVaultAES.encrypt(peerKey, message.toByteArray(), aad)
        val decrypted = cryptoVaultAES.decrypt(deviceKey, encrypted, aad)
        val keysMatch = peerKey.contentEquals(deviceKey)
        peerKey.fill(0)
        deviceKey.fill(0)
        return listOf(
            ResultLine("message", message),
            ResultLine("derived keys match", keysMatch.toString()),
            ResultLine("peer encrypted payload", encrypted.base64()),
            ResultLine("device decrypted text", String(decrypted)),
        )
    }
}
