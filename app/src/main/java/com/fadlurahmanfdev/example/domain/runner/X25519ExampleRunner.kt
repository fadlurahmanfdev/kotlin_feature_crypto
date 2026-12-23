package com.fadlurahmanfdev.example.domain.runner

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.example.data.ExampleResult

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
        val log = DemoLog()

        val device = x25519.generateKey()
        log.add("device key pair created, public key (base64)", device.publicKeyBytes.base64())

        val peer = x25519.generateKey()
        log.add("peer key pair created, public key (base64)", peer.publicKeyBytes.base64())

        val deviceKey = x25519.deriveAESKey(device.privateKeyBytes, peer.publicKeyBytes, info)
        log.add("device AES key = device private + peer public (base64)", deviceKey.base64())

        val peerKey = x25519.deriveAESKey(peer.privateKeyBytes, device.publicKeyBytes, info)
        log.add("peer AES key = peer private + device public (base64)", peerKey.base64())
        log.add("derived keys match", deviceKey.contentEquals(peerKey))

        val encrypted = cryptoVaultAES.encrypt(peerKey, message.toByteArray(), aad)
        log.add("peer encrypted \"$message\" (base64)", encrypted.base64())

        val decrypted = cryptoVaultAES.decrypt(deviceKey, encrypted, aad)
        log.add("device decrypted", String(decrypted))

        deviceKey.fill(0)
        peerKey.fill(0)
        log.lines
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runKeyStoreKeyAgreement(): ExampleResult = scenario("X25519 Keystore agreement") {
        val log = DemoLog()
        val alias = "x25519_example"
        if (x25519KeyStore.isKeyExist(alias)) x25519KeyStore.deleteKey(alias)

        val devicePublicKey = x25519KeyStore.generateKey(alias)
        log.add("device key created in Keystore, public key (base64)", devicePublicKey.base64())
        log.add("protection level", x25519KeyStore.getKeyInfo(alias).protectionLevel.name)

        // The peer uses a new key pair for this exchange only.
        val peer = x25519.generateKey()
        log.add("peer key pair created, public key (base64)", peer.publicKeyBytes.base64())

        val deviceKey = x25519KeyStore.deriveAESKey(alias, peer.publicKeyBytes, info)
        log.add("device AES key = Keystore private + peer public (base64)", deviceKey.base64())

        val peerKey = x25519.deriveAESKey(peer.privateKeyBytes, devicePublicKey, info)
        log.add("peer AES key = peer private + device public (base64)", peerKey.base64())
        log.add("derived keys match", deviceKey.contentEquals(peerKey))

        val encrypted = cryptoVaultAES.encrypt(peerKey, message.toByteArray(), aad)
        log.add("peer encrypted \"$message\" (base64)", encrypted.base64())

        val decrypted = cryptoVaultAES.decrypt(deviceKey, encrypted, aad)
        log.add("device decrypted", String(decrypted))

        deviceKey.fill(0)
        peerKey.fill(0)
        // The key stays in Keystore. Call deleteKey(alias) when you no longer need it.
        log.lines
    }

    /** Best practice for a one-time key: delete it when you are done, also when the code throws. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun runEphemeralKeyStoreKey(): ExampleResult = scenario("Best practice: X25519 one-time Keystore key") {
        val log = DemoLog()
        val alias = "x25519_one_time_example"
        if (x25519KeyStore.isKeyExist(alias)) x25519KeyStore.deleteKey(alias)

        val publicKey = x25519KeyStore.generateKey(alias)
        try {
            log.add("one-time key created in Keystore, public key (base64)", publicKey.base64())

            val peer = x25519.generateKey()
            val deviceKey = x25519KeyStore.deriveAESKey(alias, peer.publicKeyBytes, info)
            log.add("derived key (base64)", deviceKey.base64())

            val peerKey = x25519.deriveAESKey(peer.privateKeyBytes, publicKey, info)
            log.add("derived keys match", deviceKey.contentEquals(peerKey))

            deviceKey.fill(0)
            peerKey.fill(0)
        } finally {
            x25519KeyStore.deleteKey(alias)
        }
        log.add("key still in Keystore", x25519KeyStore.isKeyExist(alias))

        log.lines
    }
}
