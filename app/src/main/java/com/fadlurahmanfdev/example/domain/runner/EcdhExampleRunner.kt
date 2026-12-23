package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import android.os.Build
import android.util.Log
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDH
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDHAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult

/**
 * Flow only: ECDH and HKDF give both sides the same AES key, and AES-GCM encrypts with it. What `info` and `aad`
 * hold is the app's choice: see the best-practice example of this algorithm.
 */
class EcdhExampleRunner(
    private val cryptoVaultECDH: CryptoVaultECDH = CryptoVaultECDH.create(),
    private val cryptoVaultECDHAndroidKeyStore: CryptoVaultECDHAndroidKeyStore =
        CryptoVaultECDHAndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val keyManager: CryptoVaultKeyStoreManager = CryptoVaultKeyStoreManager.create(),
) {
    private val message = "Transfer 10 to account 42"

    /** Both sides must pass the same bytes, or they derive different keys. */
    private val info = "ecdh-demo/v1/peer-to-device".toByteArray()
    private val aad = "message-1".toByteArray()

    fun runKeyAgreement(): ExampleResult = scenario("ECDH key agreement and AES-GCM") {
        val log = DemoLog()

        val device = cryptoVaultECDH.generateKey()
        log.add("device key pair created, public key (base64)", device.publicKeyBytes.base64())

        val peer = cryptoVaultECDH.generateKey()
        log.add("peer key pair created, public key (base64)", peer.publicKeyBytes.base64())

        val deviceKey = cryptoVaultECDH.deriveAESKey(device, peer.publicKeyBytes, info)
        log.add("device AES key = device private + peer public (base64)", deviceKey.base64())

        val peerKey = cryptoVaultECDH.deriveAESKey(peer, device.publicKeyBytes, info)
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

    @RequiresApi(Build.VERSION_CODES.S)
    fun runKeyStoreKeyAgreement(context: Context): ExampleResult =
        scenario("ECDH Keystore key agreement and AES-GCM") {
            val log = DemoLog()
            val alias = "ecdh_example"
            if (cryptoVaultECDHAndroidKeyStore.isKeyExist(alias)) cryptoVaultECDHAndroidKeyStore.deleteKey(alias)

            val strongBox = keyManager.isStrongBoxSupported(context)
            log.add("StrongBox supported", strongBox)

            val options = ECKeyOptions(protection = KeyProtection(strongBoxBacked = strongBox))
            val devicePublicKey = cryptoVaultECDHAndroidKeyStore.generateKey(alias, options)
            try {
                log.add("device key created in Keystore, public key (base64)", devicePublicKey.base64())

                val keyInfo = cryptoVaultECDHAndroidKeyStore.getKeyInfo(alias)
                Log.d(TAG, "StrongBox supported: $strongBox, key info: $keyInfo")
                log.add("protection level", keyInfo.protectionLevel.name)

                // The peer uses a new key pair for this exchange only.
                val peer = cryptoVaultECDH.generateKey()
                log.add("peer key pair created, public key (base64)", peer.publicKeyBytes.base64())

                val deviceKey = cryptoVaultECDHAndroidKeyStore.deriveAESKey(alias, peer.publicKeyBytes, info)
                log.add("device AES key = Keystore private + peer public (base64)", deviceKey.base64())

                val peerKey = cryptoVaultECDH.deriveAESKey(peer, devicePublicKey, info)
                log.add("peer AES key = peer private + device public (base64)", peerKey.base64())
                log.add("derived keys match", deviceKey.contentEquals(peerKey))

                val encrypted = cryptoVaultAES.encrypt(peerKey, message.toByteArray(), aad)
                log.add("peer encrypted \"$message\" (base64)", encrypted.base64())

                val decrypted = cryptoVaultAES.decrypt(deviceKey, encrypted, aad)
                log.add("device decrypted", String(decrypted))

                deviceKey.fill(0)
                peerKey.fill(0)
                log.lines
            } finally {
                // Best practice for a one-time key: delete it when you are done. Keep it if you reuse it.
                cryptoVaultECDHAndroidKeyStore.deleteKey(alias)
            }
        }

    private companion object {
        const val TAG = "EcdhExampleRunner"
    }
}
