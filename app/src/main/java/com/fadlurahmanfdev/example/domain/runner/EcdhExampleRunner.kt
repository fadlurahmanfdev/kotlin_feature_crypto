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
import com.fadlurahmanfdev.example.data.ResultLine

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
        val device = cryptoVaultECDH.generateKey()
        val peer = cryptoVaultECDH.generateKey()
        encryptAndDecrypt(
            peerKey = cryptoVaultECDH.deriveAESKey(peer, device.publicKeyBytes, info),
            deviceKey = cryptoVaultECDH.deriveAESKey(device, peer.publicKeyBytes, info),
        )
    }

    @RequiresApi(Build.VERSION_CODES.S)
    fun runKeyStoreKeyAgreement(context: Context): ExampleResult =
        scenario("ECDH Keystore key agreement and AES-GCM") {
            val alias = "ecdh_example"
            if (cryptoVaultECDHAndroidKeyStore.isKeyExist(alias)) cryptoVaultECDHAndroidKeyStore.deleteKey(alias)
            val strongBox = keyManager.isStrongBoxSupported(context)
            val options = ECKeyOptions(protection = KeyProtection(strongBoxBacked = strongBox))
            val devicePublicKey = cryptoVaultECDHAndroidKeyStore.generateKey(alias, options)
            try {
                val keyInfo = cryptoVaultECDHAndroidKeyStore.getKeyInfo(alias)
                Log.d(TAG, "StrongBox supported: $strongBox, key info: $keyInfo")
                // The peer uses a new key pair for this exchange only.
                val peer = cryptoVaultECDH.generateKey()
                listOf(
                    ResultLine("StrongBox supported", strongBox.toString()),
                    ResultLine("protection level", keyInfo.protectionLevel.name),
                ) + encryptAndDecrypt(
                    peerKey = cryptoVaultECDH.deriveAESKey(peer, devicePublicKey, info),
                    deviceKey = cryptoVaultECDHAndroidKeyStore.deriveAESKey(alias, peer.publicKeyBytes, info),
                )
            } finally {
                // Best practice for a one-time key: delete it when you are done. Keep it if you reuse it.
                cryptoVaultECDHAndroidKeyStore.deleteKey(alias)
            }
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

    private companion object {
        const val TAG = "EcdhExampleRunner"
    }
}
