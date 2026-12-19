package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.ecdh.CryptoVaultECDH
import com.fadlurahmanfdev.crypto_vault.api.ecdh.CryptoVaultECDHAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.ExampleContract

class EcdhExampleRunner(
    private val cryptoVaultECDH: CryptoVaultECDH = CryptoVaultECDH.create(),
    private val cryptoVaultECDHAndroidKeyStore: CryptoVaultECDHAndroidKeyStore =
        CryptoVaultECDHAndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) {
    private val plainText = "Passw0rd!"
    private val messageAad = ExampleContract.aad("com.fadlurahmanfdev.example/ecdh/v1/message", "message-1")

    /**
     * The HKDF info is this app's own contract: a label, both public keys with the initiator first, and the
     * purpose of the key. Both sides build the same bytes, so both derive the same key.
     */
    private fun info(
        initiatorPublicKey: ByteArray,
        responderPublicKey: ByteArray,
    ) = ExampleContract.kdfInfo(
        label = "com.fadlurahmanfdev.example/ecdh/v1",
        initiatorPublicKey = initiatorPublicKey,
        responderPublicKey = responderPublicKey,
        purpose = "initiator-to-responder",
    )

    /** Alice starts the exchange, Bob answers. Both derive the same key. */
    fun runKeyExchange(): ExampleResult = scenario("ECDH key exchange (Alice and Bob, HKDF and AES-GCM)") {
        val alice = cryptoVaultECDH.generateKey()
        val bob = cryptoVaultECDH.generateKey()
        val info = info(alice.publicKeyBytes, bob.publicKeyBytes)
        exchangeResult(
            aliceKey = cryptoVaultECDH.deriveAESKey(alice, bob.publicKeyBytes, info),
            bobKey = cryptoVaultECDH.deriveAESKey(bob, alice.publicKeyBytes, info),
        )
    }

    @RequiresApi(Build.VERSION_CODES.S)
    fun runKeyExchangeViaKeyStore(context: Context): ExampleResult =
        scenario("ECDH Keystore exchange (device and peer, HKDF and AES-GCM)") {
            val alias = "ecdh_example"
            if (cryptoVaultECDHAndroidKeyStore.isKeyExist(alias)) cryptoVaultECDHAndroidKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(context))
            val devicePublicKey = cryptoVaultECDHAndroidKeyStore.generateKey(alias, ECKeyOptions(protection = protection))
            // The peer is the sender. It makes a new key pair for this exchange and drops it afterwards.
            val peer = cryptoVaultECDH.generateKey()
            val info = info(peer.publicKeyBytes, devicePublicKey)
            val peerKey = cryptoVaultECDH.deriveAESKey(peer, devicePublicKey, info)
            val deviceKey = cryptoVaultECDHAndroidKeyStore.deriveAESKey(alias, peer.publicKeyBytes, info)
            listOf(
                ResultLine("protection level", cryptoVaultECDHAndroidKeyStore.getKeyInfo(alias).protectionLevel.name),
            ) + exchangeResult(aliceKey = peerKey, bobKey = deviceKey)
        }

    private fun exchangeResult(
        aliceKey: ByteArray,
        bobKey: ByteArray,
    ): List<ResultLine> {
        val encrypted = cryptoVaultAES.encrypt(aliceKey, plainText.toByteArray(), messageAad)
        val decrypted = cryptoVaultAES.decrypt(bobKey, encrypted, messageAad)
        return listOf(
            ResultLine("plain text", plainText),
            ResultLine("initiator derived key", aliceKey.base64()),
            ResultLine("responder derived key", bobKey.base64()),
            ResultLine("derived keys match", aliceKey.contentEquals(bobKey).toString()),
            ResultLine("initiator encrypted payload", encrypted.base64()),
            ResultLine("responder decrypted text", String(decrypted)),
        )
    }
}
