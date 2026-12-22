package com.fadlurahmanfdev.example.domain.runner

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh.CryptoVaultP256
import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh.CryptoVaultP256AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine

/**
 * Flow only: the raw Crypto Vault calls, with no contract. What the bytes mean (labels, versions, key IDs,
 * layouts) is the app's choice: see the best-practice example of this algorithm.
 */
class P256ExampleRunner(
    private val cryptoVaultECDH: CryptoVaultP256 = CryptoVaultP256.create(),
    private val cryptoVaultECDHAndroidKeyStore: CryptoVaultP256AndroidKeyStore =
        CryptoVaultP256AndroidKeyStore.create(),
    private val cryptoVaultAES: CryptoVaultAES = CryptoVaultAES.create(),
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) {
    private val plainText = "Passw0rd!"
    private val messageAad = "message-1".toByteArray()

    /**
     * The HKDF info, in its simplest form. Both sides must pass the same bytes, or they derive different keys. A
     * best-practice layout (label, both public keys, identifier, challenge, purpose) is in KeyAgreementBestPracticeRunner.
     */
    private val info = "ecdh-demo/initiator-to-responder".toByteArray()

    /** Alice starts the exchange, Bob answers. Both derive the same key. */
    fun runKeyExchange(): ExampleResult = scenario("ECDH key exchange (Alice and Bob, HKDF and AES-GCM)") {
        val alice = cryptoVaultECDH.generateKey()
        val bob = cryptoVaultECDH.generateKey()
        exchangeResult(
            aliceKey = cryptoVaultECDH.deriveAESKey(alice, bob.publicKeyBytes, info),
            bobKey = cryptoVaultECDH.deriveAESKey(bob, alice.publicKeyBytes, info),
        )
    }

    /** An app that stored only the private key gets the public key back. */
    fun runDerivePublicKey(): ExampleResult = scenario("P-256 public key from the private key") {
        val pair = cryptoVaultECDH.generateKey()
        val derived = cryptoVaultECDH.derivePublicKey(pair.privateKeyBytes)
        listOf(
            ResultLine("public key from generateKey", pair.publicKeyBytes.base64()),
            ResultLine("public key from derivePublicKey", derived.base64()),
            ResultLine("same key", pair.publicKeyBytes.contentEquals(derived).toString()),
        )
    }

    @RequiresApi(Build.VERSION_CODES.S)
    fun runKeyExchangeViaKeyStore(context: Context): ExampleResult =
        scenario("ECDH Keystore exchange (device and peer, HKDF and AES-GCM)") {
            val alias = "ecdh_example"
            if (cryptoVaultECDHAndroidKeyStore.isKeyExist(alias)) cryptoVaultECDHAndroidKeyStore.deleteKey(alias)
            val protection = KeyProtection(strongBoxBacked = keyManager.isStrongBoxSupported(context))
            val devicePublicKey = cryptoVaultECDHAndroidKeyStore.generateKey(alias, ECKeyOptions(protection = protection))
            // The peer makes a new key pair for this exchange and drops it afterwards.
            val peer = cryptoVaultECDH.generateKey()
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
