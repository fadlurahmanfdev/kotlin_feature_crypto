package com.fadlurahmanfdev.crypto_vault.api.rsa

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.RsaKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.RsaOaepOps
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import java.security.interfaces.RSAPublicKey

/**
 * RSA decryption with a private key that never leaves Android Keystore. Works on every supported Android
 * version. The payload, the contract and the rules are the same as in [CryptoVaultRSAOAEP]: read them there.
 * A payload from [CryptoVaultRSAOAEP.encrypt] or from any other sender that follows the contract can be
 * opened here, and the other way round.
 *
 * A key made here can only decrypt with OAEP. Do not use the same alias to sign: use
 * [CryptoVaultRSAPSSAndroidKeyStore] with another alias. Keystore keys do not survive an app reinstall or a
 * device restore, and a key can be invalidated (for example when the screen lock is removed). Never keep data
 * that this key protects as the only copy, and plan how to register a new public key.
 */
class CryptoVaultRSAOAEPAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private const val PURPOSE = KeyProperties.PURPOSE_DECRYPT

        /** Creates a vault. */
        fun create(): CryptoVaultRSAOAEPAndroidKeyStore = CryptoVaultRSAOAEPAndroidKeyStore()
    }

    /**
     * Creates a decryption key under [keyStoreAlias] and returns its public key. Generation takes seconds on
     * a phone: do it once, off the main thread.
     *
     * The key is made with [RSAKeyOptions.keySize] first. When the device cannot make that, it is made with
     * [RSAKeyOptions.fallbackKeySize], if there is one. Read the real size with [getKeyInfo].
     *
     * Throws `KEY_ALREADY_EXISTS` when the alias is taken, so a key cannot be lost by mistake. Call
     * [deleteKey] first when you want to replace a key.
     */
    fun generateKey(
        keyStoreAlias: String,
        options: RSAKeyOptions = RSAKeyOptions(),
    ): ByteArray = vaultCall("generate a Keystore RSA key") { RsaKeyStore.generate(keyStoreAlias, PURPOSE, options) }

    /**
     * Returns the public key under [keyStoreAlias]. Throws `KEY_TYPE_MISMATCH` when the alias holds a key that
     * is not an RSA key for OAEP decryption only.
     */
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public.encoded }

    /** Tells the real size of the key and where the private key is kept. Send it with the public key. */
    fun getKeyInfo(keyStoreAlias: String): RSAKeyInfo =
        vaultCall("read the key info") { RsaKeyStore.info(keyStoreAlias, PURPOSE) }

    /**
     * Encrypts for the key under [keyStoreAlias], as in [CryptoVaultRSAOAEP.encrypt]. It uses only the public
     * key, so it never asks the user to authenticate.
     */
    fun encrypt(
        keyStoreAlias: String,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray =
        vaultCall("encrypt with the Keystore RSA key") {
            val publicKey = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public as RSAPublicKey
            RsaOaepOps.encrypt(publicKey, plainTextBytes, aadBytes)
        }

    /** Opens a payload with the key under [keyStoreAlias], as in [CryptoVaultRSAOAEP.decrypt]. */
    fun decrypt(
        keyStoreAlias: String,
        payloadBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray =
        vaultCall("decrypt with the Keystore RSA key") {
            val pair = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE)
            RsaOaepOps.decrypt(pair.private, RsaKeys.modulusBytes(pair.public as RSAPublicKey), payloadBytes, aadBytes)
        }
}
