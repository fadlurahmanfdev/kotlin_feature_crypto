package com.fadlurahmanfdev.crypto_vault.api.rsa

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.RsaKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.RsaPssOps
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import java.security.interfaces.RSAPublicKey

/**
 * RSA-PSS signatures with a private key that never leaves Android Keystore. Works on every supported Android
 * version. The scheme, the signed message and the rules are the same as in [CryptoVaultRSAPSS]: read them
 * there. A signature from this class can be checked by [CryptoVaultRSAPSS] and by any other verifier that
 * builds the same message.
 *
 * A key made here can only sign with PSS. Do not use the same alias to decrypt: use
 * [CryptoVaultRSAOAEPAndroidKeyStore] with another alias. Keystore keys do not survive an app reinstall or a
 * device restore, and a key can be invalidated (for example when the screen lock is removed). Plan how to
 * register a new public key.
 */
class CryptoVaultRSAPSSAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private const val PURPOSE = KeyProperties.PURPOSE_SIGN

        /** Creates a vault. */
        fun create(): CryptoVaultRSAPSSAndroidKeyStore = CryptoVaultRSAPSSAndroidKeyStore()
    }

    /**
     * Creates a signing key under [keyStoreAlias] and returns its public key. Generation takes seconds on a
     * phone: do it once, off the main thread.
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
     * is not an RSA key for PSS signing only.
     */
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public.encoded }

    /** Tells the real size of the key and where the private key is kept. Send it with the public key. */
    fun getKeyInfo(keyStoreAlias: String): RSAKeyInfo =
        vaultCall("read the key info") { RsaKeyStore.info(keyStoreAlias, PURPOSE) }

    /**
     * Signs [data] with the key under [keyStoreAlias]. [contextBytes] and [data] are used as in
     * [CryptoVaultRSAPSS.sign].
     */
    fun sign(
        keyStoreAlias: String,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with the Keystore RSA key") {
            RsaPssOps.sign(RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).private, contextBytes, data)
        }

    /** Checks a signature with the public key under [keyStoreAlias], as in [CryptoVaultRSAPSS.verify]. */
    fun verify(
        keyStoreAlias: String,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify with the Keystore RSA key") {
            val publicKey = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public as RSAPublicKey
            RsaPssOps.verify(publicKey, contextBytes, data, signatureBytes)
        }
}
