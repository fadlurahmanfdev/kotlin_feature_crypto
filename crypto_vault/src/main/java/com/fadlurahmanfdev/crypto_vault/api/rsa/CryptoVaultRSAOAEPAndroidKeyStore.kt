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
 * RSA-OAEP key unwrapping with a private key that never leaves Android Keystore. Bytes from
 * [CryptoVaultRSAOAEP.wrapKey] or from any other RSA-OAEP sender with the same parameters can be unwrapped
 * here, and the other way round. The scheme is the same as in [CryptoVaultRSAOAEP].
 *
 * What this class does (flow):
 * - Works on every supported Android version.
 * - Makes a key that can only decrypt with OAEP. Use [CryptoVaultRSAPSSAndroidKeyStore] with another alias to
 *   sign.
 * - Wraps and unwraps a secret and adds nothing to it. [wrapKey] uses only the public key, so it never asks the
 *   user to authenticate.
 * - Makes the key with [RSAKeyOptions.keySize] first, and with [RSAKeyOptions.fallbackKeySize] when the device
 *   cannot. [getKeyInfo] tells the real size.
 * - Refuses an alias that is taken in [generateKey].
 * - [wrapKey] works with the key under your alias only. To handle a key for a peer, pass the peer's
 *   public key bytes to [CryptoVaultRSAOAEP.wrapKey]. Any party can call either class.
 *
 * Your app decides (contract):
 * - How the wrapped key and the AES payload are packed, what you bind into the AES `aadBytes`, and how the
 *   recipient is trusted. Read [CryptoVaultRSAOAEP] for the details.
 * - Whether a smaller fallback key is acceptable for a flow. Send the real size and the protection level with
 *   the public key.
 * - What happens when the key is gone. Keystore keys do not survive an app reinstall or a device restore, and a
 *   key can be invalidated (for example when the screen lock is removed). Never keep data that this key
 *   protects as the only copy, and plan how to register a new public key.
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
     * Wraps [keyBytes] for the key under [keyStoreAlias], as in [CryptoVaultRSAOAEP.wrapKey]. It uses only the
     * public key, so it never asks the user to authenticate.
     */
    fun wrapKey(
        keyStoreAlias: String,
        keyBytes: ByteArray,
    ): ByteArray =
        vaultCall("wrap a key with the Keystore RSA key") {
            val publicKey = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public as RSAPublicKey
            RsaOaepOps.wrap(publicKey, keyBytes)
        }

    /** Unwraps with the key under [keyStoreAlias], as in [CryptoVaultRSAOAEP.unwrapKey]. */
    fun unwrapKey(
        keyStoreAlias: String,
        wrappedKeyBytes: ByteArray,
    ): ByteArray =
        vaultCall("unwrap a key with the Keystore RSA key") {
            val pair = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE)
            RsaOaepOps.unwrap(pair.private, RsaKeys.modulusBytes(pair.public as RSAPublicKey), wrappedKeyBytes)
        }

    /**
     * Makes a key under a random alias, runs [block] with that alias and the public key, and deletes the key
     * when [block] ends, also when it throws. Use it for a key that serves one exchange.
     */
    fun <T> useEphemeralKey(
        options: RSAKeyOptions = RSAKeyOptions(),
        block: (keyStoreAlias: String, publicKeyBytes: ByteArray) -> T,
    ): T = useEphemeral({ generateKey(it, options) }, block)
}
