package com.fadlurahmanfdev.crypto_vault.api.encryption

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaOaepOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import java.security.interfaces.RSAPublicKey

/**
 * RSA-OAEP decryption with a private key that never leaves Android Keystore. Bytes from
 * [CryptoVaultRSAOAEP.encrypt] or from any other RSA-OAEP sender with the same parameters can be decrypted
 * here, and the other way round. The scheme, its limits and its formats are the same as in [CryptoVaultRSAOAEP].
 *
 * What this class does (flow):
 *
 * Needed by RSA-OAEP itself:
 * - The same fixed parameters, the same limit on the message size and the same result size as
 *   [CryptoVaultRSAOAEP]. Nothing else can be chosen.
 *
 * Added for safety, not needed by the math:
 * - Makes a key that can only decrypt with OAEP: one key, one purpose. Use
 *   [com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore] with another alias to sign.
 * - Refuses an alias that is taken in [generateKey].
 * - Gives the same `INTEGRITY_CHECK_FAILED` for every input it cannot open. Problems with the key itself, such as
 *   `KEY_NOT_FOUND` or `USER_NOT_AUTHENTICATED`, keep their own code.
 * - [encrypt] uses only the public key, so it never asks the user to authenticate. It works with the key under
 *   your alias only. To encrypt for a peer, pass the peer's public key bytes to [CryptoVaultRSAOAEP.encrypt].
 *   Any party can call either class.
 * - Makes the key with [RSAKeyOptions.keySize] first. [RSAKeyOptions.fallbackKeySize] is optional: when it is
 *   set and the device cannot make the first size, the key is made with it. [getKeyInfo] tells the real size.
 *
 * Your app decides (contract):
 * - What the message is, how it is packed, and how the recipient is trusted. Read [CryptoVaultRSAOAEP] for the
 *   details, including the usual use with an AES key.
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
     * Encrypts [plainTextBytes] for the key under [keyStoreAlias], as in [CryptoVaultRSAOAEP.encrypt]. It uses
     * only the public key, so it never asks the user to authenticate.
     */
    fun encrypt(
        keyStoreAlias: String,
        plainTextBytes: ByteArray,
    ): ByteArray =
        vaultCall("encrypt with the Keystore RSA-OAEP key") {
            val publicKey = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE).public as RSAPublicKey
            RsaOaepOps.encrypt(publicKey, plainTextBytes)
        }

    /** Decrypts with the key under [keyStoreAlias], as in [CryptoVaultRSAOAEP.decrypt]. */
    fun decrypt(
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
    ): ByteArray =
        vaultCall("decrypt with the Keystore RSA-OAEP key") {
            val pair = RsaKeyStore.keyPair(keyStoreAlias, PURPOSE)
            RsaOaepOps.decrypt(pair.private, RsaKeys.modulusBytes(pair.public as RSAPublicKey), encryptedBytes)
        }
}
