package com.fadlurahmanfdev.crypto_vault.api.x25519

import android.security.keystore.KeyGenParameterSpec
import com.fadlurahmanfdev.crypto_vault.domain.contracts.X25519AndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.x25519.DefaultX25519AndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.internal.x25519.X25519Transformation
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import javax.crypto.SecretKey

/**
 * Android Keystore X25519 vault for key agreement.
 *
 * Requires API 33. The private key never leaves the Keystore. X25519 keys are agreement-only:
 * they cannot sign. Do not use the raw shared secret as an encryption key; pass it to
 * [deriveAESKey], then encrypt with [com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES].
 *
 * StrongBox does not support this curve.
 *
 * Use [create] for the default implementation.
 */
open class CryptoVaultX25519AndroidKeyStore internal constructor(
    private val operation: X25519AndroidKeyStoreOperation,
) {
    companion object {
        /**
         * Creates a [CryptoVaultX25519AndroidKeyStore] with the default Keystore implementation.
         */
        fun create(): CryptoVaultX25519AndroidKeyStore {
            return CryptoVaultX25519AndroidKeyStore(
                operation = DefaultX25519AndroidKeyStoreOperation.create(),
            )
        }
    }

    /**
     * Generates an X25519 key pair inside Android Keystore.
     *
     * Purpose is `AGREE_KEY` only.
     *
     * @param keyStoreAlias Unique alias for the key entry. Must not be blank.
     * @param strongBoxBacked Must stay `false`. StrongBox does not support X25519.
     * @param keyGenParameterSpecBuilder Extra [KeyGenParameterSpec.Builder] options after library
     *        defaults (for example `setUserAuthenticationRequired(true)`).
     * @return Non-exportable Android Keystore [KeyPair].
     * @throws CryptoVaultException with code `INVALID_KEY_ALIAS`, `ALGORITHM_NOT_SUPPORTED`,
     *         `STRONG_BOX_NOT_SUPPORTED`, or `UNKNOWN`.
     */
    open fun generateKey(
        keyStoreAlias: String,
        strongBoxBacked: Boolean = false,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): KeyPair = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        strongBoxBacked = strongBoxBacked,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    /**
     * Loads an X25519 [KeyPair] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias used when the key was generated.
     * @return Keystore-backed X25519 key pair. The private key is not exportable.
     * @throws CryptoVaultException with code `KEY_NOT_FOUND` when the alias does not exist,
     *         or `KEY_TYPE_MISMATCH` when the entry is not an X25519 key.
     */
    open fun getKey(keyStoreAlias: String): KeyPair = operation.getKey(keyStoreAlias)

    /**
     * Returns whether an entry exists for [keyStoreAlias] in Android Keystore.
     *
     * @param keyStoreAlias Alias to check.
     * @return `true` when the alias exists.
     */
    open fun isKeyExist(keyStoreAlias: String): Boolean = operation.isKeyExist(keyStoreAlias)

    /**
     * Deletes the Keystore entry for [keyStoreAlias] if it exists.
     *
     * @param keyStoreAlias Alias to delete.
     */
    open fun deleteKey(keyStoreAlias: String) = operation.deleteKey(keyStoreAlias)

    /**
     * Runs X25519 key agreement.
     *
     * @param privateKey Local private key from [generateKey] or [getKey].
     * @param publicKey Remote public key (Keystore or another X25519 public key).
     * @return Shared secret bytes. Pass to [deriveAESKey]. Do not use these bytes as an AES key.
     * @throws CryptoVaultException with code `ALGORITHM_NOT_SUPPORTED`,
     *         `KEY_PERMANENTLY_INVALIDATED`, `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun generateSharedSecret(
        privateKey: PrivateKey,
        publicKey: PublicKey,
    ): ByteArray = operation.generateSharedSecret(
        privateKey = privateKey,
        publicKey = publicKey,
    )

    /**
     * Turns an X25519 shared secret into a 256-bit AES key with HKDF-SHA256.
     *
     * Both sides must use the same [saltBytes] and [infoBytes].
     *
     * @param sharedSecretBytes Output of [generateSharedSecret].
     * @param saltBytes Optional salt. Default is empty bytes.
     * @param infoBytes Context string for domain separation. Default is
     *        `"CryptoVaultX25519-AES-256-GCM"` as UTF-8 bytes.
     * @return AES [SecretKey] (32 bytes) for use with CryptoVaultAES.
     * @throws CryptoVaultException with code `UNKNOWN` when derivation fails.
     */
    open fun deriveAESKey(
        sharedSecretBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
        infoBytes: ByteArray = X25519Transformation.defaultHkdfInfoBytes(),
    ): SecretKey = operation.deriveAESKey(
        sharedSecretBytes = sharedSecretBytes,
        saltBytes = saltBytes,
        infoBytes = infoBytes,
    )
}
