package com.fadlurahmanfdev.crypto_vault.api.ed25519

import android.security.keystore.KeyGenParameterSpec
import com.fadlurahmanfdev.crypto_vault.domain.contracts.ED25519AndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.ed25519.DefaultED25519AndroidKeyStoreOperation
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey

/**
 * Android Keystore Ed25519 vault for signing and verification.
 *
 * Requires API 33. The private key never leaves the Keystore. Ed25519 keys are sign-only:
 * do not reuse them for key agreement. StrongBox does not support this curve.
 *
 * Defaults: curve `ed25519`, purposes `SIGN | VERIFY`, digest `NONE` (Ed25519 hashes internally).
 * Signing input is limited to 16 KiB by Android KeyMint.
 *
 * Use [create] for the default implementation.
 */
open class CryptoVaultED25519AndroidKeyStore internal constructor(
    private val operation: ED25519AndroidKeyStoreOperation,
) {
    companion object {
        /**
         * Creates a [CryptoVaultED25519AndroidKeyStore] with the default Keystore implementation.
         */
        fun create(): CryptoVaultED25519AndroidKeyStore {
            return CryptoVaultED25519AndroidKeyStore(
                operation = DefaultED25519AndroidKeyStoreOperation.create(),
            )
        }
    }

    /**
     * Generates an Ed25519 key pair inside Android Keystore.
     *
     * @param keyStoreAlias Unique alias for the key entry. Must not be blank.
     * @param strongBoxBacked Must stay `false`. StrongBox does not support Ed25519.
     * @param keyGenParameterSpecBuilder Extra [KeyGenParameterSpec.Builder] options after library
     *        defaults (for example `setUserAuthenticationRequired(true)`). Do not replace the
     *        `NONE` digest.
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
     * Loads an Ed25519 [KeyPair] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias used when the key was generated.
     * @return Keystore-backed Ed25519 key pair. The private key is not exportable.
     * @throws CryptoVaultException with code `KEY_NOT_FOUND` when the alias does not exist,
     *         or `KEY_TYPE_MISMATCH` when the entry is not an Ed25519 key.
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
     * Signs [plainTextBytes] with an Android Keystore Ed25519 private key.
     *
     * @param privateKey Keystore private key from [generateKey] or [getKey].
     * @param plainTextBytes Data to sign. Must be at most 16 KiB.
     * @return 64-byte Ed25519 signature.
     * @throws CryptoVaultException with code `KEY_PERMANENTLY_INVALIDATED`,
     *         `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun sign(
        privateKey: PrivateKey,
        plainTextBytes: ByteArray,
    ): ByteArray = operation.sign(
        privateKey = privateKey,
        plainTextBytes = plainTextBytes,
    )

    /**
     * Verifies [signatureBytes] for [plainTextBytes] with an Ed25519 public key.
     *
     * Returns `false` when the signature does not match. Bad setup throws [CryptoVaultException].
     *
     * @param publicKey Matching public key from [generateKey] or [getKey].
     * @param signatureBytes Signature from [sign].
     * @param plainTextBytes Same data that was signed.
     * @return `true` when the signature is valid.
     * @throws CryptoVaultException with code `UNKNOWN` when verification cannot be set up.
     */
    open fun verify(
        publicKey: PublicKey,
        signatureBytes: ByteArray,
        plainTextBytes: ByteArray,
    ): Boolean = operation.verify(
        publicKey = publicKey,
        signatureBytes = signatureBytes,
        plainTextBytes = plainTextBytes,
    )
}
