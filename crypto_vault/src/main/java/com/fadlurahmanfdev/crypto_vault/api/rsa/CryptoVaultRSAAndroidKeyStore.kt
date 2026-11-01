package com.fadlurahmanfdev.crypto_vault.api.rsa

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.domain.contracts.RSAAndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.internal.rsa.DefaultAndroidKeyStoreRSAOperation
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaTransformation
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.AlgorithmParameterSpec

/**
 * RSA vault for key pairs generated and stored inside Android Keystore (TEE, or StrongBox on
 * API 28+).
 *
 * The private key material never leaves the Keystore. Defaults: 2048-bit key, OAEP encryption
 * padding, PSS signatureBytes padding, SHA-256/SHA-512 digests. Use [create] for the default
 * implementation.
 *
 * Advanced Keystore options go through [keyGenParameterSpecBuilder] on [generateKey], or the full
 * [AlgorithmParameterSpec] overload.
 *
 * @param operation RSA Android Keystore operation implementation.
 */
open class CryptoVaultRSAAndroidKeyStore(
    protected val operation: RSAAndroidKeyStoreOperation,
) {
    companion object {
        /**
         * Creates a [CryptoVaultRSAAndroidKeyStore] with the default Keystore implementation.
         */
        fun create(): CryptoVaultRSAAndroidKeyStore {
            return CryptoVaultRSAAndroidKeyStore(
                operation = DefaultAndroidKeyStoreRSAOperation.create(),
            )
        }
    }

    /**
     * Generates an RSA key pair inside Android Keystore.
     *
     * @param keyStoreAlias Unique alias for the key entry. Must not be blank.
     * @param keySize Key size in bits. Default is `2048`. Supported values are `2048`, `3072`,
     *        and `4096`.
     * @param encryptionPaddings Keystore encryption paddings (for example `"OAEPPadding"`,
     *        `"PKCS1Padding"`).
     * @param signaturePaddings Keystore signature paddings (for example `"PSS"`, `"PKCS1"`).
     * @param digests Digest algorithms allowed for this key.
     * @param strongBoxBacked When `true` on API 28+, requests StrongBox.
     * @param keyGenParameterSpecBuilder Extra [KeyGenParameterSpec.Builder] options after library
     *        defaults.
     * @return Non-exportable Android Keystore [KeyPair].
     * @throws CryptoVaultException with code `INVALID_KEY_ALIAS`, `INVALID_KEY_SIZE`,
     *         `STRONG_BOX_NOT_SUPPORTED`, or `UNKNOWN`.
     */
    open fun generateKey(
        keyStoreAlias: String,
        keySize: Int = RsaTransformation.DEFAULT_KEY_SIZE,
        encryptionPaddings: Array<String> = arrayOf(RsaTransformation.DEFAULT_KEYSTORE_ENCRYPTION_PADDING),
        signaturePaddings: Array<String> = arrayOf(RsaTransformation.DEFAULT_KEYSTORE_SIGNATURE_PADDING),
        digests: Array<String> = RsaTransformation.DEFAULT_DIGESTS,
        strongBoxBacked: Boolean = false,
        keyGenParameterSpecBuilder: KeyGenParameterSpec.Builder.() -> Unit = {},
    ): KeyPair = operation.generateKey(
        keyStoreAlias = keyStoreAlias,
        keySize = keySize,
        encryptionPaddings = encryptionPaddings,
        signaturePaddings = signaturePaddings,
        digests = digests,
        strongBoxBacked = strongBoxBacked,
        keyGenParameterSpecBuilder = keyGenParameterSpecBuilder,
    )

    /**
     * Generates an Android Keystore RSA key pair from a fully built [algorithmParameterSpec].
     *
     * @param algorithmParameterSpec Usually a [KeyGenParameterSpec].
     * @return Non-exportable Android Keystore [KeyPair].
     * @throws CryptoVaultException with code `UNKNOWN`.
     */
    open fun generateKey(algorithmParameterSpec: AlgorithmParameterSpec): KeyPair =
        operation.generateKey(algorithmParameterSpec)

    /**
     * Loads an RSA [PrivateKey] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias used when the key was generated.
     * @return The private key, or `null` if the alias does not exist.
     */
    open fun getPrivateKey(keyStoreAlias: String): PrivateKey? =
        operation.getPrivateKey(keyStoreAlias)

    /**
     * Loads an RSA [PublicKey] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias used when the key was generated.
     * @return The public key, or `null` if the alias does not exist.
     */
    open fun getPublicKey(keyStoreAlias: String): PublicKey? =
        operation.getPublicKey(keyStoreAlias)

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
     * Returns whether this device supports StrongBox Keystore.
     *
     * Requires API 28+.
     *
     * @param context App context used to query system features.
     * @return `true` when StrongBox is available.
     */
    @RequiresApi(Build.VERSION_CODES.P)
    open fun isSupportStrongBox(context: Context): Boolean =
        operation.isSupportStrongBox(context)

    /**
     * Encrypts [plainTextBytes] with an Android Keystore RSA public key.
     *
     * @param publicKey Keystore public key from [generateKey] or [getPublicKey].
     * @param plainTextBytes Data to encrypt.
     * @param blockMode JCA block-mode segment for `RSA/blockMode/padding`. Prefer `"ECB"`.
     * @param padding JCA cipher padding. Prefer `"OAEPWithSHA-256AndMGF1Padding"` when the key
     *        was generated with `"OAEPPadding"`.
     * @return Ciphertext bytes.
     * @throws CryptoVaultException with code `KEY_PERMANENTLY_INVALIDATED`,
     *         `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun encrypt(
        publicKey: PublicKey,
        plainTextBytes: ByteArray,
        blockMode: String = RsaTransformation.DEFAULT_BLOCK_MODE,
        padding: String = RsaTransformation.DEFAULT_PADDING,
    ): ByteArray = operation.encrypt(
        publicKey = publicKey,
        plainTextBytes = plainTextBytes,
        blockMode = blockMode,
        padding = padding,
    )

    /**
     * Encrypts [plainTextBytes] with a caller-supplied [algorithmParameterSpec] (for example OAEP).
     *
     * @param publicKey Keystore public key from [generateKey] or [getPublicKey].
     * @param plainTextBytes Data to encrypt.
     * @param blockMode JCA block-mode segment. Prefer `"ECB"`.
     * @param padding JCA cipher padding. Prefer `"OAEPWithSHA-256AndMGF1Padding"`.
     * @param algorithmParameterSpec Spec such as `OAEPParameterSpec`.
     * @return Ciphertext bytes.
     * @throws CryptoVaultException with code `KEY_PERMANENTLY_INVALIDATED`,
     *         `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun encrypt(
        publicKey: PublicKey,
        plainTextBytes: ByteArray,
        blockMode: String = RsaTransformation.DEFAULT_BLOCK_MODE,
        padding: String = RsaTransformation.DEFAULT_PADDING,
        algorithmParameterSpec: AlgorithmParameterSpec,
    ): ByteArray = operation.encrypt(
        publicKey = publicKey,
        plainTextBytes = plainTextBytes,
        blockMode = blockMode,
        padding = padding,
        algorithmParameterSpec = algorithmParameterSpec,
    )

    /**
     * Decrypts [encryptedBytes] with an Android Keystore RSA private key.
     *
     * @param privateKey Keystore private key from [generateKey] or [getPrivateKey].
     * @param encryptedBytes Ciphertext from [encrypt].
     * @param blockMode Same block mode used for encryption. Prefer `"ECB"`.
     * @param padding Same padding used for encryption. Prefer
     *        `"OAEPWithSHA-256AndMGF1Padding"`.
     * @return Decrypted plaintext bytes.
     * @throws CryptoVaultException with code `KEY_PERMANENTLY_INVALIDATED`,
     *         `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun decrypt(
        privateKey: PrivateKey,
        encryptedBytes: ByteArray,
        blockMode: String = RsaTransformation.DEFAULT_BLOCK_MODE,
        padding: String = RsaTransformation.DEFAULT_PADDING,
    ): ByteArray = operation.decrypt(
        privateKey = privateKey,
        encryptedBytes = encryptedBytes,
        blockMode = blockMode,
        padding = padding,
    )

    /**
     * Decrypts [encryptedBytes] with a caller-supplied [algorithmParameterSpec].
     *
     * @param privateKey Keystore private key from [generateKey] or [getPrivateKey].
     * @param encryptedBytes Ciphertext.
     * @param blockMode Same block mode used for encryption. Prefer `"ECB"`.
     * @param padding Same padding used for encryption.
     * @param algorithmParameterSpec Spec used (or compatible with) encryption.
     * @return Decrypted plaintext bytes.
     * @throws CryptoVaultException with code `KEY_PERMANENTLY_INVALIDATED`,
     *         `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun decrypt(
        privateKey: PrivateKey,
        encryptedBytes: ByteArray,
        blockMode: String = RsaTransformation.DEFAULT_BLOCK_MODE,
        padding: String = RsaTransformation.DEFAULT_PADDING,
        algorithmParameterSpec: AlgorithmParameterSpec,
    ): ByteArray = operation.decrypt(
        privateKey = privateKey,
        encryptedBytes = encryptedBytes,
        blockMode = blockMode,
        padding = padding,
        algorithmParameterSpec = algorithmParameterSpec,
    )

    /**
     * Signs [plainTextBytes] with an Android Keystore RSA private key.
     *
     * Prefer `"SHA256withRSA/PSS"` when the key was generated with PSS (default), or
     * `"SHA256withRSA"` when the key used PKCS#1 signature padding.
     *
     * @param privateKey Keystore private key from [generateKey] or [getPrivateKey].
     * @param plainTextBytes Data to sign.
     * @param signatureAlgorithm JCA signature algorithm name. Default `"SHA256withRSA/PSS"`.
     * @return Signature bytes.
     * @throws CryptoVaultException with code `KEY_PERMANENTLY_INVALIDATED`,
     *         `USER_NOT_AUTHENTICATED`, or `UNKNOWN`.
     */
    open fun sign(
        privateKey: PrivateKey,
        plainTextBytes: ByteArray,
        signatureAlgorithm: String = RsaTransformation.DEFAULT_KEYSTORE_SIGNATURE_ALGORITHM,
    ): ByteArray = operation.sign(
        privateKey = privateKey,
        plainTextBytes = plainTextBytes,
        signatureAlgorithm = signatureAlgorithm,
    )

    /**
     * Verifies [signatureBytes] for [plainTextBytes] with an Android Keystore RSA public key.
     *
     * Returns `false` when the signature does not match. Bad setup throws [CryptoVaultException].
     *
     * @param publicKey Matching Keystore public key.
     * @param signatureBytes Signature from [sign].
     * @param plainTextBytes Same data that was signed.
     * @param signatureAlgorithm Same algorithm used for signing. Default `"SHA256withRSA/PSS"`.
     * @return `true` when the signature is valid.
     * @throws CryptoVaultException with code `UNKNOWN` when verification cannot be set up.
     */
    open fun verify(
        publicKey: PublicKey,
        signatureBytes: ByteArray,
        plainTextBytes: ByteArray,
        signatureAlgorithm: String = RsaTransformation.DEFAULT_KEYSTORE_SIGNATURE_ALGORITHM,
    ): Boolean = operation.verify(
        publicKey = publicKey,
        signatureBytes = signatureBytes,
        plainTextBytes = plainTextBytes,
        signatureAlgorithm = signatureAlgorithm,
    )
}

