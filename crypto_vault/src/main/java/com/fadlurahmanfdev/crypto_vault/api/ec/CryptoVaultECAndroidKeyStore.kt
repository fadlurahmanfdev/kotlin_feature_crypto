package com.fadlurahmanfdev.crypto_vault.api.ec

import android.security.keystore.KeyGenParameterSpec
import com.fadlurahmanfdev.crypto_vault.domain.contracts.ECDHAndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.ec.DefaultECAndroidKeyStoreOperation
import com.fadlurahmanfdev.crypto_vault.internal.ec.EcTransformation
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import javax.crypto.SecretKey

/**
 * Android Keystore EC vault for P-256 keys used with ECDSA and ECDH.
 *
 * Private key bytes never leave the Keystore, so this class has no ECIES `encrypt`/`decrypt`.
 * Typical flow: [generateSharedSecret] → [deriveAESKey] → encrypt data with
 * [com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES].
 *
 * Key purposes default to `SIGN | VERIFY | AGREE_KEY`.
 *
 * Use [create] for the default implementation.
 */
open class CryptoVaultECAndroidKeyStore internal constructor(
    private val operation: ECDHAndroidKeyStoreOperation,
) {
    companion object {
        /**
         * Creates a [CryptoVaultECAndroidKeyStore] with the default Keystore implementation.
         */
        fun create(): CryptoVaultECAndroidKeyStore {
            return CryptoVaultECAndroidKeyStore(
                operation = DefaultECAndroidKeyStoreOperation.create(),
            )
        }
    }

    /**
     * Loads an EC [KeyPair] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias used when the key was generated. Must match an existing entry.
     * @return Keystore-backed EC key pair.
     * @throws CryptoVaultException with code `KEY_NOT_FOUND` when the alias does not exist,
     *         or `KEY_TYPE_MISMATCH` when the entry is not an EC key.
     */
    open fun getKey(keyStoreAlias: String): KeyPair = operation.getKey(keyStoreAlias)

    /**
     * Generates an EC P-256 key pair inside Android Keystore.
     *
     * Defaults: curve `secp256r1`, purposes `SIGN|VERIFY|AGREE_KEY`, digests SHA-256 and SHA-512,
     * StrongBox off.
     *
     * @param keyStoreAlias Unique alias for the key entry.
     * @param strongBoxBacked When `true` on API 28+, requests StrongBox. Throws
     *        `STRONG_BOX_NOT_SUPPORTED` when StrongBox is unavailable.
     * @param keyGenParameterSpecBuilder Extra [KeyGenParameterSpec.Builder] options after library
     *        defaults (for example `setUserAuthenticationRequired(true)`).
     * @return Non-exportable Android Keystore [KeyPair].
     * @throws CryptoVaultException with code `STRONG_BOX_NOT_SUPPORTED` or `UNKNOWN`.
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
     * Runs ECDH with Keystore (or other) private/public key objects.
     *
     * @param ephemeralPrivateKey Local private key (often from [generateKey] / [getKey]).
     * @param recipientPublicKey Remote public key (Keystore or software).
     * @return Shared secret bytes. Pass to [deriveAESKey].
     * @throws CryptoVaultException with code `UNKNOWN` when agreement fails.
     */
    open fun generateSharedSecret(
        ephemeralPrivateKey: PrivateKey,
        recipientPublicKey: PublicKey,
    ): ByteArray = operation.generateSharedSecret(
        ephemeralPrivateKey = ephemeralPrivateKey,
        recipientPublicKey = recipientPublicKey,
    )

    /**
     * Turns an ECDH shared secret into a 256-bit AES key with HKDF-SHA256.
     *
     * Both sides must use the same [saltBytes] and [infoBytes].
     *
     * @param sharedSecretBytes Output of [generateSharedSecret].
     * @param saltBytes Optional salt. Default is empty bytes.
     * @param infoBytes Context string for domain separation. Default is
     *        `"CryptoVaultEC-AES-256-GCM"` as UTF-8 bytes.
     * @return AES [SecretKey] (32 bytes) for use with CryptoVaultAES.
     * @throws CryptoVaultException with code `UNKNOWN` when derivation fails.
     */
    open fun deriveAESKey(
        sharedSecretBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
        infoBytes: ByteArray = EcTransformation.defaultHkdfInfoBytes(),
    ): SecretKey = operation.deriveAESKey(
        sharedSecretBytes = sharedSecretBytes,
        saltBytes = saltBytes,
        infoBytes = infoBytes,
    )
}
