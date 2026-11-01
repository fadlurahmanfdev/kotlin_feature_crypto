package com.fadlurahmanfdev.crypto_vault.api.ec

import com.fadlurahmanfdev.crypto_vault.domain.contracts.ECOperation
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.ec.DefaultECOperation
import com.fadlurahmanfdev.crypto_vault.internal.ec.EcTransformation
import java.security.KeyPair
import javax.crypto.SecretKey

/**
 * Software elliptic-curve vault for ECDSA signing, ECIES hybrid encryption, and ECDH key exchange.
 *
 * Keys use NIST P-256 (`secp256r1`). AES-GCM inside ECIES is done by
 * [com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES].
 *
 * For Android Keystore EC keys, use [CryptoVaultECAndroidKeyStore].
 *
 * Use [create] for the default implementation.
 */
open class CryptoVaultEC internal constructor(
    private val operation: ECOperation,
) {

    companion object {
        /**
         * Creates a [CryptoVaultEC] with the default software implementation.
         */
        fun create(): CryptoVaultEC {
            return CryptoVaultEC(
                operation = DefaultECOperation.create(),
            )
        }
    }

    /**
     * Generates a software EC P-256 key pair.
     *
     * @return Exportable EC key pair. Private key is PKCS#8 encoded; public key is X.509 encoded.
     * @throws CryptoVaultException with code `UNKNOWN` when generation fails.
     */
    open fun generateKey(): KeyPair = operation.generateKey()

    /**
     * Signs [plainTextBytes] with raw EC private key bytes.
     *
     * @param privateKeyBytes PKCS#8 encoded EC private key (for example `key.private.encoded`).
     * @param plainTextBytes Data to sign (any bytes; not limited to UTF-8 text).
     * @param signatureAlgorithm JCA signature name. Default and preferred value is
     *        `"SHA256withECDSA"`. Other Android/JCA ECDSA names may work; unsupported names fail.
     * @return Signature bytes.
     * @throws CryptoVaultException with code `UNKNOWN` when signing fails.
     */
    open fun generateSignature(
        privateKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
        signatureAlgorithm: String = EcTransformation.SIGNATURE_ALGORITHM,
    ): ByteArray = operation.generateSignature(
        privateKeyBytes = privateKeyBytes,
        plainTextBytes = plainTextBytes,
        signatureAlgorithm = signatureAlgorithm,
    )

    /**
     * Verifies [signatureBytes] for [plainTextBytes] with raw EC public key bytes.
     *
     * Returns `false` when the signature does not match. Bad setup throws [CryptoVaultException].
     *
     * @param publicKeyBytes X.509 encoded EC public key (for example `key.public.encoded`).
     * @param signatureBytes Signature from [generateSignature].
     * @param plainTextBytes Same data that was signed.
     * @param signatureAlgorithm Same algorithm used for signing. Default `"SHA256withECDSA"`.
     * @return `true` when the signature is valid.
     * @throws CryptoVaultException with code `UNKNOWN` when verification cannot be set up.
     */
    open fun verifySignature(
        publicKeyBytes: ByteArray,
        signatureBytes: ByteArray,
        plainTextBytes: ByteArray,
        signatureAlgorithm: String = EcTransformation.SIGNATURE_ALGORITHM,
    ): Boolean = operation.verifySignature(
        publicKeyBytes = publicKeyBytes,
        signatureBytes = signatureBytes,
        plainTextBytes = plainTextBytes,
        signatureAlgorithm = signatureAlgorithm,
    )

    /**
     * Encrypts [plainTextBytes] for a recipient public key (ECIES-style hybrid encryption).
     *
     * Steps: make a one-time (ephemeral) P-256 key → ECDH with the recipient public key →
     * HKDF-SHA256 → AES-256-GCM via CryptoVaultAES → pack one byte envelope.
     *
     * Envelope layout:
     * `[4-byte big-endian ephemeral public key length][ephemeral public key][12-byte IV][ciphertext+tag]`.
     *
     * @param recipientPublicKeyBytes X.509 encoded recipient EC public key.
     * @param plainTextBytes Data to encrypt.
     * @return Packed envelope bytes. Store and send this whole array; decrypt needs the matching
     *         recipient private key.
     * @throws CryptoVaultException with code `UNKNOWN` when packing or crypto fails.
     */
    open fun encrypt(
        recipientPublicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
    ): ByteArray = operation.encrypt(
        recipientPublicKeyBytes = recipientPublicKeyBytes,
        plainTextBytes = plainTextBytes,
    )

    /**
     * Decrypts an envelope from [encrypt].
     *
     * @param recipientPrivateKeyBytes PKCS#8 encoded recipient EC private key.
     * @param encryptedBytes Full envelope from [encrypt] (not ciphertext alone).
     * @return Decrypted plaintext bytes.
     * @throws CryptoVaultException with code `INTEGRITY_CHECK_FAILED` when GCM detects tampering,
     *         or `UNKNOWN` when the envelope is invalid or decrypt fails.
     */
    open fun decrypt(
        recipientPrivateKeyBytes: ByteArray,
        encryptedBytes: ByteArray,
    ): ByteArray = operation.decrypt(
        recipientPrivateKeyBytes = recipientPrivateKeyBytes,
        encryptedBytes = encryptedBytes,
    )

    /**
     * Runs ECDH and returns the raw shared secret bytes.
     *
     * Use this for Alice/Bob key exchange. For one-shot encrypt-to-public-key, prefer [encrypt].
     *
     * @param ephemeralPrivateKeyBytes PKCS#8 encoded local EC private key.
     * @param recipientPublicKeyBytes X.509 encoded remote EC public key.
     * @return Shared secret bytes (not an AES key yet; pass to [deriveAESKey]).
     * @throws CryptoVaultException with code `UNKNOWN` when agreement fails.
     */
    open fun generateSharedSecret(
        ephemeralPrivateKeyBytes: ByteArray,
        recipientPublicKeyBytes: ByteArray,
    ): ByteArray = operation.generateSharedSecret(
        ephemeralPrivateKeyBytes = ephemeralPrivateKeyBytes,
        recipientPublicKeyBytes = recipientPublicKeyBytes,
    )

    /**
     * Turns an ECDH shared secret into a 256-bit AES key with HKDF-SHA256.
     *
     * Both sides must use the same [saltBytes] and [infoBytes] to get the same key.
     *
     * @param sharedSecretBytes Output of [generateSharedSecret].
     * @param saltBytes Optional salt. Default is empty bytes. Use a shared random salt when you can.
     * @param infoBytes Context string for domain separation. Default is
     *        `"CryptoVaultEC-AES-256-GCM"` as UTF-8 bytes. Change only if both sides agree.
     * @return AES [SecretKey] (32 bytes). Use with
     *         [com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES].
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
