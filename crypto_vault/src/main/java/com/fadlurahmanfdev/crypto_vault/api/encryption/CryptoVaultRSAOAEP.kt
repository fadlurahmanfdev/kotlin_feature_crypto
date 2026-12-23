package com.fadlurahmanfdev.crypto_vault.api.encryption

import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaOaepOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/**
 * RSA-OAEP encryption (RFC 8017, RSAES-OAEP) of a short message, with keys held by the caller. Prefer
 * `CryptoVaultHPKE` when both sides support it, and use this class when a peer requires RSA. Prefer
 * [CryptoVaultRSAOAEPAndroidKeyStore] when the private key can stay on the device.
 *
 * Scheme, written as Java names, for the other side: `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` with
 * `OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)`.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 2048 to 4096 bits, exponent 65537. Anything else is
 *   `INVALID_KEY`.
 * - Private key: PKCS#8 DER.
 * - Encrypted bytes: exactly the size of the modulus, 384 bytes for a 3072-bit key.
 *
 * What this class does (flow):
 *
 * Needed by RSA-OAEP itself:
 * - Uses one fixed set of parameters: OAEP hash SHA-256, MGF1 hash SHA-1 and an empty label. Both sides must use
 *   the same set. The MGF1 hash is SHA-1 because every Android Keystore supports it. The label is optional in
 *   RFC 8017. It is always empty here, because Android Keystore accepts only an empty one.
 * - Encrypts at most the modulus size minus 66 bytes (RFC 8017, section 7.1.1): 190 bytes for a 2048-bit key and
 *   318 for a 3072-bit key. More is `INVALID_ARGUMENT`.
 * - Returns exactly the size of the modulus. The bytes differ on every call, because OAEP pads with random bytes.
 *
 * Added for safety, not needed by the math:
 * - Checks the key before use: encoding, 2048 to 4096 bits and exponent 65537.
 * - Gives the same `INTEGRITY_CHECK_FAILED`, with the same message, for a wrong key, a changed byte and a wrong
 *   length, so that the error cannot be used as an oracle (Manger's attack on OAEP).
 * - Returns only the encrypted bytes. It adds no version, key ID or label.
 *
 * Your app decides (contract):
 * - What the message is. OAEP is too short for your data, so the usual use is to encrypt a fresh random 32-byte
 *   key made with `CryptoVaultAES.generateKey`, and to encrypt the data with `CryptoVaultAES`. In that case:
 *   use a new key for every message, check that the decrypted key has 32 bytes before you use it, and decide how
 *   the encrypted key and the AES payload are packed and what goes into the AES `aadBytes`. RSA-OAEP has no
 *   `aad` of its own.
 * - Where the public key of the recipient comes from. Use a source you trust, such as a pinned key or an
 *   authenticated response. Never trust a key only because it arrived with the message.
 * - What RSA does not give: forward secrecy, the identity of the sender, replay protection and a hidden length.
 *   Rotate keys, and put a message ID in the `aadBytes` of the AES payload and reject repeats.
 * - What to do after a failed [decrypt]: do not use any data from it, do not tell the sender why it failed, and
 *   rate-limit repeated failures.
 * - Key use. Use one key for one purpose only. Do not sign with a key that decrypts: use
 *   [com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSS].
 * - Wiping your own private key bytes and decrypted bytes with `fill(0)`. The JCA key object that this class
 *   makes for one call cannot be cleared.
 */
class CryptoVaultRSAOAEP private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultRSAOAEP = CryptoVaultRSAOAEP()
    }

    /**
     * Creates an RSA key pair. Generation takes seconds on a phone: do it once, off the main thread.
     *
     * @param keySize 2048, 3072 (default) or 4096. Anything else is `INVALID_KEY_SIZE`.
     */
    fun generateKey(keySize: Int = RsaKeys.DEFAULT_KEY_SIZE): CryptoVaultKeyPair =
        vaultCall("generate an RSA key pair") { RsaKeys.generate(keySize) }

    /**
     * Encrypts [plainTextBytes] for the owner of [publicKeyBytes] and returns exactly the size of the modulus.
     * OAEP is not deterministic: two calls with the same input give different bytes.
     *
     * @param publicKeyBytes an RSA X.509 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     * @param plainTextBytes at most the modulus size minus 66 bytes (190 for a 2048-bit key, 318 for a 3072-bit
     *   key). Otherwise `INVALID_ARGUMENT`.
     */
    fun encrypt(
        publicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
    ): ByteArray =
        vaultCall("encrypt with RSA-OAEP") {
            RsaOaepOps.encrypt(RsaKeys.decodePublicKey(publicKeyBytes), plainTextBytes)
        }

    /**
     * Opens bytes from [encrypt] and returns the plain text.
     *
     * A wrong key, a changed byte and a wrong length all give the same `INTEGRITY_CHECK_FAILED`, with the same
     * message. Do not use any data from a failed call, and do not tell the sender why it failed. Rate-limit
     * repeated failures.
     *
     * @param privateKeyBytes an RSA PKCS#8 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     */
    fun decrypt(
        privateKeyBytes: ByteArray,
        encryptedBytes: ByteArray,
    ): ByteArray =
        vaultCall("decrypt with RSA-OAEP") {
            val privateKey = RsaKeys.decodePrivateKey(privateKeyBytes)
            RsaOaepOps.decrypt(privateKey, RsaKeys.modulusBytes(privateKey), encryptedBytes)
        }

    /**
     * Returns the public key of [privateKeyBytes], in the format of `generateKey`, so an app can store only
     * the private key. Throws `INVALID_KEY` when it is not an RSA PKCS#8 key that holds the public exponent.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the RSA public key") { RsaKeys.derivePublicKey(privateKeyBytes) }
}
