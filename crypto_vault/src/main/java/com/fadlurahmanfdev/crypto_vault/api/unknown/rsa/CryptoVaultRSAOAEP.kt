package com.fadlurahmanfdev.crypto_vault.api.unknown.rsa

import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaOaepOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/**
 * RSA-OAEP key wrapping, with keys held by the caller. Prefer `CryptoVaultHPKE` when both sides support it,
 * and use this class when a peer requires RSA. Prefer [CryptoVaultRSAOAEPAndroidKeyStore] when the private key
 * can stay on the device.
 *
 * RSA does not encrypt your data. It wraps a small secret: make a random 32-byte key with
 * `CryptoVaultAES.generateKey`, encrypt your data with `CryptoVaultAES`, and wrap that key here with
 * [wrapKey].
 *
 * Scheme, written as Java names, for the other side: `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` with
 * `OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)`. The MGF1 digest
 * is SHA-1 because every Android Keystore supports it. The label is empty. The wrapped key has exactly the
 * size of the modulus: 384 bytes for a 3072-bit key.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 2048 to 4096 bits, exponent 65537. Anything else is
 *   `INVALID_KEY`.
 * - Private key: PKCS#8 DER.
 *
 * What this class does (flow):
 * - Wraps and unwraps with the one scheme above. It returns only the wrapped bytes and adds nothing to them.
 * - Checks the key (encoding, 2048 to 4096 bits, exponent) and refuses a secret longer than the modulus size
 *   minus 66 bytes.
 * - Gives the same `INTEGRITY_CHECK_FAILED`, with the same message, for a wrong key, a changed byte and a wrong
 *   length.
 *
 * Your app decides (contract):
 * - How the wrapped key and the AES payload are packed, and what you bind into the AES `aadBytes` (a label for
 *   the flow, a key ID, an identifier).
 * - Where the public key of the recipient comes from. Use a source you trust, such as a pinned key or an
 *   authenticated response. Never trust a key only because it arrived with the message.
 * - A fresh random key for every message. Never wrap one key twice for two messages.
 * - What RSA does not give: forward secrecy, the identity of the sender, replay protection and a hidden length.
 *   Rotate keys, and put a message ID in the `aadBytes` of the AES payload and reject repeats.
 * - What to do after a failed unwrap: do not use any data from it, do not tell the sender why it failed, and
 *   rate-limit repeated failures.
 * - Key use. Use one key for one purpose only. Do not sign with a key that decrypts: use [CryptoVaultRSAPSS].
 * - Wiping your own private key bytes and the wrapped secret with `fill(0)`. The JCA key object that this class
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
     * Wraps [keyBytes] for the owner of [publicKeyBytes] and returns exactly the size of the modulus.
     * OAEP is not deterministic: two calls with the same input give different bytes.
     *
     * @param publicKeyBytes an RSA X.509 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     * @param keyBytes the secret to wrap, such as a 32-byte AES key. At most the modulus size minus 66 bytes
     *   (190 for a 2048-bit key, 318 for a 3072-bit key). Otherwise `INVALID_ARGUMENT`.
     */
    fun wrapKey(
        publicKeyBytes: ByteArray,
        keyBytes: ByteArray,
    ): ByteArray =
        vaultCall("wrap a key with RSA") {
            RsaOaepOps.wrap(RsaKeys.decodePublicKey(publicKeyBytes), keyBytes)
        }

    /**
     * Opens bytes from [wrapKey] and returns the secret.
     *
     * A wrong key, a changed byte and a wrong length all give the same `INTEGRITY_CHECK_FAILED`, with the same
     * message. Do not use any data from a failed call, and do not tell the sender why it failed. Rate-limit
     * repeated failures.
     *
     * @param privateKeyBytes an RSA PKCS#8 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     */
    fun unwrapKey(
        privateKeyBytes: ByteArray,
        wrappedKeyBytes: ByteArray,
    ): ByteArray =
        vaultCall("unwrap a key with RSA") {
            val privateKey = RsaKeys.decodePrivateKey(privateKeyBytes)
            RsaOaepOps.unwrap(privateKey, RsaKeys.modulusBytes(privateKey), wrappedKeyBytes)
        }

    /**
     * Returns the public key of [privateKeyBytes], in the format of `generateKey`, so an app can store only
     * the private key. Throws `INVALID_KEY` when it is not an RSA PKCS#8 key that holds the public exponent.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the RSA public key") { RsaKeys.derivePublicKey(privateKeyBytes) }
}
