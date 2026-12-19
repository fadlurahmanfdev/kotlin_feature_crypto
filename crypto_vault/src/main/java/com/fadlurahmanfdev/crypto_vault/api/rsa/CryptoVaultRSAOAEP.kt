package com.fadlurahmanfdev.crypto_vault.api.rsa

import com.fadlurahmanfdev.crypto_vault.internal.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.RsaOaepOps
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/**
 * RSA encryption for a recipient, with keys held by the caller. Prefer `CryptoVaultHPKE` when both sides
 * support it, and use this class when a peer requires RSA. Prefer [CryptoVaultRSAOAEPAndroidKeyStore] when the
 * private key can stay on the device.
 *
 * RSA does not encrypt your data. For every message this class makes a new random AES-256 key, encrypts the
 * data with it (AES-GCM), and wraps that key with RSA-OAEP. The payload is
 * `| version (1) | wrapped key (modulus size) | AES payload |`, where the AES payload is
 * `| version (1) | nonce (12) | cipher text | tag (16) |`. The wrapped key has exactly the size of the modulus:
 * 384 bytes for a 3072-bit key.
 *
 * Contract for the other side, written as Java names:
 * - Wrap: `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` with `OAEPParameterSpec("SHA-256", "MGF1",
 *   MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)`. The MGF1 digest is SHA-1 because every Android
 *   Keystore supports it. The label is empty.
 * - The AES `aad` is `"crypto_vault/rsa-oaep/v1" | wrapped key | aadBytes`, where every field has a 4-byte
 *   big-endian length in front.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 2048 to 4096 bits, exponent 65537. Anything else is
 *   `INVALID_KEY`.
 * - Private key: PKCS#8 DER.
 *
 * Rules to follow:
 * - Use one key for one purpose only. Do not sign with a key that decrypts: use [CryptoVaultRSAPSS].
 * - Get the public key of the recipient from a source you trust, such as a pinned key or an authenticated
 *   response. Never trust a key only because it arrived with the message.
 * - Put what the message is for in [encrypt]'s `aadBytes` (a flow label, a key ID, an identifier). It is not
 *   secret and it is not stored in the payload, but [decrypt] needs the same bytes.
 * - RSA does not give forward secrecy, does not say who sent the message, does not stop replay and does not
 *   hide the length. Rotate keys, and put a message ID in `aadBytes` and reject repeats.
 * - Wipe your own private key bytes and plain text with `fill(0)` when you are done. The JCA key object that
 *   this class makes for one call cannot be cleared.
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
     * Encrypts [plainTextBytes] for the owner of [publicKeyBytes].
     *
     * @param publicKeyBytes an RSA X.509 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     * @param plainTextBytes at most 16 MiB. Otherwise `INVALID_ARGUMENT`. Split bigger data.
     * @param aadBytes required and not empty. What the message is for. [decrypt] needs the same bytes.
     */
    fun encrypt(
        publicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray =
        vaultCall("encrypt with RSA") {
            RsaOaepOps.encrypt(RsaKeys.decodePublicKey(publicKeyBytes), plainTextBytes, aadBytes)
        }

    /**
     * Opens a payload from [encrypt].
     *
     * A wrong key, a wrong [aadBytes], a changed byte, a wrong length and an unknown version all give the same
     * `INTEGRITY_CHECK_FAILED`, with the same message. Do not use any data from a failed call, and do not tell
     * the sender why it failed. Rate-limit repeated failures.
     *
     * @param privateKeyBytes an RSA PKCS#8 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     */
    fun decrypt(
        privateKeyBytes: ByteArray,
        payloadBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray =
        vaultCall("decrypt with RSA") {
            val privateKey = RsaKeys.decodePrivateKey(privateKeyBytes)
            RsaOaepOps.decrypt(privateKey, RsaKeys.modulusBytes(privateKey), payloadBytes, aadBytes)
        }
}
