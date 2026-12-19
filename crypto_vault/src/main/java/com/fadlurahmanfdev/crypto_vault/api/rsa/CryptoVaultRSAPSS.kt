package com.fadlurahmanfdev.crypto_vault.api.rsa

import com.fadlurahmanfdev.crypto_vault.internal.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.RsaPssOps
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/**
 * RSA signatures with PSS, with keys held by the caller. Prefer `CryptoVaultED25519` or `CryptoVaultECDSA`
 * when both sides support them, and use this class when a peer requires RSA. Prefer
 * [CryptoVaultRSAPSSAndroidKeyStore] when the private key can stay on the device. Use this class to verify a
 * signature from any key, and when the key must be stored by your app.
 *
 * Scheme: RSASSA-PSS (RFC 8017) with SHA-256, MGF1 with SHA-256 and a 32-byte salt. PKCS#1 v1.5 signatures
 * are not supported.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 2048 to 4096 bits, exponent 65537. Anything else is
 *   `INVALID_KEY`.
 * - Private key: PKCS#8 DER.
 * - Signature: exactly the size of the modulus, for example 384 bytes for a 3072-bit key.
 *
 * What is signed is not [sign]'s `data` alone. It is this message, where every field has a 4-byte big-endian
 * length in front: `"crypto_vault/rsa-pss/v1" | contextBytes | data`. Both sides must build the same message,
 * so a signature made for one context cannot be used for another.
 *
 * Rules to follow:
 * - Use one key for one purpose only. Do not sign with a key that decrypts: use [CryptoVaultRSAOAEP] with
 *   another key.
 * - Get the public key of the signer from a source you trust, such as a registration that proves the signer
 *   holds the private key. Never take the key from the message you are verifying.
 * - PSS uses a random salt, so two signatures of the same message differ. Never use signature bytes as an ID.
 * - A signature does not hide the data, and does not stop replay. Put a challenge or a message ID in the
 *   `contextBytes` or the data, and check it.
 * - Wipe your own private key bytes with `fill(0)` when you are done. The JCA key object that this class
 *   makes for one call cannot be cleared.
 */
class CryptoVaultRSAPSS private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultRSAPSS = CryptoVaultRSAPSS()
    }

    /**
     * Creates an RSA key pair. Generation takes seconds on a phone: do it once, off the main thread.
     *
     * @param keySize 2048, 3072 (default) or 4096. Anything else is `INVALID_KEY_SIZE`.
     */
    fun generateKey(keySize: Int = RsaKeys.DEFAULT_KEY_SIZE): CryptoVaultKeyPair =
        vaultCall("generate an RSA key pair") { RsaKeys.generate(keySize) }

    /**
     * Signs [data] and returns a signature of the size of the modulus.
     *
     * @param privateKeyBytes an RSA PKCS#8 key of 2048 to 4096 bits. Otherwise `INVALID_KEY`.
     * @param contextBytes required and not empty. Context that your app chooses to say what the signature is
     *   for, such as `"com.example.login/v1/key-17/challenge-8f3a"`. It is not secret and it is not stored in
     *   the signature, but [verify] needs the same bytes.
     * @param data at most 16 MiB. Otherwise `INVALID_ARGUMENT`. Sign a hash of bigger data.
     */
    fun sign(
        privateKeyBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with RSA") {
            RsaPssOps.sign(RsaKeys.decodePrivateKey(privateKeyBytes), contextBytes, data)
        }

    /**
     * Returns `true` only when [signatureBytes] is a valid signature of [data] and [contextBytes] by the
     * private key of [publicKeyBytes].
     *
     * Returns `false`, without saying why, when the signature does not have the size of the modulus, or when
     * the key, the context, the data or any byte of the signature is not the one that was signed. Throws
     * `INVALID_KEY` when [publicKeyBytes] is not a valid RSA public key of 2048 to 4096 bits with exponent
     * 65537.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify an RSA signature") {
            RsaPssOps.verify(RsaKeys.decodePublicKey(publicKeyBytes), contextBytes, data, signatureBytes)
        }
}
