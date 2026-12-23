package com.fadlurahmanfdev.crypto_vault.api.signing

import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaKeys
import com.fadlurahmanfdev.crypto_vault.internal.rsa.RsaPssOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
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
 * What this class does (flow):
 * - Signs exactly the bytes you pass and adds nothing to them. Any standard RSA-PSS verifier can check the
 *   signature over the same bytes.
 * - Uses a random salt, so two signatures of the same message differ.
 * - Checks the key (encoding, 2048 to 4096 bits, exponent) and the length of the signature.
 * - Refuses data over 16 MiB.
 *
 * Your app decides (contract):
 * - What the signed bytes hold: a label for the flow, a key ID, an identifier, a challenge or message ID, a
 *   timestamp and the content. Bind the purpose into them, so a signature for one flow cannot be used in
 *   another.
 * - Where the public key of the signer comes from. Use a source you trust, such as a registration that proves
 *   the signer holds the private key. Never take the key from the message you are verifying.
 * - Replay. A signature does not stop it. Put a challenge or a message ID in the signed bytes, and check it.
 * - Never using signature bytes as an ID.
 * - Key use. Use one key for one purpose only. Do not sign with a key that decrypts: use
 *   [com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEP] with another key.
 * - Wiping your own private key bytes with `fill(0)`. The JCA key object that this class makes for one call
 *   cannot be cleared.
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
     * @param data the exact bytes to sign, at most 16 MiB. Otherwise `INVALID_ARGUMENT`. Sign a hash of
     *   bigger data.
     */
    fun sign(
        privateKeyBytes: ByteArray,
        data: ByteArray,
    ): ByteArray = vaultCall("sign with RSA") { RsaPssOps.sign(RsaKeys.decodePrivateKey(privateKeyBytes), data) }

    /**
     * Returns `true` only when [signatureBytes] is a valid signature of [data] by the
     * private key of [publicKeyBytes].
     *
     * Returns `false`, without saying why, when the signature does not have the size of the modulus, or when
     * the key, the data or any byte of the signature is not the one that was signed. Throws
     * `INVALID_KEY` when [publicKeyBytes] is not a valid RSA public key of 2048 to 4096 bits with exponent
     * 65537.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify an RSA signature") {
            RsaPssOps.verify(RsaKeys.decodePublicKey(publicKeyBytes), data, signatureBytes)
        }

    /**
     * Returns the public key of [privateKeyBytes], in the format of `generateKey`, so an app can store only
     * the private key. Throws `INVALID_KEY` when it is not an RSA PKCS#8 key that holds the public exponent.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the RSA public key") { RsaKeys.derivePublicKey(privateKeyBytes) }
}
