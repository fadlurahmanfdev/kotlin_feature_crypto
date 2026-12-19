package com.fadlurahmanfdev.crypto_vault.api.ecdsa

import com.fadlurahmanfdev.crypto_vault.internal.EcdsaOps
import com.fadlurahmanfdev.crypto_vault.internal.P256
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * ECDSA signatures on NIST P-256 with SHA-256, with keys held by the caller. Prefer
 * [CryptoVaultECDSAAndroidKeyStore] when the private key can stay on the device. Use this class to verify a
 * signature from any key, and when the key must be stored by your app.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 91 bytes. Only P-256 is accepted.
 * - Private key: PKCS#8 DER.
 * - Signature: raw `r | s`, 64 bytes, each number big-endian and padded to 32 bytes.
 *
 * What is signed is not [sign]'s `data` alone. It is this message, where every field has a 4-byte big-endian
 * length in front: `"crypto_vault/ecdsa-p256/v1" | contextBytes | data`. Both sides must build the same
 * message, so a signature made for one context cannot be used for another.
 *
 * Rules to follow:
 * - Use one key for one purpose only. Do not use a signing key for key agreement.
 * - Get the public key of the signer from a source you trust, such as a registration that proves the signer
 *   holds the private key. Never take the key from the message you are verifying.
 * - A valid signature `(r, s)` has a twin `(r, n - s)` that is also valid. Never use signature bytes as an ID.
 * - A signature does not hide the data, and does not stop replay. Put a challenge or a message ID in the
 *   `contextBytes` or the data, and check it.
 * - Wipe your own private key bytes with `fill(0)` when you are done. The JCA key object that this class makes
 *   for one call cannot be cleared.
 */
class CryptoVaultECDSA private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultECDSA = CryptoVaultECDSA()
    }

    /** Creates a P-256 key pair. */
    fun generateKey(): CryptoVaultKeyPair =
        vaultCall("generate an ECDSA key pair") {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec("secp256r1"))
            val pair = generator.generateKeyPair()
            CryptoVaultKeyPair(pair.private.encoded, P256.canonical(pair.public as ECPublicKey).encoded)
        }

    /**
     * Signs [data] and returns 64 bytes. The nonce is made for you and cannot be set.
     *
     * @param privateKeyBytes a P-256 PKCS#8 key. Otherwise `INVALID_KEY`.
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
        vaultCall("sign with ECDSA") {
            EcdsaOps.sign(P256.decodePrivateKey(privateKeyBytes), contextBytes, data)
        }

    /**
     * Returns `true` only when [signatureBytes] is a valid signature of [data] and [contextBytes] by the
     * private key of [publicKeyBytes].
     *
     * Returns `false`, without saying why, when the signature is not 64 bytes, when `r` or `s` is `0` or not
     * smaller than the group order, or when the key, the context, the data or any byte of the signature is
     * not the one that was signed. Throws `INVALID_KEY` when [publicKeyBytes] is not a valid P-256 public key:
     * wrong curve, wrong encoding, or a point that is not on the curve.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify an ECDSA signature") {
            EcdsaOps.verify(publicKeyBytes, contextBytes, data, signatureBytes)
        }
}
