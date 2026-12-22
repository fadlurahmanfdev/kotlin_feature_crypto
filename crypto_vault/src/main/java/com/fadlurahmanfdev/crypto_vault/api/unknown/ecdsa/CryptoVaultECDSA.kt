package com.fadlurahmanfdev.crypto_vault.api.unknown.ecdsa

import com.fadlurahmanfdev.crypto_vault.internal.ecdh.P256KeyDerivation
import com.fadlurahmanfdev.crypto_vault.internal.ecdsa.EcdsaOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.P256
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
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
 * - Signature: raw `r | s`, 64 bytes, each number big-endian and padded to 32 bytes. This is the form that JWS
 *   `ES256` (RFC 7518) uses.
 *
 * What this class does (flow):
 * - Signs exactly the bytes you pass and adds nothing to them. Any standard P-256 ECDSA (SHA-256) verifier can
 *   check the signature over the same bytes, once the signature is in the form that verifier reads.
 * - Makes the nonce for you and never takes one.
 * - Rejects a signature that is not 64 bytes, or whose `r` or `s` is `0` or not smaller than the group order, and
 *   rejects a public key that is not a valid P-256 key.
 * - Refuses data over 16 MiB.
 *
 * Your app decides (contract):
 * - The wire form of the signature. This class gives and takes raw `r | s` only. Java `Signature`, OpenSSL,
 *   X.509 and WebAuthn use ASN.1 DER (a `SEQUENCE` of two `INTEGER`s). Convert in your app when your protocol
 *   needs it. The sample app shows a strict converter.
 * - What the signed bytes hold: a label for the flow, a key ID, an identifier, a challenge or message ID, a
 *   timestamp and the content. Bind the purpose into them, so a signature for one flow cannot be used in
 *   another.
 * - Where the public key of the signer comes from. Use a source you trust, such as a registration that proves
 *   the signer holds the private key. Never take the key from the message you are verifying.
 * - Replay. A signature does not stop it. Put a challenge or a message ID in the signed bytes, and check it.
 * - Never using signature bytes as an ID. A valid signature `(r, s)` has a twin `(r, n - s)` that is also valid.
 * - Key use. Use one key for one purpose only, and do not use a signing key for key agreement.
 * - Wiping your own private key bytes with `fill(0)`. The JCA key object that this class makes for one call
 *   cannot be cleared.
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
     * @param data the exact bytes to sign, at most 16 MiB. Otherwise `INVALID_ARGUMENT`. Sign a hash of
     *   bigger data.
     */
    fun sign(
        privateKeyBytes: ByteArray,
        data: ByteArray,
    ): ByteArray = vaultCall("sign with ECDSA") { EcdsaOps.sign(P256.decodePrivateKey(privateKeyBytes), data) }

    /**
     * Returns `true` only when [signatureBytes] is a valid signature of [data] by the
     * private key of [publicKeyBytes].
     *
     * Returns `false`, without saying why, when the signature is not 64 bytes, when `r` or `s` is `0` or not
     * smaller than the group order, or when the key, the data or any byte of the signature is not the one
     * that was signed. Throws `INVALID_KEY` when [publicKeyBytes] is not a valid P-256 public key:
     * wrong curve, wrong encoding, or a point that is not on the curve.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean = vaultCall("verify an ECDSA signature") { EcdsaOps.verify(publicKeyBytes, data, signatureBytes) }

    /**
     * Returns the public key of [privateKeyBytes], in the format of `generateKey`, so an app can store only
     * the private key. Throws `INVALID_KEY` when it is not a P-256 PKCS#8 key.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the ECDSA public key") { P256KeyDerivation.derivePublicKey(privateKeyBytes) }
}
