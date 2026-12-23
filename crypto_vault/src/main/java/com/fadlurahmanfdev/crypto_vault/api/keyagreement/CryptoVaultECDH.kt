package com.fadlurahmanfdev.crypto_vault.api.keyagreement

import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.internal.ecdh.EcdhOps
import com.fadlurahmanfdev.crypto_vault.internal.ecdh.P256KeyDerivation
import com.fadlurahmanfdev.crypto_vault.internal.shared.P256
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/**
 * ECDH key agreement on NIST P-256, then HKDF-SHA256, with keys held by the caller. Both sides get the same
 * 32-byte AES key. Use it with `CryptoVaultAES`. Use [com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE]
 * instead when you only need to encrypt one message to a public key.
 *
 * ECDH is the idea, and the curve is the choice. This class uses P-256. Use [CryptoVaultX25519] for the same
 * agreement on X25519. Use P-256 when a peer requires it, or when the private key must live in StrongBox or in
 * Keystore on Android 12 (API 31 and 32): see [CryptoVaultECDHAndroidKeyStore]. One key, one curve: a key of
 * the other class is `INVALID_KEY`.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 91 bytes. Only P-256 is accepted.
 * - Private key: PKCS#8 DER.
 *
 * What this class does (flow):
 * - Agrees on a secret with the peer, derives a 32-byte key with HKDF-SHA256 (RFC 5869) and returns only the
 *   key. The raw shared secret is never returned.
 * - Uses the `saltBytes` and `infoBytes` you pass as they are, and adds nothing. An empty salt means 32 zero
 *   bytes, as RFC 5869 says.
 * - Checks the peer public key (curve, encoding, on the curve) and that your public key belongs to your private
 *   key.
 *
 * Your app decides (contract):
 * - What `infoBytes` and `saltBytes` hold: a label for the flow, both public keys in a fixed order (initiator
 *   first, never sorted by value), a role, a purpose. Both sides must pass the same bytes, or they derive
 *   different keys. Use a different `infoBytes` for every key you derive, for example one for each direction.
 * - Who the other side is. Agreement does not tell you. Get the peer's public key from a source you trust, or
 *   verify a signature on it, and authenticate each party separately, for example with [CryptoVaultECDSA].
 * - The lifetime of key pairs. Any pair from [generateKey] can be used once and dropped, or kept for many
 *   exchanges. A new pair for every exchange gives forward secrecy.
 * - Key use. Use one key pair for key agreement only, not for signing. Use each derived key for one purpose, and
 *   change it after a message count and a lifetime that you set.
 * - Wiping your own private key bytes and the derived key with `fill(0)`. The JCA key object that this class
 *   makes for one call cannot be cleared.
 */
class CryptoVaultECDH private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultECDH = CryptoVaultECDH()
    }

    /** Creates a P-256 key pair from a secure random source. */
    fun generateKey(): CryptoVaultKeyPair =
        vaultCall("generate an ECDH key pair") {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec("secp256r1"))
            val pair = generator.generateKeyPair()
            CryptoVaultKeyPair(pair.private.encoded, P256.canonical(pair.public as ECPublicKey).encoded)
        }

    /**
     * Agrees on a secret with the peer, derives a 32-byte AES key with HKDF-SHA256 and returns it. The raw
     * shared secret is never returned.
     *
     * @param keyPair your own key pair. Throws `INVALID_KEY` when it is not a P-256 pair or when the public
     *   key does not belong to the private key.
     * @param peerPublicKeyBytes the peer's public key. Throws `INVALID_KEY` when it is not a valid P-256 key:
     *   wrong curve, wrong encoding, or a point that is not on the curve.
     * @param infoBytes the HKDF `info`, such as the bytes of a label, both public keys and the purpose of the
     *   key. It is not secret, but both sides must pass the same bytes. It may be empty, but a different value
     *   for every key is the safe use.
     * @param saltBytes optional. A fixed value for the flow, such as its name. Both sides must pass the same
     *   bytes. The peer must not be able to choose it. Empty means 32 zero bytes (RFC 5869).
     */
    fun deriveAESKey(
        keyPair: CryptoVaultKeyPair,
        peerPublicKeyBytes: ByteArray,
        infoBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("derive a key with ECDH") {
            val privateKey = P256.decodePrivateKey(keyPair.privateKeyBytes)
            EcdhOps.requireMatchingPair(privateKey, P256.decodePublicKey(keyPair.publicKeyBytes))
            EcdhOps.deriveKey(KeyAgreement.getInstance("ECDH"), privateKey, peerPublicKeyBytes, saltBytes, infoBytes)
        }

    /**
     * Returns the public key of [privateKeyBytes], in the format of `generateKey`, so an app can store only
     * the private key. Throws `INVALID_KEY` when it is not a P-256 PKCS#8 key.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the ECDH public key") { P256KeyDerivation.derivePublicKey(privateKeyBytes) }
}
