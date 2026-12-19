package com.fadlurahmanfdev.crypto_vault.api.ecdh

import com.fadlurahmanfdev.crypto_vault.internal.EcdhOps
import com.fadlurahmanfdev.crypto_vault.internal.P256
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/**
 * ECDH key agreement on NIST P-256, then HKDF-SHA256, with keys held by the caller. Both sides get the same
 * 32-byte AES key. Use it with `CryptoVaultAES`. Use [com.fadlurahmanfdev.crypto_vault.api.hpke.CryptoVaultHPKE]
 * instead when you only need to encrypt one message to a public key.
 *
 * Formats:
 * - Public key: X.509 SubjectPublicKeyInfo DER, 91 bytes. Only P-256 is accepted.
 * - Private key: PKCS#8 DER.
 *
 * The key is derived with HKDF-SHA256 (RFC 5869) from the shared secret, with the `saltBytes` and `infoBytes`
 * you pass, and nothing else is added. What `infoBytes` holds (a label for the flow, both public keys in a
 * fixed order, a role, a purpose) is the contract between you and the peer, and it is yours to define. Both
 * sides must pass the same bytes, or they derive different keys.
 *
 * Rules to follow:
 * - Agreement does not tell you who the other side is. Get the peer's public key from a source you trust, or
 *   verify a signature on it, and authenticate the sender separately, for example with [CryptoVaultECDSA].
 * - The sender makes a new key pair for every exchange with [generateKey] and drops it after the agreement.
 * - Use one key pair for key agreement only. Do not use it for signing.
 * - Use a different `infoBytes` for every key you derive, for example one for each direction, and put both
 *   public keys in it in a fixed order (initiator first, never sorted by value). This library does not do it
 *   for you.
 * - Use each derived key for one purpose, and change it after a message count and a lifetime that you set.
 * - Wipe your own private key bytes and the derived key with `fill(0)` when you are done. The JCA key object
 *   that this class makes for one call cannot be cleared.
 */
class CryptoVaultECDH private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultECDH = CryptoVaultECDH()
    }

    /** Creates a P-256 key pair. Make a new one for every exchange. */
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
}
