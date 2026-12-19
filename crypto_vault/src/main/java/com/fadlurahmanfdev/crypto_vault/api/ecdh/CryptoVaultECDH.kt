package com.fadlurahmanfdev.crypto_vault.api.ecdh

import com.fadlurahmanfdev.crypto_vault.internal.EcdhOps
import com.fadlurahmanfdev.crypto_vault.internal.EcdhRequest
import com.fadlurahmanfdev.crypto_vault.internal.P256
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.ECDHRole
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
 * The key is derived with HKDF-SHA256. Its `info` is, with a 4-byte big-endian length in front of every
 * field: `"crypto_vault/ecdh-p256/v1" | initiator public key | responder public key | contextBytes`, where the
 * public keys are 65-byte uncompressed points. This ties the key to both public keys and to your context.
 *
 * Rules to follow:
 * - Agreement does not tell you who the other side is. Get the peer's public key from a source you trust, or
 *   verify a signature on it, and authenticate the sender separately, for example with [CryptoVaultECDSA].
 * - The sender makes a new key pair for every exchange with [generateKey] and drops it after the agreement.
 * - Use one key pair for key agreement only. Do not use it for signing.
 * - Use a different `contextBytes` for every key you derive, for example one for each direction.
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
     * @param role your side of the exchange. The two sides must pass different roles.
     * @param contextBytes required and not empty. Context that your app chooses to say what the key is for,
     *   such as `"com.example.chat/v1/session-42/initiator-to-responder"`. It is not secret, but both sides
     *   must pass the same bytes.
     * @param saltBytes optional. A fixed value for the flow, such as its name. Both sides must pass the same
     *   bytes. The peer must not be able to choose it.
     */
    fun deriveAESKey(
        keyPair: CryptoVaultKeyPair,
        peerPublicKeyBytes: ByteArray,
        role: ECDHRole,
        contextBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("derive a key with ECDH") {
            val privateKey = P256.decodePrivateKey(keyPair.privateKeyBytes)
            val ownPublicKey = P256.decodePublicKey(keyPair.publicKeyBytes)
            EcdhOps.requireMatchingPair(privateKey, ownPublicKey)
            EcdhOps.deriveKey(
                KeyAgreement.getInstance("ECDH"),
                privateKey,
                ownPublicKey,
                EcdhRequest(peerPublicKeyBytes, role, contextBytes, saltBytes),
            )
        }
}
