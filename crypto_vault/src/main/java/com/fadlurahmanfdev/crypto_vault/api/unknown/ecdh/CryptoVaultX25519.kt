package com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh

import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDH
import com.fadlurahmanfdev.crypto_vault.internal.ecdh.X25519Ops
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/**
 * X25519 key agreement (RFC 7748), then HKDF-SHA256, with keys held by the caller. Both sides get the same
 * 32-byte AES key. Use it with `CryptoVaultAES`. Use [com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE]
 * instead when you only need to encrypt one message to a public key.
 *
 * ECDH is the idea, and the curve is the choice. This class uses X25519. Use [CryptoVaultECDH] when a peer
 * requires P-256, or when the private key must live in StrongBox or in Keystore on Android 12 (API 31 and
 * 32). Keystore X25519 keys need Android 13 (API 33): see [CryptoVaultX25519AndroidKeyStore].
 *
 * Formats: both keys are 32 raw bytes, as in RFC 7748. A P-256 key is not accepted here, and an X25519 key is
 * not accepted by [CryptoVaultECDH]: one key, one curve.
 *
 * What this class does (flow):
 * - Works on every supported Android version.
 * - Agrees on a secret with the peer, derives a 32-byte key with HKDF-SHA256 (RFC 5869) and returns only the
 *   key. The raw shared secret is never returned and is wiped at once.
 * - Uses the `saltBytes` and `infoBytes` you pass as they are, and adds nothing. An empty salt means 32 zero
 *   bytes, as RFC 5869 says.
 * - Checks the length of both keys and ends with `INVALID_KEY` when the secret is all zero, which a peer key of
 *   small order forces.
 *
 * Your app decides (contract):
 * - What `infoBytes` and `saltBytes` hold: a label for the flow, both public keys in a fixed order (initiator
 *   first, never sorted by value), a role, a purpose. Both sides must pass the same bytes, or they derive
 *   different keys. Use a different `infoBytes` for every key you derive, for example one for each direction.
 * - Who the other side is. Agreement does not tell you. Get the peer's public key from a source you trust, or
 *   verify a signature on it, and authenticate each party separately, for example with
 *   [com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519].
 * - How long a key pair lives. Any key pair from [generateKey] can be used once and dropped, or kept for many
 *   exchanges. A new pair for every exchange gives forward secrecy.
 * - Key use. Use one key pair for key agreement only, not for signing. Use each derived key for one purpose, and
 *   change it after a message count and a lifetime that you set.
 * - Wiping your own private key bytes and the derived key with `fill(0)`.
 */
class CryptoVaultX25519 private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultX25519 = CryptoVaultX25519()
    }

    /** Creates an X25519 key pair from a secure random source. */
    fun generateKey(): CryptoVaultKeyPair = vaultCall("generate an X25519 key pair") { X25519Ops.generateKey() }

    /**
     * Returns the 32-byte public key of [privateKeyBytes], so an app can store only the private key. Throws
     * `INVALID_KEY` when it is not 32 bytes.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the X25519 public key") { X25519Ops.derivePublicKey(privateKeyBytes) }

    /**
     * Agrees on a secret with the peer, derives a 32-byte AES key with HKDF-SHA256 and returns it.
     *
     * @param privateKeyBytes your own 32-byte private key. Otherwise `INVALID_KEY`.
     * @param peerPublicKeyBytes the peer's 32-byte public key. Otherwise `INVALID_KEY`, also when the peer key
     *   is of small order.
     * @param infoBytes the HKDF `info`, such as the bytes of a label, both public keys and the purpose of the
     *   key. It is not secret, but both sides must pass the same bytes. It may be empty, but a different value
     *   for every key is the safe use.
     * @param saltBytes optional. A fixed value for the flow, such as its name. Both sides must pass the same
     *   bytes. The peer must not be able to choose it. Empty means 32 zero bytes (RFC 5869).
     */
    fun deriveAESKey(
        privateKeyBytes: ByteArray,
        peerPublicKeyBytes: ByteArray,
        infoBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("derive a key with X25519") {
            X25519Ops.deriveKey(privateKeyBytes, peerPublicKeyBytes, saltBytes, infoBytes)
        }
}
