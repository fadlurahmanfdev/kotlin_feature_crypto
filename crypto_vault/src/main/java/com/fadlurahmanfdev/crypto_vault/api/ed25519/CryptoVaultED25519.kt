package com.fadlurahmanfdev.crypto_vault.api.ed25519

import com.fadlurahmanfdev.crypto_vault.internal.Ed25519Ops
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/**
 * Ed25519 signatures (RFC 8032, pure Ed25519) with keys held by the caller. Works on every supported Android
 * version. Prefer [CryptoVaultED25519AndroidKeyStore] when the private key can stay on the device. Use this
 * class to verify a signature from any key, and when the key must be stored by your app.
 *
 * Formats:
 * - Private key: the 32-byte seed.
 * - Public key: 32 raw bytes.
 * - Signature: 64 bytes.
 *
 * What is signed is not [sign]'s `data` alone. It is this message, where every field has a 4-byte big-endian
 * length in front: `"crypto_vault/ed25519/v1" | contextBytes | data`. Both sides must build the same
 * message, so a signature made for one context cannot be used for another. A verifier outside this library
 * must build the same message and then run a standard Ed25519 verify over it.
 *
 * Rules to follow:
 * - Use one key for one purpose only. Do not use a signing key for key agreement, and do not turn it into an
 *   key agreement key.
 * - Get the public key of the signer from a source you trust, such as a registration that proves the signer
 *   holds the private key. Never take the key from the message you are verifying.
 * - A signature does not hide the data, and does not stop replay. Put a challenge or a message ID in the
 *   `contextBytes` or the data, and check it.
 * - Never use signature bytes as an ID. Use the challenge or the message ID.
 * - Wipe your own private key bytes with `fill(0)` when you are done. The copy that the signer keeps for one
 *   call cannot be cleared.
 */
class CryptoVaultED25519 private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultED25519 = CryptoVaultED25519()
    }

    /** Creates a key pair from a secure random seed. */
    fun generateKey(): CryptoVaultKeyPair = vaultCall("generate an Ed25519 key pair") { Ed25519Ops.generateKey() }

    /**
     * Signs [data] and returns 64 bytes. The signature is deterministic: the same key, context and data give
     * the same bytes, and no random value can be set.
     *
     * @param privateKeyBytes the 32-byte seed. Otherwise `INVALID_KEY`.
     * @param contextBytes required and not empty. Context that your app chooses to say what the signature is
     *   for, such as `"com.example.login/v1/key-17/challenge-8f3a"`. It is not secret and it is not stored in
     *   the signature, but [verify] needs the same bytes.
     * @param data at most 16 MiB. Otherwise `INVALID_ARGUMENT`. Sign a hash of bigger data.
     */
    fun sign(
        privateKeyBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray = vaultCall("sign with Ed25519") { Ed25519Ops.sign(privateKeyBytes, contextBytes, data) }

    /**
     * Returns `true` only when [signatureBytes] is a valid signature of [data] and [contextBytes] by the
     * private key of [publicKeyBytes].
     *
     * Returns `false`, without saying why, when the signature is not 64 bytes, when its `S` half is not
     * smaller than the group order, when its `R` half is a small-order point, or when the key, the context,
     * the data or any byte of the signature is not the one that was signed. Throws `INVALID_KEY` when
     * [publicKeyBytes] is not 32 bytes, is not a canonical point on the curve, or is a small-order point.
     * Throws `INVALID_ARGUMENT` when [contextBytes] is empty or [data] is over 16 MiB.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify an Ed25519 signature") {
            Ed25519Ops.verify(publicKeyBytes, contextBytes, data, signatureBytes)
        }
}
