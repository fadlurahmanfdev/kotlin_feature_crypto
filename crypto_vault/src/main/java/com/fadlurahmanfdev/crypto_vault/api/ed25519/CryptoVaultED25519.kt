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
 * This class signs exactly the bytes you pass, and adds nothing to them. What those bytes hold (a label for the
 * flow, a key ID, an identifier, a challenge, a timestamp, the content) is the contract between you and the
 * verifier, and it is yours to define. Any standard Ed25519 verifier can check the signature over the
 * same bytes.
 *
 * Rules to follow:
 * - Use one key for one purpose only. Do not use a signing key for key agreement, and do not turn it into an
 *   key agreement key.
 * - Get the public key of the signer from a source you trust, such as a registration that proves the signer
 *   holds the private key. Never take the key from the message you are verifying.
 * - A signature does not hide the data, and does not stop replay. Put a challenge or a message ID in the
 *   signed bytes, and check it.
 * - Bind the purpose into the signed bytes (a label per flow, the key ID, the identifier), so a signature for
 *   one flow cannot be used in another. This library does not do it for you.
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
     * Signs [data] and returns 64 bytes. The signature is deterministic: the same key and data give the same
     * bytes, and no random value can be set.
     *
     * @param privateKeyBytes the 32-byte seed. Otherwise `INVALID_KEY`.
     * @param data the exact bytes to sign, at most 16 MiB. Otherwise `INVALID_ARGUMENT`. Sign a hash of
     *   bigger data.
     */
    fun sign(
        privateKeyBytes: ByteArray,
        data: ByteArray,
    ): ByteArray = vaultCall("sign with Ed25519") { Ed25519Ops.sign(privateKeyBytes, data) }

    /**
     * Returns `true` only when [signatureBytes] is a valid signature of [data] by the
     * private key of [publicKeyBytes].
     *
     * Returns `false`, without saying why, when the signature is not 64 bytes, when its `S` half is not
     * smaller than the group order, when its `R` half is a small-order point, or when the key, the data or
     * any byte of the signature is not the one that was signed. Throws `INVALID_KEY` when
     * [publicKeyBytes] is not 32 bytes, is not a canonical point on the curve, or is a small-order point.
     * Throws `INVALID_ARGUMENT` when [data] is over 16 MiB.
     */
    fun verify(
        publicKeyBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean = vaultCall("verify an Ed25519 signature") { Ed25519Ops.verify(publicKeyBytes, data, signatureBytes) }
}
