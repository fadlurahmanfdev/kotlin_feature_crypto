package com.fadlurahmanfdev.crypto_vault.api.ed25519

import com.fadlurahmanfdev.crypto_vault.internal.ed25519.Ed25519Ops
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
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
 * What this class does (flow):
 * - Signs exactly the bytes you pass and adds nothing to them. Any standard Ed25519 verifier can check the
 *   signature over the same bytes.
 * - Signs the same way every time: the same key and data give the same bytes, and no random value can be set.
 * - Checks the size of the keys and the signature, rejects a signature whose `S` half is not smaller than the
 *   group order or whose `R` half is a small-order point, and rejects a public key that is not a canonical point
 *   or has small order.
 * - Refuses data over 16 MiB.
 *
 * Your app decides (contract):
 * - What the signed bytes hold: a label for the flow, a key ID, an identifier, a challenge or message ID, a
 *   timestamp and the content. Bind the purpose into them, so a signature for one flow cannot be used in
 *   another.
 * - Where the public key of the signer comes from. Use a source you trust, such as a registration that proves
 *   the signer holds the private key. Never take the key from the message you are verifying.
 * - Replay. A signature does not stop it. Put a challenge or a message ID in the signed bytes, and check it.
 * - What to do with data over 16 MiB: sign a hash of it.
 * - Key use. Use one key for one purpose only, and do not use a signing key for key agreement.
 * - Never using signature bytes as an ID. Use the challenge or the message ID.
 * - Wiping your own private key bytes with `fill(0)`. The copy that the signer keeps for one call cannot be
 *   cleared.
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

    /**
     * Returns the public key of [privateKeyBytes], in the format of `generateKey`, so an app can store only
     * the private key. Throws `INVALID_KEY` when it is not a 32-byte seed.
     */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray =
        vaultCall("derive the Ed25519 public key") { Ed25519Ops.derivePublicKey(privateKeyBytes) }
}
