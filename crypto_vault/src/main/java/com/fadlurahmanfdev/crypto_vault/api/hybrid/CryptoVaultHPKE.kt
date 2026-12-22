package com.fadlurahmanfdev.crypto_vault.api.hybrid

import com.fadlurahmanfdev.crypto_vault.internal.hpke.HpkeOps
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite

/**
 * Hybrid Public Key Encryption (HPKE, RFC 9180) in base mode with HKDF-SHA256 and AES-256-GCM: encrypt to a
 * public key, so that only the holder of the private key can decrypt. A new ephemeral key is created inside
 * every [encrypt] call, and you never handle it.
 *
 * Keys are raw bytes held by the caller. Android Keystore keys cannot be used here.
 *
 * | Suite | Public key | Private key | `enc` | Added to the plain text |
 * |---|---|---|---|---|
 * | [HPKESuite.X25519] | 32 bytes | 32 bytes | 32 bytes | 48 bytes |
 * | [HPKESuite.X_WING] | 1216 bytes | 32 bytes | 1120 bytes | 1136 bytes |
 *
 * The payload that [encrypt] returns is `enc | cipher text | tag`. `enc` is the key that the sender made for
 * this message, and the tag is 16 bytes. The cipher text is as long as the plain text. A recipient outside
 * this library can open it with any RFC 9180 library in base mode, with the same suite and `info`.
 *
 * What this class does (flow):
 * - Runs HPKE base mode with the suite you choose, and never switches suite by itself.
 * - Makes a fresh ephemeral key for every [encrypt].
 * - Checks the size of every key, rejects an X25519 public key of small order, and checks that the two keys of
 *   a pair belong together.
 * - Passes `infoBytes` to HPKE as they are. It has no `aad` input on purpose: RFC 9180, section 8.1, says an
 *   implementation that only has single-shot calls should let the application use `info` for its context.
 * - Refuses a plain text over 16 MiB.
 * - Gives the same `INTEGRITY_CHECK_FAILED` for every payload it cannot open, and never returns part of the
 *   plain text.
 * - Throws `ALGORITHM_NOT_SUPPORTED` when the device cannot run the suite.
 *
 * Your app decides (contract):
 * - What `infoBytes` holds: a label for the flow, an identifier, a challenge. It is authenticated, not
 *   encrypted. A different value for every flow is the safe use. RFC 9180, section 7.2.1, recommends 64 bytes or
 *   less so that every implementation accepts it: put a hash of long context into `info`.
 * - Who sent the message. HPKE in base mode does not prove it. Sign the message, for example with Ed25519, if
 *   the recipient must know.
 * - Replay. Put a challenge or a message ID in `infoBytes`, check it on the recipient side, and accept a
 *   challenge only once.
 * - The lifetime of the recipient key. Make a new key pair for each challenge when you can, and delete the
 *   private key when you are done. HPKE is not forward secret against someone who gets the recipient private key
 *   later.
 * - Padding. The length of the plain text can be seen from the payload. Pad it when the length is sensitive.
 * - Which suite each side uses, and how the suite is announced.
 * - Wiping your own private key bytes and plain text with `fill(0)`, and not logging keys, plain text or
 *   payloads. The copy that Tink keeps for one call cannot be cleared.
 */
class CryptoVaultHPKE private constructor() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultHPKE = CryptoVaultHPKE()
    }

    /**
     * Returns `true` when this device can run [suite]. [HPKESuite.X25519] always can. [HPKESuite.X_WING]
     * depends on the crypto provider of the device.
     */
    fun isSupported(suite: HPKESuite): Boolean = vaultCall("check HPKE support") { HpkeOps.isSupported(suite) }

    /**
     * Creates a key pair for the party that decrypts, from a secure random source. Share only the public key, and
     * store the private key encrypted, for example with `CryptoVaultAESAndroidKeyStore`.
     *
     * @param suite the key encapsulation. Sender and recipient must use the same one.
     */
    fun generateKey(suite: HPKESuite = HPKESuite.X25519): CryptoVaultKeyPair =
        vaultCall("generate an HPKE key pair") { HpkeOps.generateKey(suite) }

    /**
     * Encrypts [plainTextBytes] to a recipient and returns `enc | cipher text | tag`.
     *
     * The result is different every time, even for the same input.
     *
     * @param recipientPublicKeyBytes the public key of the recipient, from a source you trust and made for
     *   this exchange. Its size must match [suite], and for X25519 it must not be a point of small order.
     *   Otherwise `INVALID_KEY`.
     * @param plainTextBytes at most 16 MiB. Otherwise `INVALID_ARGUMENT`.
     * @param infoBytes the HPKE `info`: context that your app chooses to say what the message is for, such as
     *   `"com.example.chat/v1/message/challenge-8f3a"`. It is authenticated, not encrypted, and it is not
     *   stored in the payload, but [decrypt] needs the same bytes. It may be empty, but a different value for
     *   every flow is the safe use, and it is your contract.
     * @param suite the key encapsulation. The recipient must use the same one.
     */
    fun encrypt(
        recipientPublicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
        infoBytes: ByteArray,
        suite: HPKESuite = HPKESuite.X25519,
    ): ByteArray =
        vaultCall("encrypt with HPKE") {
            HpkeOps.encrypt(recipientPublicKeyBytes, plainTextBytes, infoBytes, suite)
        }

    /**
     * Opens a payload from [encrypt].
     *
     * Throws `INTEGRITY_CHECK_FAILED`, with the same message every time, when the payload is too short or too
     * long, was changed, or was made for another key, suite or [infoBytes]. A failure never returns part of
     * the plain text.
     *
     * Throws `INVALID_KEY` when a key in [recipientKeyPair] has the wrong size or the two keys do not belong
     * together.
     *
     * @param infoBytes the same bytes that the sender passed to [encrypt].
     * @param suite the key encapsulation. The sender must use the same one.
     */
    fun decrypt(
        recipientKeyPair: CryptoVaultKeyPair,
        encryptedBytes: ByteArray,
        infoBytes: ByteArray,
        suite: HPKESuite = HPKESuite.X25519,
    ): ByteArray =
        vaultCall("decrypt with HPKE") {
            HpkeOps.decrypt(recipientKeyPair, encryptedBytes, infoBytes, suite)
        }

    /**
     * Returns the public key of [privateKeyBytes], so an app can store only the private key and build the pair
     * for [decrypt] when it needs it. Throws `INVALID_KEY` when the key has the wrong size for [suite]. For
     * [HPKESuite.X_WING] it throws `ALGORITHM_NOT_SUPPORTED`: the private key is a seed, and its public key is
     * not derived here, so keep the public key with it.
     *
     * @param suite the key encapsulation of the key.
     */
    fun derivePublicKey(
        privateKeyBytes: ByteArray,
        suite: HPKESuite = HPKESuite.X25519,
    ): ByteArray = vaultCall("derive the HPKE public key") { HpkeOps.derivePublicKey(privateKeyBytes, suite) }
}
