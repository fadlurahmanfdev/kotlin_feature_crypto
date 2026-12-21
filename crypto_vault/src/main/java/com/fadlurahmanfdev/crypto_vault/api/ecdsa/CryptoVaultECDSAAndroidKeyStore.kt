package com.fadlurahmanfdev.crypto_vault.api.ecdsa

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.EcKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.EcdsaOps
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.ECKeyInfo
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions

/**
 * ECDSA signatures on NIST P-256 with SHA-256, with private keys that never leave Android Keystore. A signature
 * from this class can be checked by [CryptoVaultECDSA] and by any other P-256 verifier. The formats are the same
 * as in [CryptoVaultECDSA], including the raw `r | s` signature.
 *
 * What this class does (flow):
 * - Works on every supported Android version.
 * - Makes a key that can only sign. Use `CryptoVaultECDHAndroidKeyStore` with another alias for key agreement.
 * - Signs exactly the bytes you pass. Keystore makes the nonce.
 * - Refuses an alias that is taken in [generateKey]. Tells where a key lives with [getKeyInfo].
 * - [verify] works with the key under your alias only. To handle a signature of a peer, pass the peer's
 *   public key bytes to [CryptoVaultECDSA.verify]. Any party can call either class.
 *
 * Your app decides (contract):
 * - What the signed bytes hold, the wire form of the signature, where the public key of the signer comes from,
 *   and how to stop replay. Read [CryptoVaultECDSA] for the details.
 * - Which key protection your policy accepts. Send [getKeyInfo] with the public key when you register the key.
 *   It is a claim. When the other side needs proof, use [ECKeyOptions.attestationChallenge].
 * - What happens when the key is gone. Keystore keys do not survive an app reinstall or a device restore, and a
 *   key can be invalidated (for example when the screen lock is removed). Plan how to register a new public
 *   key.
 */
class CryptoVaultECDSAAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private const val PURPOSE = KeyProperties.PURPOSE_SIGN

        /** Creates a vault. */
        fun create(): CryptoVaultECDSAAndroidKeyStore = CryptoVaultECDSAAndroidKeyStore()
    }

    /**
     * Creates a P-256 signing key under [keyStoreAlias] and returns its public key.
     *
     * Throws `KEY_ALREADY_EXISTS` when the alias is taken, so a key cannot be lost by mistake. Call
     * [deleteKey] first when you want to replace a key.
     */
    fun generateKey(
        keyStoreAlias: String,
        options: ECKeyOptions = ECKeyOptions(),
    ): ByteArray = vaultCall("generate a Keystore ECDSA key") { EcKeyStore.generate(keyStoreAlias, PURPOSE, options) }

    /**
     * Returns the public key under [keyStoreAlias]. Throws `KEY_TYPE_MISMATCH` when the alias holds a key
     * that is not a P-256 signing key.
     */
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") {
            EcKeyStore.keyPair(keyStoreAlias, PURPOSE)
            EcKeyStore.publicKey(keyStoreAlias).encoded
        }

    /** Tells where the private key is kept. Send it with the public key when you register the key. */
    fun getKeyInfo(keyStoreAlias: String): ECKeyInfo =
        vaultCall("read the key info") { EcKeyStore.info(keyStoreAlias, PURPOSE) }

    /**
     * Signs [data] with the key under [keyStoreAlias] and returns 64 bytes, as in [CryptoVaultECDSA.sign].
     */
    fun sign(
        keyStoreAlias: String,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with the Keystore ECDSA key") {
            EcdsaOps.sign(EcKeyStore.keyPair(keyStoreAlias, PURPOSE).private, data)
        }

    /** Checks a signature with the public key under [keyStoreAlias], as in [CryptoVaultECDSA.verify]. */
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify with the Keystore ECDSA key") {
            EcKeyStore.keyPair(keyStoreAlias, PURPOSE)
            EcdsaOps.verify(EcKeyStore.publicKey(keyStoreAlias).encoded, data, signatureBytes)
        }

    /**
     * Makes a key under a random alias, runs [block] with that alias and the public key, and deletes the key
     * when [block] ends, also when it throws. Use it for a key that serves one exchange.
     */
    fun <T> useEphemeralKey(
        options: ECKeyOptions = ECKeyOptions(),
        block: (keyStoreAlias: String, publicKeyBytes: ByteArray) -> T,
    ): T = useEphemeral({ generateKey(it, options) }, block)
}
