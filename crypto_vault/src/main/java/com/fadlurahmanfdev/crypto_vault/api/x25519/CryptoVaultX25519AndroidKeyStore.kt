package com.fadlurahmanfdev.crypto_vault.api.x25519

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.X25519KeyStore
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyInfo
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyOptions

/**
 * X25519 key agreement with a private key that never leaves Android Keystore. Public keys are 32 raw bytes, as
 * in [CryptoVaultX25519], and the derived key is the same as there.
 *
 * What this class does (flow):
 * - Needs Android 13 (API 33). Below that every key operation throws `ALGORITHM_NOT_SUPPORTED`, and so does a
 *   device that cannot make X25519 keys. Use [CryptoVaultX25519] there with a short-lived key.
 * - Makes a key that can only agree on secrets. Use `CryptoVaultED25519AndroidKeyStore` with another alias for
 *   signing.
 * - Derives the key in app memory, because Keystore does not derive keys. The raw secret is wiped at once.
 * - Refuses an alias that is taken in [generateKey], and throws `STRONG_BOX_NOT_SUPPORTED` when StrongBox is
 *   asked for, because StrongBox does not support X25519. Tells where a key lives with [getKeyInfo].
 * - Takes the public key of the peer as bytes, so the peer can be any party. Make a key with [generateKey] for
 *   a long-lived key, or with [useEphemeralKey] for one that is deleted after use.
 *
 * Your app decides (contract):
 * - What `infoBytes` and `saltBytes` hold, who the peer is, and how long a derived key lives. Read
 *   [CryptoVaultX25519] for the details.
 * - Which key protection your policy accepts. Send [getKeyInfo] with the public key when you register the key.
 * - What happens when the key is gone. Keystore keys do not survive an app reinstall or a device restore, and a
 *   key can be invalidated.
 */
class CryptoVaultX25519AndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore()
    }

    /**
     * Creates an X25519 key agreement key under [keyStoreAlias] and returns its public key. Throws
     * `KEY_ALREADY_EXISTS` when the alias is taken. Call [deleteKey] first to replace a key.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun generateKey(
        keyStoreAlias: String,
        options: X25519KeyOptions = X25519KeyOptions(),
    ): ByteArray = vaultCall("generate a Keystore X25519 key") { X25519KeyStore.generate(keyStoreAlias, options) }

    /**
     * Makes a key under a random alias, runs [block] with that alias and the public key, and deletes the key
     * when [block] ends, also when it throws. Use it for a key that serves one exchange.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun <T> useEphemeralKey(
        options: X25519KeyOptions = X25519KeyOptions(),
        block: (keyStoreAlias: String, publicKeyBytes: ByteArray) -> T,
    ): T = useEphemeral({ generateKey(it, options) }, block)

    /**
     * Returns the 32-byte public key under [keyStoreAlias]. Throws `KEY_TYPE_MISMATCH` when the alias holds a
     * key that is not an X25519 key.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { X25519KeyStore.publicKey(keyStoreAlias) }

    /** Tells where the private key is kept. Send it with the public key when you register the key. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun getKeyInfo(keyStoreAlias: String): X25519KeyInfo =
        vaultCall("read the key info") { X25519KeyStore.info(keyStoreAlias) }

    /**
     * Agrees on a secret with the peer using the key under [keyStoreAlias], derives a 32-byte AES key and
     * returns it. The parameters are the same as in [CryptoVaultX25519.deriveAESKey].
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun deriveAESKey(
        keyStoreAlias: String,
        peerPublicKeyBytes: ByteArray,
        infoBytes: ByteArray,
        saltBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("derive a key with the Keystore X25519 key") {
            X25519KeyStore.deriveKey(keyStoreAlias, peerPublicKeyBytes, saltBytes, infoBytes)
        }
}
