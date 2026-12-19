package com.fadlurahmanfdev.crypto_vault.api.ed25519

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.internal.Ed25519KeyStore
import com.fadlurahmanfdev.crypto_vault.internal.Ed25519Ops
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyInfo
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions

/**
 * Ed25519 signatures with private keys that never leave Android Keystore. Needs Android 13 (API 33): below
 * that every key operation throws `ALGORITHM_NOT_SUPPORTED`. StrongBox does not support Ed25519. The formats,
 * the signed message and the rules are the same as in [CryptoVaultED25519]: read them there. A signature
 * from this class can be checked by [CryptoVaultED25519] and by any other Ed25519 verifier that builds the
 * same message.
 *
 * Many devices keep Ed25519 keys in software, not in secure hardware. Call [getKeyInfo] to see where a key
 * lives. Keystore keys do not survive an app reinstall or a device restore, and a key can be invalidated (for
 * example when the screen lock is removed). Plan how to register a new public key.
 */
class CryptoVaultED25519AndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        /** Creates a vault. */
        fun create(): CryptoVaultED25519AndroidKeyStore = CryptoVaultED25519AndroidKeyStore()
    }

    /**
     * Creates a signing key under [keyStoreAlias] and returns its 32-byte public key.
     *
     * Throws `KEY_ALREADY_EXISTS` when the alias is taken, so a key cannot be lost by mistake. Call
     * [deleteKey] first when you want to replace a key. Throws `ALGORITHM_NOT_SUPPORTED` when the device
     * cannot make Ed25519 keys, and `STRONG_BOX_NOT_SUPPORTED` when StrongBox is asked for.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun generateKey(
        keyStoreAlias: String,
        options: Ed25519KeyOptions = Ed25519KeyOptions(),
    ): ByteArray = vaultCall("generate a Keystore Ed25519 key") { Ed25519KeyStore.generate(keyStoreAlias, options) }

    /**
     * Returns the 32-byte public key under [keyStoreAlias]. Throws `KEY_TYPE_MISMATCH` when the alias holds a
     * key that is not an Ed25519 key.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun getPublicKey(keyStoreAlias: String): ByteArray =
        vaultCall("read the public key") { Ed25519KeyStore.publicKey(keyStoreAlias) }

    /** Tells where the private key is kept. Send it with the public key when you register the key. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun getKeyInfo(keyStoreAlias: String): Ed25519KeyInfo =
        vaultCall("read the key info") { Ed25519KeyStore.info(keyStoreAlias) }

    /**
     * Signs [data] with the key under [keyStoreAlias] and returns 64 bytes. [contextBytes] and [data] are
     * used as in [CryptoVaultED25519.sign].
     *
     * Keystore signs at most 16 KiB in one call, and that counts the whole message: the label, the context,
     * the data and the four length fields. A bigger message throws `INVALID_ARGUMENT`. Sign a hash of big
     * data.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun sign(
        keyStoreAlias: String,
        contextBytes: ByteArray,
        data: ByteArray,
    ): ByteArray =
        vaultCall("sign with the Keystore Ed25519 key") { Ed25519KeyStore.sign(keyStoreAlias, contextBytes, data) }

    /** Checks a signature with the public key under [keyStoreAlias], as in [CryptoVaultED25519.verify]. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun verify(
        keyStoreAlias: String,
        contextBytes: ByteArray,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify with the Keystore Ed25519 key") {
            Ed25519Ops.verify(Ed25519KeyStore.publicKey(keyStoreAlias), contextBytes, data, signatureBytes)
        }
}
