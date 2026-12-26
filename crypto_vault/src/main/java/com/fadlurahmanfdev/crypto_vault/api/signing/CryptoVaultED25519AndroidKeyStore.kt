package com.fadlurahmanfdev.crypto_vault.api.signing

import android.os.Build
import androidx.annotation.RequiresApi
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultSignatureOperation
import com.fadlurahmanfdev.crypto_vault.internal.ed25519.Ed25519KeyStore
import com.fadlurahmanfdev.crypto_vault.internal.ed25519.Ed25519Ops
import com.fadlurahmanfdev.crypto_vault.internal.shared.signData
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyInfo
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions

/**
 * Ed25519 signatures with private keys that never leave Android Keystore. A signature from this class can be
 * checked by [CryptoVaultED25519] and by any other Ed25519 verifier. The formats are the same as in
 * [CryptoVaultED25519].
 *
 * What this class does (flow):
 * - Needs Android 13 (API 33). Below that every key operation throws `ALGORITHM_NOT_SUPPORTED`.
 * - Signs exactly the bytes you pass, at most 16 KiB in one call, which is the limit of Keystore.
 * - Refuses an alias that is taken in [generateKey], and throws `STRONG_BOX_NOT_SUPPORTED` when StrongBox is
 *   asked for, because StrongBox does not support Ed25519.
 * - Tells where a key lives with [getKeyInfo]. Many devices keep Ed25519 keys in software, not in secure
 *   hardware.
 * - [verify] works with the key under your alias only. To handle a signature of a peer, pass the peer's
 *   public key bytes to [CryptoVaultED25519.verify]. Any party can call either class.
 *
 * Your app decides (contract):
 * - What the signed bytes hold, where the public key of the signer comes from, and how to stop replay. Read
 *   [CryptoVaultED25519] for the details.
 * - What to sign when the data is over 16 KiB: sign a hash of it.
 * - Which key protection your policy accepts. Send [getKeyInfo] with the public key when you register the key.
 * - What happens when the key is gone. Keystore keys do not survive an app reinstall or a device restore, and a
 *   key can be invalidated (for example when the screen lock is removed). Plan how to register a new public
 *   key.
 */
class CryptoVaultED25519AndroidKeyStore private constructor() : CryptoVaultKeyStoreManager() {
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
     * Signs [data] with the key under [keyStoreAlias] and returns 64 bytes, as in
     * [CryptoVaultED25519.sign].
     *
     * Keystore signs at most 16 KiB in one call. A bigger [data] throws `INVALID_ARGUMENT`. Sign a hash of
     * big data.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun sign(
        keyStoreAlias: String,
        data: ByteArray,
    ): ByteArray = vaultCall("sign with the Keystore Ed25519 key") { Ed25519KeyStore.sign(keyStoreAlias, data) }

    /** Checks a signature with the public key under [keyStoreAlias], as in [CryptoVaultED25519.verify]. */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun verify(
        keyStoreAlias: String,
        data: ByteArray,
        signatureBytes: ByteArray,
    ): Boolean =
        vaultCall("verify with the Keystore Ed25519 key") {
            Ed25519Ops.verify(Ed25519KeyStore.publicKey(keyStoreAlias), data, signatureBytes)
        }

    /**
     * Starts [sign] for a key that needs the user to authenticate.
     * [CryptoVaultSignatureOperation.finish] returns the same
     * signature format as [sign]. [data] is copied now, so what the user approves cannot change later.
     */
    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    fun initSign(
        keyStoreAlias: String,
        data: ByteArray,
    ): CryptoVaultSignatureOperation =
        vaultCall("start to sign with the Keystore Ed25519 key") {
            Ed25519KeyStore.requireMessage(data)
            val input = data.copyOf()
            val signature = Ed25519KeyStore.signer(keyStoreAlias)
            CryptoVaultSignatureOperation(signature, "sign with the Keystore Ed25519 key") { it.signData(input) }
        }
}
