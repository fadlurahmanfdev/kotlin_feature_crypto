package com.fadlurahmanfdev.crypto_vault.api

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.EcKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.KeystoreKeyInfo
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import java.security.PrivateKey
import java.util.UUID
import javax.crypto.SecretKey

/**
 * Android Keystore operations that do not depend on the key's algorithm.
 *
 * Use it on its own, or through any Keystore vault: every one of them extends it.
 *
 * What this class does (flow): asks the device about StrongBox and the TEE, and looks up, describes or deletes an entry
 * by alias.
 *
 * Your app decides (contract): which alias belongs to which purpose, when a key is replaced, and what happens
 * to the data that a deleted key protected.
 */
open class CryptoVaultKeyStoreManager internal constructor() {
    companion object {
        /** Creates a manager. */
        fun create(): CryptoVaultKeyStoreManager = CryptoVaultKeyStoreManager()
    }

    /**
     * Returns `true` when the device has StrongBox (Android 9, API 28, or newer). It does not say that every
     * algorithm can use it: Ed25519 cannot.
     */
    fun isStrongBoxSupported(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    /**
     * Returns `true` when Android Keystore keeps a P-256 key in secure hardware (the TEE). It does not need
     * StrongBox. It makes a temporary key, reads where it is kept and deletes it, so call it off the main thread.
     *
     * Android below 12 (API 31) only says "secure hardware", which for this key means the TEE. The answer is
     * about P-256 keys, and it is what the device says, not a proof: use key attestation for proof.
     */
    fun isTeeSupported(): Boolean =
        vaultCall("check for a trusted execution environment") {
            val alias = "crypto_vault_tee_probe_${UUID.randomUUID()}"
            try {
                EcKeyStore.generate(alias, KeyProperties.PURPOSE_SIGN, ECKeyOptions())
                val level = getKeyProtectionLevel(alias)
                level == KeyProtectionLevel.TRUSTED_ENVIRONMENT || level == KeyProtectionLevel.SECURE_HARDWARE
            } finally {
                AndroidKeyStore.delete(alias)
            }
        }

    /**
     * Returns `true` when the device has StrongBox or a TEE to keep keys in. Like [isTeeSupported], it can make
     * a temporary key, so call it off the main thread.
     */
    fun isHardwareKeySupported(context: Context): Boolean = isStrongBoxSupported(context) || isTeeSupported()

    /**
     * Tells where the key under [keyStoreAlias] is kept, for a key of any algorithm. A Keystore vault also has
     * `getKeyInfo`, which checks that the key is of its own type.
     *
     * Throws `KEY_NOT_FOUND` when there is no private or secret key under the alias.
     */
    fun getKeyProtectionLevel(keyStoreAlias: String): KeyProtectionLevel =
        vaultCall("read the key info") {
            when (val key = AndroidKeyStore.key(keyStoreAlias)) {
                is PrivateKey -> KeystoreKeyInfo.level(key)
                is SecretKey -> KeystoreKeyInfo.level(key)
                else -> KeyProtectionLevel.UNKNOWN
            }
        }

    /**
     * Returns `true` when Android Keystore holds an entry under [keyStoreAlias]. It does not check what kind
     * of key the entry is. Throws `INVALID_KEY_ALIAS` when [keyStoreAlias] is blank.
     */
    fun isKeyExist(keyStoreAlias: String): Boolean =
        vaultCall("look up the key") { AndroidKeyStore.contains(keyStoreAlias) }

    /**
     * Deletes the entry under [keyStoreAlias] from Android Keystore. Data that the key protected can never be
     * opened again, so keep another way to recover it if you need one.
     *
     * Throws `INVALID_KEY_ALIAS` when [keyStoreAlias] is blank.
     */
    fun deleteKey(keyStoreAlias: String) = vaultCall("delete the key") { AndroidKeyStore.delete(keyStoreAlias) }
}
