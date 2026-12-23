package com.fadlurahmanfdev.crypto_vault.api

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall

/**
 * Android Keystore operations that do not depend on the key's algorithm.
 *
 * Use it on its own, or through any Keystore vault: every one of them extends it.
 *
 * What this class does (flow): asks the device about StrongBox, and looks up or deletes an entry by alias.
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
