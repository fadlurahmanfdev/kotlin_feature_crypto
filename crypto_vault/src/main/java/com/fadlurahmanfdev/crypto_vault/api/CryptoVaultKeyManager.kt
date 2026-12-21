package com.fadlurahmanfdev.crypto_vault.api

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall

/**
 * Android Keystore operations that do not depend on the key's algorithm.
 *
 * What this class does (flow): asks the device about StrongBox, and looks up or deletes an entry by alias.
 *
 * Your app decides (contract): which alias belongs to which purpose, when a key is replaced, and what happens
 * to the data that a deleted key protected.
 */
class CryptoVaultKeyManager private constructor() {
    companion object {
        /** Creates a manager. */
        fun create(): CryptoVaultKeyManager = CryptoVaultKeyManager()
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
     * opened again. Throws `INVALID_KEY_ALIAS` when [keyStoreAlias] is blank.
     */
    fun deleteKey(keyStoreAlias: String) = vaultCall("delete the key") { AndroidKeyStore.delete(keyStoreAlias) }
}
