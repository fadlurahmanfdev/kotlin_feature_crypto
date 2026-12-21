package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall

/** Alias operations shared by every Android Keystore vault. */
abstract class CryptoVaultAndroidKeyStoreEntry internal constructor() {
    /**
     * Returns `true` when Android Keystore holds an entry under [keyStoreAlias]. It does not check what kind
     * of key the entry is.
     *
     * Throws `INVALID_KEY_ALIAS` when [keyStoreAlias] is blank.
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
