package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall

/** Alias operations shared by every Android Keystore vault. */
abstract class CryptoVaultAndroidKeyStoreEntry internal constructor() {
    fun isKeyExist(keyStoreAlias: String): Boolean =
        vaultCall("look up the key") { AndroidKeyStore.contains(keyStoreAlias) }

    fun deleteKey(keyStoreAlias: String) =
        vaultCall("delete the key") { AndroidKeyStore.delete(keyStoreAlias) }
}
