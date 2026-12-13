package com.fadlurahmanfdev.crypto_vault.api

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall

/** Android Keystore operations that do not depend on the key's algorithm. */
class CryptoVaultKeyManager private constructor() {
    companion object {
        fun create(): CryptoVaultKeyManager = CryptoVaultKeyManager()
    }

    fun isStrongBoxSupported(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    fun isKeyExist(keyStoreAlias: String): Boolean =
        vaultCall("look up the key") { AndroidKeyStore.contains(keyStoreAlias) }

    fun deleteKey(keyStoreAlias: String) =
        vaultCall("delete the key") { AndroidKeyStore.delete(keyStoreAlias) }
}
