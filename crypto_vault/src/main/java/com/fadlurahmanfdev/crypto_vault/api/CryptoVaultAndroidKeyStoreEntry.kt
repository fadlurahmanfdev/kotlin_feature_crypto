package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import java.util.UUID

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

    /**
     * Makes a key under a random alias with [generate], runs [block], and deletes the key afterwards, even when
     * [block] throws. The error of [block] reaches the caller as it is.
     */
    internal fun <P, T> useEphemeral(
        generate: (keyStoreAlias: String) -> P,
        block: (keyStoreAlias: String, generated: P) -> T,
    ): T {
        val alias = "crypto_vault.ephemeral.${UUID.randomUUID()}"
        val generated = generate(alias)
        try {
            return block(alias, generated)
        } finally {
            vaultCall("delete the ephemeral key") { AndroidKeyStore.delete(alias) }
        }
    }
}
