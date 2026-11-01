package com.fadlurahmanfdev.crypto_vault.api

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.domain.contracts.KeyManager
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.DefaultKeyManager
import java.security.KeyPair
import javax.crypto.SecretKey

/**
 * Helper for common Android Keystore lookups (any algorithm already stored under an alias).
 *
 * Prefer the AES / RSA / EC Keystore vaults for generate and crypto. Use this class when you only
 * need to check StrongBox, load a key by alias, or delete an entry.
 *
 * Use [create] for the default implementation.
 */
class CryptoVaultKeyManager internal constructor(
    private val keyManager: KeyManager,
) {
    companion object {
        /**
         * Creates a [CryptoVaultKeyManager] with the default Android Keystore helper.
         */
        fun create(): CryptoVaultKeyManager {
            return CryptoVaultKeyManager(
                keyManager = DefaultKeyManager.create(),
            )
        }
    }

    /**
     * Returns whether this device supports StrongBox Keystore.
     *
     * On API below 28 this always returns `false`.
     *
     * @param context App context used to query system features.
     * @return `true` when StrongBox is available.
     */
    fun isSupportStrongBox(context: Context): Boolean = keyManager.isSupportStrongBox(context)

    /**
     * Loads a symmetric [SecretKey] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias of an AES (or other secret) Keystore entry.
     * @return The secret key.
     * @throws ClassCastException when the alias is not a secret key.
     * @throws CryptoVaultException or other runtime errors when Keystore access fails.
     */
    fun getKey(keyStoreAlias: String): SecretKey = keyManager.getSecretKey(keyStoreAlias)

    /**
     * Loads an asymmetric [KeyPair] from Android Keystore by alias.
     *
     * @param keyStoreAlias Alias of an RSA/EC (or other) Keystore key pair entry.
     * @return The key pair.
     * @throws CryptoVaultException with code `KEY_NOT_FOUND` when private or public material is
     *         missing for that alias.
     */
    fun getKeyPair(keyStoreAlias: String): KeyPair = keyManager.getKeyPair(keyStoreAlias)

    /**
     * Returns whether Android Keystore has an entry for [keyStoreAlias].
     *
     * @param keyStoreAlias Alias to check.
     * @return `true` when the alias exists.
     */
    fun isKeyExist(keyStoreAlias: String): Boolean = keyManager.isKeyExist(keyStoreAlias)

    /**
     * Deletes the Keystore entry for [keyStoreAlias] if it exists.
     *
     * @param keyStoreAlias Alias to delete. No-op style behavior depends on the Keystore entry;
     *        missing aliases typically do not throw.
     */
    fun deleteKey(keyStoreAlias: String) = keyManager.deleteKey(keyStoreAlias)
}
