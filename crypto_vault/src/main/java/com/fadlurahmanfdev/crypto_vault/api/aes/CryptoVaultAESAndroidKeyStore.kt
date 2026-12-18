package com.fadlurahmanfdev.crypto_vault.api.aes

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultAndroidKeyStoreEntry
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AesCipher
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.AESMode
import com.fadlurahmanfdev.crypto_vault.model.EncryptedData
import javax.crypto.KeyGenerator

/** AES with keys that never leave Android Keystore. */
class CryptoVaultAESAndroidKeyStore private constructor() : CryptoVaultAndroidKeyStoreEntry() {
    companion object {
        private val KEY_SIZES = setOf(128, 256)

        fun create(): CryptoVaultAESAndroidKeyStore = CryptoVaultAESAndroidKeyStore()
    }

    /** Creates a key under [keyStoreAlias], replacing any key already there. */
    fun generateKey(
        keyStoreAlias: String,
        options: AESKeyOptions = AESKeyOptions(),
    ) {
        vaultCall("generate an AES key") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            if (options.keySize !in KEY_SIZES) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.INVALID_KEY_SIZE,
                    "AES key size must be one of $KEY_SIZES, but was ${options.keySize}",
                )
            }
            val spec =
                AndroidKeyStore.spec(
                    keyStoreAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    options.protection,
                ) {
                    setKeySize(options.keySize)
                    setBlockModes(AesCipher.blockMode(options.mode))
                    setEncryptionPaddings(AesCipher.padding(options.mode))
                    setRandomizedEncryptionRequired(true)
                }
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, AndroidKeyStore.PROVIDER)
            generator.init(spec)
            generator.generateKey()
        }
    }

    /** [mode] must be the mode the key was generated with. */
    fun encrypt(
        keyStoreAlias: String,
        plainTextBytes: ByteArray,
        mode: AESMode = AESMode.GCM,
    ): EncryptedData =
        vaultCall("encrypt with the Keystore AES key") {
            AesCipher.encrypt(AndroidKeyStore.secretKey(keyStoreAlias, "AES"), plainTextBytes, mode)
        }

    fun decrypt(
        keyStoreAlias: String,
        encryptedBytes: ByteArray,
        ivBytes: ByteArray,
        mode: AESMode = AESMode.GCM,
    ): ByteArray =
        vaultCall("decrypt with the Keystore AES key") {
            AesCipher.decrypt(AndroidKeyStore.secretKey(keyStoreAlias, "AES"), encryptedBytes, ivBytes, mode)
        }
}
