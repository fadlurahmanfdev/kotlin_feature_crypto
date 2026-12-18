package com.fadlurahmanfdev.crypto_vault.api.aes

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AesCipher
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.AESMode
import com.fadlurahmanfdev.crypto_vault.model.EncryptedData
import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec

/** AES with keys held by the caller. Prefer [CryptoVaultAESAndroidKeyStore] when the key can stay on the device. */
class CryptoVaultAES private constructor() {
    companion object {
        private const val BITS_PER_BYTE = 8
        private val KEY_SIZES = setOf(128, 256)

        fun create(): CryptoVaultAES = CryptoVaultAES()
    }

    /** Returns [keySize] / 8 random bytes. */
    fun generateKey(keySize: Int = 256): ByteArray {
        if (keySize !in KEY_SIZES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_KEY_SIZE,
                "AES key size must be one of $KEY_SIZES, but was $keySize",
            )
        }
        return ByteArray(keySize / BITS_PER_BYTE).also { SecureRandom().nextBytes(it) }
    }

    fun encrypt(
        keyBytes: ByteArray,
        plainTextBytes: ByteArray,
        mode: AESMode = AESMode.GCM,
    ): EncryptedData = vaultCall("encrypt with AES") { AesCipher.encrypt(secretKey(keyBytes), plainTextBytes, mode) }

    fun decrypt(
        keyBytes: ByteArray,
        encryptedBytes: ByteArray,
        ivBytes: ByteArray,
        mode: AESMode = AESMode.GCM,
    ): ByteArray =
        vaultCall("decrypt with AES") {
            AesCipher.decrypt(secretKey(keyBytes), encryptedBytes, ivBytes, mode)
        }

    private fun secretKey(keyBytes: ByteArray): SecretKeySpec {
        if (keyBytes.size * BITS_PER_BYTE !in KEY_SIZES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_KEY,
                "AES key must be 16 or 32 bytes, but was ${keyBytes.size}",
            )
        }
        return SecretKeySpec(keyBytes, "AES")
    }
}
