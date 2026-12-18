package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.model.AESMode
import com.fadlurahmanfdev.crypto_vault.model.EncryptedData
import java.security.spec.AlgorithmParameterSpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object AesCipher {
    private const val GCM_TAG_LENGTH_BITS = 128

    fun blockMode(mode: AESMode): String = mode.name

    /** The padding name used when generating a Keystore key. */
    fun padding(mode: AESMode): String = if (mode == AESMode.GCM) "NoPadding" else "PKCS7Padding"

    /** PKCS5 is the name every JCA provider knows; Android Keystore only knows PKCS7. They are the same for AES. */
    private fun cipher(
        key: SecretKey,
        mode: AESMode,
    ): Cipher =
        Cipher.getInstance(
            when {
                mode == AESMode.GCM -> "AES/GCM/NoPadding"
                key is SecretKeySpec -> "AES/CBC/PKCS5Padding"
                else -> "AES/CBC/PKCS7Padding"
            },
        )

    /** The IV is always created by the cipher, so callers cannot reuse one by mistake. */
    fun encrypt(
        key: SecretKey,
        plainTextBytes: ByteArray,
        mode: AESMode,
    ): EncryptedData {
        val cipher = cipher(key, mode)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return EncryptedData(encryptedBytes = cipher.doFinal(plainTextBytes), ivBytes = cipher.iv)
    }

    fun decrypt(
        key: SecretKey,
        encryptedBytes: ByteArray,
        ivBytes: ByteArray,
        mode: AESMode,
    ): ByteArray {
        val parameters: AlgorithmParameterSpec =
            if (mode == AESMode.GCM) {
                GCMParameterSpec(GCM_TAG_LENGTH_BITS, ivBytes)
            } else {
                IvParameterSpec(ivBytes)
            }
        val cipher = cipher(key, mode)
        cipher.init(Cipher.DECRYPT_MODE, key, parameters)
        return cipher.doFinal(encryptedBytes)
    }
}
