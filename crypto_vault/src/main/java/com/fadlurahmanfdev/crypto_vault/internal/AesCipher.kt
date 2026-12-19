package com.fadlurahmanfdev.crypto_vault.internal

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Raw AES-256-GCM on top of the JCA. [AesAead] adds the payload layout; ECIES uses this directly. */
internal object AesCipher {
    const val IV_BYTES = 12
    const val TAG_BYTES = 16
    private const val TAG_BITS = TAG_BYTES * 8
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    /**
     * The IV is always created by the cipher, so callers cannot reuse one by mistake.
     * [aadBytes] is authenticated but not encrypted. It may be empty.
     */
    fun encrypt(
        key: SecretKey,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): EncryptedData {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        if (aadBytes.isNotEmpty()) cipher.updateAAD(aadBytes)
        return EncryptedData(encryptedBytes = cipher.doFinal(plainTextBytes), ivBytes = cipher.iv)
    }

    /** [encryptedBytes] is the cipher text followed by the tag. */
    fun decrypt(
        key: SecretKey,
        encryptedBytes: ByteArray,
        ivBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, ivBytes))
        if (aadBytes.isNotEmpty()) cipher.updateAAD(aadBytes)
        return cipher.doFinal(encryptedBytes)
    }
}
