package com.fadlurahmanfdev.crypto_vault.internal.aes

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Raw AES-256-GCM on top of the JCA. [AesAead] adds the payload layout. */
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
    ): EncryptedData = encrypt(encryptor(key), plainTextBytes, aadBytes)

    /** Finishes a cipher from [encryptor]. */
    fun encrypt(
        cipher: Cipher,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray,
    ): EncryptedData {
        val encryptedBytes = finish(cipher, plainTextBytes, aadBytes)
        return EncryptedData(encryptedBytes = encryptedBytes, ivBytes = cipher.iv)
    }

    /** [encryptedBytes] is the cipher text followed by the tag. */
    fun decrypt(
        key: SecretKey,
        encryptedBytes: ByteArray,
        ivBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray = finish(decryptor(key, ivBytes), encryptedBytes, aadBytes)

    fun encryptor(key: SecretKey): Cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }

    fun decryptor(
        key: SecretKey,
        ivBytes: ByteArray,
    ): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, ivBytes))
        }

    /** The `aad` goes in here, not at init: a per-use key accepts no data before the user authenticates. */
    fun finish(
        cipher: Cipher,
        inputBytes: ByteArray,
        aadBytes: ByteArray,
    ): ByteArray {
        if (aadBytes.isNotEmpty()) cipher.updateAAD(aadBytes)
        return cipher.doFinal(inputBytes)
    }
}
