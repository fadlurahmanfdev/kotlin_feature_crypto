package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.RSAEncryptionPadding
import com.fadlurahmanfdev.crypto_vault.model.RSASignaturePadding
import java.security.Key
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

internal object RsaAlgorithms {
    private const val KEY_SIZE_2048 = 2048
    private const val KEY_SIZE_3072 = 3072
    private const val KEY_SIZE_4096 = 4096

    val KEY_SIZES = setOf(KEY_SIZE_2048, KEY_SIZE_3072, KEY_SIZE_4096)

    fun requireKeySize(keySize: Int) {
        if (keySize !in KEY_SIZES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_KEY_SIZE,
                "RSA key size must be one of $KEY_SIZES, but was $keySize",
            )
        }
    }

    private fun cipher(
        mode: Int,
        key: Key,
        padding: RSAEncryptionPadding,
    ): Cipher =
        when (padding) {
            RSAEncryptionPadding.OAEP_SHA256 ->
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding").apply {
                    init(
                        mode,
                        key,
                        OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT),
                    )
                }

            RSAEncryptionPadding.PKCS1 -> Cipher.getInstance("RSA/ECB/PKCS1Padding").apply { init(mode, key) }
        }

    fun encrypt(
        key: PublicKey,
        plainTextBytes: ByteArray,
        padding: RSAEncryptionPadding,
    ): ByteArray = cipher(Cipher.ENCRYPT_MODE, key, padding).doFinal(plainTextBytes)

    fun decrypt(
        key: PrivateKey,
        encryptedBytes: ByteArray,
        padding: RSAEncryptionPadding,
    ): ByteArray = cipher(Cipher.DECRYPT_MODE, key, padding).doFinal(encryptedBytes)

    fun signatureAlgorithm(padding: RSASignaturePadding): String =
        when (padding) {
            RSASignaturePadding.PSS -> "SHA256withRSA/PSS"
            RSASignaturePadding.PKCS1 -> "SHA256withRSA"
        }

    fun signature(padding: RSASignaturePadding): Signature = Signature.getInstance(signatureAlgorithm(padding))
}
