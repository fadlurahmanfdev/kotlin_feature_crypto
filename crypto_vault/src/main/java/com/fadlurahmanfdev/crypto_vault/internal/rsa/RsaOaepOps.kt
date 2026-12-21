package com.fadlurahmanfdev.crypto_vault.internal.rsa

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.isKeyStateFailure
import java.security.PrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * RSA-OAEP (RFC 8017) with SHA-256, MGF1 with SHA-1 (the only MGF1 digest that every Android Keystore
 * accepts) and an empty label. It wraps a small secret, such as an AES key, and nothing else: no payload
 * layout, no version and no label. What the caller does with the wrapped bytes is the caller's contract.
 * Software and Keystore keys share this code.
 *
 * Any failure to unwrap ends in the same exception, so a caller cannot tell which check failed.
 */
internal object RsaOaepOps {
    private const val TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
    private const val HASH_BYTES = 32
    private const val PADDING_BYTES = 2
    private const val OPEN_FAILED = "Failed to decrypt with RSA"

    /** The most that OAEP can wrap: the modulus size minus twice the hash size minus 2 (RFC 8017, section 7.1.1). */
    fun maxInputBytes(modulusBytes: Int): Int = modulusBytes - 2 * HASH_BYTES - PADDING_BYTES

    fun wrap(
        publicKey: RSAPublicKey,
        keyBytes: ByteArray,
    ): ByteArray {
        val max = maxInputBytes(RsaKeys.modulusBytes(publicKey))
        if (keyBytes.size > max) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "RSA-OAEP can wrap at most $max bytes with this key, but keyBytes is ${keyBytes.size} bytes. " +
                    "Wrap a key, and encrypt your data with that key.",
            )
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepSpec())
        return cipher.doFinal(keyBytes)
    }

    /**
     * A wrong key, a changed byte and a wrong length all give the same
     * [CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED]. A key that cannot be used right now (invalidated, or the
     * user must authenticate) is not hidden: that does not depend on the input.
     *
     * [modulusBytes] is the size of the modulus of [privateKey]. The caught cause is dropped on purpose,
     * because it would tell which check failed.
     */
    @Suppress("SwallowedException")
    fun unwrap(
        privateKey: PrivateKey,
        modulusBytes: Int,
        wrappedKeyBytes: ByteArray,
    ): ByteArray {
        if (wrappedKeyBytes.size != modulusBytes) throw openFailed()
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepSpec())
            return cipher.doFinal(wrappedKeyBytes)
        } catch (e: Exception) {
            throw if (isKeyStateFailure(e)) e else openFailed()
        }
    }

    private fun oaepSpec() = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun openFailed() = CryptoVaultException(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, OPEN_FAILED)
}
