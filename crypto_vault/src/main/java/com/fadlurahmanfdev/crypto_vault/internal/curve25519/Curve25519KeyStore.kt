package com.fadlurahmanfdev.crypto_vault.internal.curve25519

import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.core.CryptoVaultExceptionCodes
import java.security.InvalidAlgorithmParameterException
import java.security.PublicKey
import java.security.interfaces.EdECPublicKey
import java.security.interfaces.XECPublicKey
import java.security.spec.NamedParameterSpec

/**
 * Shared Android Keystore rules for Curve25519 keys.
 *
 * Ed25519 and X25519 are different key types. StrongBox does not implement either curve.
 */
internal object Curve25519KeyStore {
    const val KEY_PROVIDER = "AndroidKeyStore"
    const val MIN_API = Build.VERSION_CODES.TIRAMISU

    private val ED25519_OID = byteArrayOf(0x06, 0x03, 0x2b, 0x65, 0x70)
    private val X25519_OID = byteArrayOf(0x06, 0x03, 0x2b, 0x65, 0x6e)

    fun requireApi(algorithmLabel: String) {
        if (Build.VERSION.SDK_INT < MIN_API) {
            throw CryptoVaultExceptionCodes.algorithmNotSupported(
                message = "$algorithmLabel Android Keystore requires API $MIN_API or higher",
            )
        }
    }

    fun rejectStrongBox(strongBoxBacked: Boolean) {
        if (strongBoxBacked) {
            throw CryptoVaultExceptionCodes.strongBoxNotSupported(
                message = "StrongBox does not support Ed25519 or X25519 keys",
            )
        }
    }

    fun isEd25519(publicKey: PublicKey): Boolean {
        if (Build.VERSION.SDK_INT >= MIN_API && publicKey is EdECPublicKey) {
            val name = publicKey.params.name
            if (name.equals("Ed25519", ignoreCase = true) || name.equals("EdDSA", ignoreCase = true)) {
                return true
            }
        }
        val algorithm = publicKey.algorithm
        if (algorithm.equals("Ed25519", ignoreCase = true) || algorithm.equals("EdDSA", ignoreCase = true)) {
            return true
        }
        return containsSequence(publicKey.encoded, ED25519_OID)
    }

    fun isX25519(publicKey: PublicKey): Boolean {
        if (Build.VERSION.SDK_INT >= MIN_API && publicKey is XECPublicKey) {
            val name = (publicKey.params as? NamedParameterSpec)?.name
            if (name.equals("X25519", ignoreCase = true)) {
                return true
            }
        }
        val algorithm = publicKey.algorithm
        if (algorithm.equals("X25519", ignoreCase = true) || algorithm.equals("XDH", ignoreCase = true)) {
            return true
        }
        return containsSequence(publicKey.encoded, X25519_OID)
    }

    fun mapFailure(error: Throwable, fallbackMessage: String): CryptoVaultException {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && error is StrongBoxUnavailableException) {
            return CryptoVaultExceptionCodes.strongBoxNotSupported(
                message = "StrongBox does not support Ed25519 or X25519 keys",
                cause = error,
            )
        }
        if (error is InvalidAlgorithmParameterException &&
            error.message?.contains("StrongBox", ignoreCase = true) == true
        ) {
            return CryptoVaultExceptionCodes.strongBoxNotSupported(
                message = "StrongBox does not support Ed25519 or X25519 keys",
                cause = error,
            )
        }
        return when (error) {
            is KeyPermanentlyInvalidatedException -> CryptoVaultExceptionCodes.keyPermanentlyInvalidated(
                message = "Android Keystore key is permanently invalidated and must be regenerated",
                cause = error,
            )
            is UserNotAuthenticatedException -> CryptoVaultExceptionCodes.userNotAuthenticated(
                message = "User must authenticate before using this Android Keystore key",
                cause = error,
            )
            else -> CryptoVaultExceptionCodes.unknown(
                message = fallbackMessage,
                cause = error,
            )
        }
    }

    private fun containsSequence(encoded: ByteArray?, sequence: ByteArray): Boolean {
        if (encoded == null || encoded.size < sequence.size) return false
        for (start in 0..encoded.size - sequence.size) {
            var matches = true
            for (offset in sequence.indices) {
                if (encoded[start + offset] != sequence[offset]) {
                    matches = false
                    break
                }
            }
            if (matches) return true
        }
        return false
    }
}
