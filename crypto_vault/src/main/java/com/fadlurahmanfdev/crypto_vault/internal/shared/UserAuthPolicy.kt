package com.fadlurahmanfdev.crypto_vault.internal.shared

import android.os.Build
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType

/** The authentication settings of a new key. [timeoutSeconds] `0` means every use. */
internal data class UserAuthSettings(
    val timeoutSeconds: Int,
    val type: UserAuthenticationType,
    val invalidatedByBiometricEnrollment: Boolean,
)

/** Which authentication settings this Android version can give a key. It never gives a weaker key instead. */
internal object UserAuthPolicy {
    private val DEFAULTS = KeyProtection()

    /** `null` when [protection] asks for no user authentication. */
    fun resolve(
        protection: KeyProtection,
        sdkInt: Int,
        perUseSupported: Boolean,
    ): UserAuthSettings? {
        val seconds = protection.userAuthenticationValiditySeconds
        if (seconds == null) {
            requireDefaults(protection)
            return null
        }
        if (seconds < 0) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "userAuthenticationValiditySeconds must not be negative, but was $seconds",
            )
        }
        if (seconds == 0 && !perUseSupported) {
            throw unsupported("Authentication for every use is not supported for key agreement keys")
        }
        if (sdkInt < Build.VERSION_CODES.R) requireFixedType(protection.userAuthenticationType, seconds)
        return UserAuthSettings(seconds, protection.userAuthenticationType, protection.invalidatedByBiometricEnrollment)
    }

    private fun requireDefaults(protection: KeyProtection) {
        val changed =
            protection.userAuthenticationType != DEFAULTS.userAuthenticationType ||
                protection.invalidatedByBiometricEnrollment != DEFAULTS.invalidatedByBiometricEnrollment
        if (changed) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "userAuthenticationType and invalidatedByBiometricEnrollment need userAuthenticationValiditySeconds",
            )
        }
    }

    /** Before API 30 a per-use key takes a biometric only, and a time window takes biometric or credential. */
    private fun requireFixedType(
        type: UserAuthenticationType,
        seconds: Int,
    ) {
        val fixed =
            if (seconds == 0) {
                UserAuthenticationType.BIOMETRIC_STRONG
            } else {
                UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL
            }
        if (type != fixed) {
            throw unsupported("Before API ${Build.VERSION_CODES.R} this key can only use $fixed, not $type")
        }
    }

    private fun unsupported(message: String) =
        CryptoVaultException(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED, message)
}
