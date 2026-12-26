package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType.BIOMETRIC_STRONG
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType.BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType.DEVICE_CREDENTIAL
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class UserAuthPolicyTest {
    private fun resolve(
        seconds: Int?,
        type: UserAuthenticationType = BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL,
        sdk: Int = 30,
        perUse: Boolean = true,
        invalidated: Boolean = true,
    ) = UserAuthPolicy.resolve(
        KeyProtection(
            userAuthenticationValiditySeconds = seconds,
            userAuthenticationType = type,
            invalidatedByBiometricEnrollment = invalidated,
        ),
        sdk,
        perUse,
    )

    private fun assertCode(
        code: CryptoVaultErrorCode,
        block: () -> Unit,
    ) = assertEquals(code, assertThrows(CryptoVaultException::class.java) { block() }.code)

    @Test
    fun `no validity means no authentication`() {
        assertNull(resolve(null))
    }

    @Test
    fun `from API 30 every type works for every use and for a time window`() {
        for (type in UserAuthenticationType.values()) {
            for (seconds in listOf(0, 30)) {
                assertEquals(UserAuthSettings(seconds, type, false), resolve(seconds, type, invalidated = false))
            }
        }
    }

    @Test
    fun `before API 30 only the combinations of the platform work`() {
        val supported = setOf(0 to BIOMETRIC_STRONG, 30 to BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL)
        val cases = listOf(0, 30).flatMap { seconds -> UserAuthenticationType.values().map { seconds to it } }
        for ((seconds, type) in cases) {
            if (seconds to type in supported) {
                assertEquals(UserAuthSettings(seconds, type, true), resolve(seconds, type, sdk = 24))
            } else {
                assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) { resolve(seconds, type, sdk = 29) }
            }
        }
    }

    @Test
    fun `every use is refused for a key that cannot do it`() {
        assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) { resolve(0, perUse = false) }
        assertEquals(30, resolve(30, perUse = false)?.timeoutSeconds)
    }

    @Test
    fun `settings that would be ignored are refused`() {
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { resolve(-1) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { resolve(null, BIOMETRIC_STRONG) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { resolve(null, DEVICE_CREDENTIAL) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { resolve(null, invalidated = false) }
    }
}
