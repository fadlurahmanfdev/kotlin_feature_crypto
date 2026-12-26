package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.SignatureException
import javax.crypto.IllegalBlockSizeException

class VaultCallAuthTest {
    @Test
    fun `a longer not-authenticated message is still recognised`() {
        val cause = RuntimeException("Key user not authenticated (internal Keystore code: -26)")
        for (error in listOf(IllegalBlockSizeException().apply { initCause(cause) }, SignatureException(cause))) {
            assertEquals(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED, mapFailure("sign", error).code)
        }
    }
}
