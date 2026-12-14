package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE, sdk = [24, 30, 31, 32])
class KeystoreApiLevelTest {
    private val vault = CryptoVaultX25519AndroidKeyStore.create()

    private fun assertNotSupported(block: () -> Unit) {
        val error = assertThrows(CryptoVaultException::class.java) { block() }
        assertEquals(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED, error.code)
    }

    @Test
    fun x25519_keystore_is_rejected_below_api_33() {
        assertNotSupported { vault.generateKey("alias") }
        assertNotSupported { vault.getPublicKey("alias") }
        assertNotSupported { vault.deriveAESKey("alias", ByteArray(32), infoBytes = byteArrayOf(1)) }
    }
}
