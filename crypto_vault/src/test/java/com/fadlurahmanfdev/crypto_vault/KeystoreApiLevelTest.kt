package com.fadlurahmanfdev.crypto_vault

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.ecdh.CryptoVaultECDHAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.ECDHRole
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@SuppressLint("NewApi") // Calls below the required API on purpose.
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

    @Test
    fun ed25519_keystore_is_rejected_below_api_33() {
        val ed25519 = CryptoVaultED25519AndroidKeyStore.create()
        assertNotSupported { ed25519.generateKey("alias") }
        assertNotSupported { ed25519.getPublicKey("alias") }
        assertNotSupported { ed25519.getKeyInfo("alias") }
        assertNotSupported { ed25519.sign("alias", byteArrayOf(1), byteArrayOf(2)) }
        assertNotSupported { ed25519.verify("alias", byteArrayOf(1), byteArrayOf(2), ByteArray(64)) }
    }

    @Test
    @Config(sdk = [24, 30])
    fun ecdh_keystore_is_rejected_below_api_31() {
        val ecdh = CryptoVaultECDHAndroidKeyStore.create()
        assertNotSupported { ecdh.generateKey("alias") }
        assertNotSupported { ecdh.getPublicKey("alias") }
        assertNotSupported { ecdh.getKeyInfo("alias") }
        assertNotSupported {
            ecdh.deriveAESKey("alias", ByteArray(91), ECDHRole.INITIATOR, byteArrayOf(1))
        }
    }
}
