package com.fadlurahmanfdev.crypto_vault

import android.os.Build
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.curve25519.Curve25519KeyStore
import com.fadlurahmanfdev.crypto_vault.internal.ed25519.Ed25519Transformation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.security.PrivateKey
import java.security.PublicKey

class Curve25519KeyStoreTest {

    @Test
    fun ed25519_oid_is_recognized() {
        val publicKey = fakePublicKey(
            algorithm = "EC",
            encoded = byteArrayOf(0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70),
        )
        assertTrue(Curve25519KeyStore.isEd25519(publicKey))
        assertFalse(Curve25519KeyStore.isX25519(publicKey))
    }

    @Test
    fun x25519_oid_is_recognized() {
        val publicKey = fakePublicKey(
            algorithm = "EC",
            encoded = byteArrayOf(0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e),
        )
        assertTrue(Curve25519KeyStore.isX25519(publicKey))
        assertFalse(Curve25519KeyStore.isEd25519(publicKey))
    }

    @Test
    fun algorithm_name_identifies_curve_without_oid() {
        assertTrue(Curve25519KeyStore.isEd25519(fakePublicKey("Ed25519", byteArrayOf())))
        assertTrue(Curve25519KeyStore.isX25519(fakePublicKey("X25519", byteArrayOf())))
    }

    @Test
    fun generate_key_below_api_33_throws_algorithm_not_supported() {
        assumeTrue(Build.VERSION.SDK_INT < Curve25519KeyStore.MIN_API)

        try {
            CryptoVaultED25519AndroidKeyStore.create().generateKey(keyStoreAlias = "ed25519_unit")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("ALGORITHM_NOT_SUPPORTED", e.code)
        }

        try {
            CryptoVaultX25519AndroidKeyStore.create().generateKey(keyStoreAlias = "x25519_unit")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("ALGORITHM_NOT_SUPPORTED", e.code)
        }
    }

    @Test
    fun blank_alias_throws_before_api_check() {
        try {
            CryptoVaultED25519AndroidKeyStore.create().generateKey(keyStoreAlias = " ")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("INVALID_KEY_ALIAS", e.code)
        }
    }

    @Test
    fun sign_rejects_input_longer_than_16_kib() {
        val privateKey = object : PrivateKey {
            override fun getAlgorithm(): String = "Ed25519"
            override fun getFormat(): String? = null
            override fun getEncoded(): ByteArray? = null
        }
        try {
            CryptoVaultED25519AndroidKeyStore.create().sign(
                privateKey = privateKey,
                plainTextBytes = ByteArray(Ed25519Transformation.MAX_SIGN_INPUT_BYTES + 1),
            )
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("UNKNOWN", e.code)
        }
    }

    private fun fakePublicKey(algorithm: String, encoded: ByteArray): PublicKey {
        return object : PublicKey {
            override fun getAlgorithm(): String = algorithm
            override fun getFormat(): String = "X.509"
            override fun getEncoded(): ByteArray = encoded
        }
    }
}
