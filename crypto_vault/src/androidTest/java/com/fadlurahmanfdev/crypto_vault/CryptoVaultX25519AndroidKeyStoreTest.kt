package com.fadlurahmanfdev.crypto_vault

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.curve25519.Curve25519KeyStore
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CryptoVaultX25519AndroidKeyStoreTest {
    private val vault = CryptoVaultX25519AndroidKeyStore.create()

    @Test
    fun generate_key_below_api_33_throws_algorithm_not_supported() {
        assumeTrue(Build.VERSION.SDK_INT < Curve25519KeyStore.MIN_API)
        try {
            vault.generateKey(keyStoreAlias = "x25519_too_old")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("ALGORITHM_NOT_SUPPORTED", e.code)
        }
    }

    @Test
    fun two_aliases_derive_the_same_aes_key() {
        assumeTrue(Build.VERSION.SDK_INT >= Curve25519KeyStore.MIN_API)
        val aliceAlias = alias("alice")
        val bobAlias = alias("bob")
        vault.deleteKey(aliceAlias)
        vault.deleteKey(bobAlias)
        try {
            val aliceKey = vault.generateKey(keyStoreAlias = aliceAlias)
            val bobKey = vault.generateKey(keyStoreAlias = bobAlias)
            assertTrue(vault.isKeyExist(aliceAlias))
            val loadedBob = vault.getKey(bobAlias)

            val aliceSecret = vault.generateSharedSecret(
                privateKey = aliceKey.private,
                publicKey = loadedBob.public,
            )
            val bobSecret = vault.generateSharedSecret(
                privateKey = bobKey.private,
                publicKey = aliceKey.public,
            )
            assertTrue(aliceSecret.isNotEmpty())
            assertArrayEquals(aliceSecret, bobSecret)

            val saltBytes = "salt".toByteArray()
            val infoBytes = "CryptoVaultX25519-AES-256-GCM".toByteArray()
            val aliceAes = vault.deriveAESKey(
                sharedSecretBytes = aliceSecret,
                saltBytes = saltBytes,
                infoBytes = infoBytes,
            ).encoded
            val bobAes = vault.deriveAESKey(
                sharedSecretBytes = bobSecret,
                saltBytes = saltBytes,
                infoBytes = infoBytes,
            ).encoded
            assertEquals(32, aliceAes.size)
            assertArrayEquals(aliceAes, bobAes)
        } finally {
            vault.deleteKey(aliceAlias)
            vault.deleteKey(bobAlias)
        }
    }

    @Test
    fun get_key_missing_alias_throws_key_not_found() {
        try {
            vault.getKey("missing_x25519_${System.currentTimeMillis()}")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("KEY_NOT_FOUND", e.code)
        }
    }

    @Test
    fun get_key_rejects_non_x25519_alias() {
        val alias = alias("mismatch")
        val ecVault = CryptoVaultECAndroidKeyStore.create()
        ecVault.generateKey(keyStoreAlias = alias)
        try {
            vault.getKey(alias)
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("KEY_TYPE_MISMATCH", e.code)
        } finally {
            vault.deleteKey(alias)
        }
    }

    @Test
    fun generate_key_strong_box_throws() {
        assumeTrue(Build.VERSION.SDK_INT >= Curve25519KeyStore.MIN_API)
        try {
            vault.generateKey(keyStoreAlias = alias("strongbox"), strongBoxBacked = true)
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("STRONG_BOX_NOT_SUPPORTED", e.code)
        }
    }

    private fun alias(name: String): String = "x25519_${name}_${System.currentTimeMillis()}"
}
