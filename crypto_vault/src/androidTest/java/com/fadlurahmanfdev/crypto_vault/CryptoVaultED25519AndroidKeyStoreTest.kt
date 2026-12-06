package com.fadlurahmanfdev.crypto_vault

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.curve25519.Curve25519KeyStore
import com.fadlurahmanfdev.crypto_vault.internal.ed25519.Ed25519Transformation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CryptoVaultED25519AndroidKeyStoreTest {
    private val vault = CryptoVaultED25519AndroidKeyStore.create()
    private val plainTextBytes = "Plain Signature Text".toByteArray()

    @Test
    fun generate_key_below_api_33_throws_algorithm_not_supported() {
        assumeTrue(Build.VERSION.SDK_INT < Curve25519KeyStore.MIN_API)
        try {
            vault.generateKey(keyStoreAlias = "ed25519_too_old")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("ALGORITHM_NOT_SUPPORTED", e.code)
        }
    }

    @Test
    fun generate_sign_and_verify() {
        assumeTrue(Build.VERSION.SDK_INT >= Curve25519KeyStore.MIN_API)
        val alias = alias("sign")
        vault.deleteKey(alias)
        try {
            val generated = vault.generateKey(keyStoreAlias = alias)
            assertTrue(vault.isKeyExist(alias))
            val loaded = vault.getKey(alias)

            val signatureBytes = vault.sign(
                privateKey = generated.private,
                plainTextBytes = plainTextBytes,
            )
            assertEquals(64, signatureBytes.size)
            assertTrue(
                vault.verify(
                    publicKey = loaded.public,
                    signatureBytes = signatureBytes,
                    plainTextBytes = plainTextBytes,
                ),
            )
        } finally {
            vault.deleteKey(alias)
        }
    }

    @Test
    fun verify_tampered_signature_returns_false() {
        assumeTrue(Build.VERSION.SDK_INT >= Curve25519KeyStore.MIN_API)
        val alias = alias("tamper")
        vault.deleteKey(alias)
        try {
            val key = vault.generateKey(keyStoreAlias = alias)
            val signatureBytes = vault.sign(privateKey = key.private, plainTextBytes = plainTextBytes)
            val tampered = signatureBytes.copyOf().also { it[0] = (it[0] + 1).toByte() }
            assertFalse(
                vault.verify(
                    publicKey = key.public,
                    signatureBytes = tampered,
                    plainTextBytes = plainTextBytes,
                ),
            )
        } finally {
            vault.deleteKey(alias)
        }
    }

    @Test
    fun get_key_missing_alias_throws_key_not_found() {
        try {
            vault.getKey("missing_ed25519_${System.currentTimeMillis()}")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("KEY_NOT_FOUND", e.code)
        }
    }

    @Test
    fun get_key_rejects_non_ed25519_alias() {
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
    fun generate_key_with_blank_alias_throws_invalid_key_alias() {
        try {
            vault.generateKey(keyStoreAlias = " ")
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("INVALID_KEY_ALIAS", e.code)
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

    @Test
    fun sign_rejects_input_longer_than_16_kib() {
        assumeTrue(Build.VERSION.SDK_INT >= Curve25519KeyStore.MIN_API)
        val alias = alias("long")
        vault.deleteKey(alias)
        try {
            val key = vault.generateKey(keyStoreAlias = alias)
            vault.sign(
                privateKey = key.private,
                plainTextBytes = ByteArray(Ed25519Transformation.MAX_SIGN_INPUT_BYTES + 1),
            )
            fail("Expected CryptoVaultException")
        } catch (e: CryptoVaultException) {
            assertEquals("UNKNOWN", e.code)
        } finally {
            vault.deleteKey(alias)
        }
    }

    private fun alias(name: String): String = "ed25519_${name}_${System.currentTimeMillis()}"
}
