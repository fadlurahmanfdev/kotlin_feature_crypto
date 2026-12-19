package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultEC
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSA
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.RSAEncryptionPadding
import com.fadlurahmanfdev.crypto_vault.model.RSASignaturePadding
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SoftwareVaultTest {
    private val data = "Passw0rd!".toByteArray()
    private val aad = "com.example/v1/test".toByteArray()
    private val aes = CryptoVaultAES.create()
    private val rsa = CryptoVaultRSA.create()
    private val ec = CryptoVaultEC.create()
    private val ed25519 = CryptoVaultED25519.create()

    private fun assertCode(
        code: CryptoVaultErrorCode,
        block: () -> Unit,
    ) {
        assertEquals(code, assertThrows(CryptoVaultException::class.java) { block() }.code)
    }

    private fun ByteArray.tampered() = copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

    @Test
    fun aes_round_trips() {
        val key = aes.generateKey()
        assertEquals(32, key.size)
        val payload = aes.encrypt(key, data, aad)
        assertArrayEquals(data, aes.decrypt(key, payload, aad))
        assertArrayEquals(ByteArray(0), aes.decrypt(key, aes.encrypt(key, ByteArray(0), aad), aad))
    }

    @Test
    fun aes_reports_errors_with_codes() {
        val key = aes.generateKey()
        val payload = aes.encrypt(key, data, aad)
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.decrypt(key, payload.tampered(), aad) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.decrypt(key, payload, "other".toByteArray()) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.decrypt(aes.generateKey(), payload, aad) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.decrypt(key, ByteArray(3), aad) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { aes.encrypt(ByteArray(7), data, aad) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { aes.encrypt(ByteArray(16), data, aad) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { aes.decrypt(ByteArray(24), payload, aad) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { aes.encrypt(key, data, ByteArray(0)) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { aes.decrypt(key, payload, ByteArray(0)) }
    }

    @Test
    fun rsa_encrypts_and_signs_from_key_bytes() {
        val key = rsa.generateKey()
        for (padding in RSAEncryptionPadding.values()) {
            val encrypted = rsa.encrypt(key.publicKeyBytes, data, padding)
            assertArrayEquals(data, rsa.decrypt(key.privateKeyBytes, encrypted, padding))
        }
        // PSS is checked on a device: the desktop JVM does not know Android's name for it.
        val signature = rsa.sign(key.privateKeyBytes, data, RSASignaturePadding.PKCS1)
        assertTrue(rsa.verify(key.publicKeyBytes, data, signature, RSASignaturePadding.PKCS1))
        assertFalse(rsa.verify(key.publicKeyBytes, data, signature.tampered(), RSASignaturePadding.PKCS1))
        assertCode(CryptoVaultErrorCode.INVALID_KEY_SIZE) { rsa.generateKey(1024) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { rsa.encrypt(ByteArray(3), data) }
    }

    @Test
    fun ec_signs_encrypts_and_agrees() {
        val alice = ec.generateKey()
        val bob = ec.generateKey()

        val signature = ec.sign(alice.privateKeyBytes, data)
        assertTrue(ec.verify(alice.publicKeyBytes, data, signature))
        assertFalse(ec.verify(bob.publicKeyBytes, data, signature))
        assertFalse(ec.verify(alice.publicKeyBytes, data, ByteArray(3)))

        val encrypted = ec.encrypt(bob.publicKeyBytes, data)
        assertArrayEquals(data, ec.decrypt(bob.privateKeyBytes, encrypted))
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) {
            ec.decrypt(bob.privateKeyBytes, encrypted.tampered())
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ec.decrypt(bob.privateKeyBytes, ByteArray(2)) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { ec.decrypt(bob.privateKeyBytes, ByteArray(40) { -1 }) }

        val info = "test/session".toByteArray()
        val aliceKey = ec.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, infoBytes = info)
        assertArrayEquals(aliceKey, ec.deriveAESKey(bob.privateKeyBytes, alice.publicKeyBytes, infoBytes = info))
        val otherKey = ec.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, infoBytes = "other".toByteArray())
        assertFalse(aliceKey.contentEquals(otherKey))
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            ec.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, infoBytes = ByteArray(0))
        }
    }

    @Test
    fun ed25519_signs_with_raw_keys() {
        val key = ed25519.generateKey()
        assertEquals(32, key.privateKeyBytes.size)
        assertEquals(32, key.publicKeyBytes.size)

        val signature = ed25519.sign(key.privateKeyBytes, data)
        assertEquals(64, signature.size)
        assertTrue(ed25519.verify(key.publicKeyBytes, data, signature))
        assertFalse(ed25519.verify(key.publicKeyBytes, data, signature.tampered()))
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ed25519.verify(ByteArray(44), data, signature) }
    }
}
