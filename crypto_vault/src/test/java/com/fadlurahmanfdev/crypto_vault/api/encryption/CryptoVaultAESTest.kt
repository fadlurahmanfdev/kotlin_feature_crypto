package com.fadlurahmanfdev.crypto_vault.api.encryption

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class CryptoVaultAESTest {
    private val data = "Passw0rd!".toByteArray()
    private val aad = "com.example/v1/test".toByteArray()
    private val aes = CryptoVaultAES.create()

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
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.decrypt(key, payload, ByteArray(0)) }
    }

    @Test
    fun aad_is_optional() {
        val key = aes.generateKey()
        val payload = aes.encrypt(key, data)
        assertArrayEquals(data, aes.decrypt(key, payload))
        assertArrayEquals(data, aes.decrypt(key, payload, ByteArray(0)))
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.decrypt(key, payload, aad) }
    }

    @Test
    fun the_payload_is_nonce_then_cipher_text_then_tag_and_any_aes_gcm_library_opens_it() {
        val key = aes.generateKey()
        val payload = aes.encrypt(key, data, aad)
        assertEquals(12 + data.size + 16, payload.size)
        val plain =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, payload.copyOfRange(0, 12)))
                updateAAD(aad)
                doFinal(payload.copyOfRange(12, payload.size))
            }
        assertArrayEquals(data, plain)
    }

    @Test
    fun a_payload_from_another_library_is_opened() {
        val key = aes.generateKey()
        val nonce = ByteArray(12) { it.toByte() }
        val sealed =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
                updateAAD(aad)
                doFinal(data)
            }
        assertArrayEquals(data, aes.decrypt(key, nonce + sealed, aad))
    }
}
