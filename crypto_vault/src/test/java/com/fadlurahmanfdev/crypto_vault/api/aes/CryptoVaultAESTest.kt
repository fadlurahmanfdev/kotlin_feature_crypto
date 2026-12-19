package com.fadlurahmanfdev.crypto_vault.api.aes

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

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
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { aes.encrypt(key, data, ByteArray(0)) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { aes.decrypt(key, payload, ByteArray(0)) }
    }
}
