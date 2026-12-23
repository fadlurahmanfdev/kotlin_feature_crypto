package com.fadlurahmanfdev.crypto_vault.internal.aes

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.mapFailure
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class AesAeadTest {
    private val key: SecretKey = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
    private val otherKey: SecretKey = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
    private val data = "Passw0rd!".toByteArray()
    private val aad = "com.example/v1/test".toByteArray()

    private fun failureOf(block: () -> Unit): CryptoVaultException =
        assertThrows(CryptoVaultException::class.java) {
            block()
        }

    @Test
    fun payload_is_nonce_cipher_text_and_tag() {
        val payload = AesAead.seal(key, data, aad)
        assertEquals(12 + data.size + 16, payload.size)
        assertArrayEquals(data, AesAead.open(key, payload, aad))
    }

    @Test
    fun every_message_gets_a_new_nonce() {
        val nonces = (1..1000).map { AesAead.seal(key, data, aad).copyOfRange(0, 12).toList() }.toSet()
        assertEquals(1000, nonces.size)
    }

    @Test
    fun opens_a_payload_made_by_plain_jca() {
        val iv = ByteArray(12) { (it * 3).toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        val payload = iv + cipher.doFinal(data)

        assertArrayEquals(data, AesAead.open(key, payload, aad))
    }

    @Test
    fun a_payload_can_be_opened_by_plain_jca() {
        val payload = AesAead.seal(key, data, aad)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, payload.copyOfRange(0, 12)))
        cipher.updateAAD(aad)

        assertArrayEquals(data, cipher.doFinal(payload.copyOfRange(12, payload.size)))
    }

    @Test
    fun every_way_to_fail_gives_the_same_error() {
        val payload = AesAead.seal(key, data, aad)
        val cases =
            mutableMapOf<String, () -> Unit>(
                "wrong key" to { AesAead.open(otherKey, payload, aad) },
                "wrong aad" to { AesAead.open(key, payload, "other".toByteArray()) },
                "empty payload" to { AesAead.open(key, ByteArray(0), aad) },
                "shorter than nonce and tag" to { AesAead.open(key, payload.copyOf(27), aad) },
                "tag cut by one byte" to { AesAead.open(key, payload.copyOf(payload.size - 1), aad) },
                "byte added" to { AesAead.open(key, payload + 0, aad) },
            )
        for (index in payload.indices) {
            cases["changed byte $index"] = {
                AesAead.open(key, payload.copyOf().also { it[index] = (it[index] + 1).toByte() }, aad)
            }
        }

        for ((name, block) in cases) {
            val error = failureOf(block)
            assertEquals(name, CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, error.code)
            assertEquals(name, "Failed to decrypt with AES", error.message)
            assertNull(name, error.cause)
        }
    }

    @Test
    fun aad_is_optional_and_must_match() {
        val payload = AesAead.seal(key, data)
        assertArrayEquals(data, AesAead.open(key, payload))
        assertEquals(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, failureOf { AesAead.open(key, payload, aad) }.code)
        assertEquals(
            CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED,
            failureOf { AesAead.open(key, AesAead.seal(key, data, aad)) }.code,
        )
    }

    @Test
    fun a_key_state_failure_is_not_reported_as_bad_data() {
        // What Keystore throws from doFinal when the unlock time has run out.
        val wrapped = IllegalBlockSizeException().apply { initCause(Exception("Key user not authenticated")) }

        assertFalse(AesAead.isBadData(wrapped))
        assertTrue(AesAead.isBadData(IllegalBlockSizeException()))
        assertEquals(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED, mapFailure("decrypt with AES", wrapped).code)
    }

    @Test
    fun one_message_is_limited_to_16_MiB() {
        val atLimit = ByteArray(AesAead.MAX_PLAIN_TEXT_BYTES)
        val payload = AesAead.seal(key, atLimit, aad)
        assertEquals(AesAead.MAX_PLAIN_TEXT_BYTES + AesAead.OVERHEAD_BYTES, payload.size)
        assertTrue(AesAead.open(key, payload, aad).contentEquals(atLimit))

        val tooBig = ByteArray(AesAead.MAX_PLAIN_TEXT_BYTES + 1)
        assertEquals(CryptoVaultErrorCode.INVALID_ARGUMENT, failureOf { AesAead.seal(key, tooBig, aad) }.code)
        assertEquals(
            CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED,
            failureOf { AesAead.open(key, ByteArray(payload.size + 1), aad) }.code,
        )
    }
}
