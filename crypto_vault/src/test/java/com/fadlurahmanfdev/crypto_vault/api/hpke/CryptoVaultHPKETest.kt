package com.fadlurahmanfdev.crypto_vault.api.hpke

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.tampered
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.withByteFlipped
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import org.bouncycastle.crypto.hpke.HPKE
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoVaultHPKETest {
    private val vault = CryptoVaultHPKE.create()
    private val data = "Passw0rd!".toByteArray()
    private val info = "crypto_vault/test/v1/login-42".toByteArray()
    private val suite = HPKESuite.X25519

    /** An independent RFC 9180 implementation: X25519, HKDF-SHA256, AES-256-GCM in base mode. */
    private val bouncyCastle = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)

    /** Points of small order: X25519 gives all zeros for each of them, whatever the private key. */
    private val smallOrderPoints =
        listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ).map { hex(it) }

    @Test
    fun x25519_round_trips_and_has_the_documented_layout() {
        val key = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, data, info, suite)

        assertTrue(vault.isSupported(suite))
        assertEquals(32, key.privateKeyBytes.size)
        assertEquals(32, key.publicKeyBytes.size)
        assertEquals(32 + data.size + 16, payload.size)
        assertArrayEquals(data, vault.decrypt(key, payload, info, suite))
    }

    @Test
    fun suite_is_x25519_by_default() {
        val key = vault.generateKey()
        val payload = vault.encrypt(key.publicKeyBytes, data, info)

        assertArrayEquals(data, vault.decrypt(key, payload, info, suite))
        assertArrayEquals(data, vault.decrypt(key, payload, info))
    }

    @Test
    fun every_message_uses_a_fresh_ephemeral_key() {
        val key = vault.generateKey(suite)
        val first = vault.encrypt(key.publicKeyBytes, data, info, suite)
        val second = vault.encrypt(key.publicKeyBytes, data, info, suite)

        assertFalse(first.contentEquals(second))
        assertNotEquals(first.copyOfRange(0, 32).toList(), second.copyOfRange(0, 32).toList())
    }

    @Test
    fun empty_and_large_plain_text_round_trip() {
        val key = vault.generateKey(suite)
        val large = ByteArray(1024 * 1024) { it.toByte() }

        assertArrayEquals(ByteArray(0), vault.decrypt(key, vault.encrypt(key.publicKeyBytes, ByteArray(0), info), info))
        assertArrayEquals(large, vault.decrypt(key, vault.encrypt(key.publicKeyBytes, large, info), info))
    }

    @Test
    fun works_with_keys_from_the_x25519_vault() {
        val key = CryptoVaultX25519.create().generateKey()
        assertArrayEquals(data, vault.decrypt(key, vault.encrypt(key.publicKeyBytes, data, info), info))
    }

    @Test
    fun interoperates_with_bouncy_castle() {
        val key = vault.generateKey(suite)
        val privateKey = bouncyCastle.deserializePrivateKey(key.privateKeyBytes, key.publicKeyBytes)

        val ours = vault.encrypt(key.publicKeyBytes, data, info, suite)
        val recipient = bouncyCastle.setupBaseR(ours.copyOfRange(0, 32), privateKey, info)
        assertArrayEquals(data, recipient.open(ByteArray(0), ours.copyOfRange(32, ours.size)))

        val sender = bouncyCastle.setupBaseS(bouncyCastle.deserializePublicKey(key.publicKeyBytes), info)
        val theirs = sender.encapsulation + sender.seal(ByteArray(0), data)
        assertArrayEquals(data, vault.decrypt(key, theirs, info, suite))
    }

    @Test
    fun opening_fails_with_one_code_and_one_message() {
        val key = vault.generateKey(suite)
        val other = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, data, info, suite)
        val attempts =
            listOf<() -> Unit>(
                { vault.decrypt(key, payload.tampered(), info, suite) },
                { vault.decrypt(key, payload.withByteFlipped(0), info, suite) },
                { vault.decrypt(key, payload.withByteFlipped(32), info, suite) },
                { vault.decrypt(key, payload, data, suite) },
                { vault.decrypt(other, payload, info, suite) },
                { vault.decrypt(key, ByteArray(0), info, suite) },
                { vault.decrypt(key, ByteArray(47), info, suite) },
                { vault.decrypt(key, payload.copyOfRange(0, payload.size - 1), info, suite) },
                { vault.decrypt(key, payload + ByteArray(1), info, suite) },
            )

        val messages =
            attempts.map {
                val error = assertThrows(CryptoVaultException::class.java) { it() }
                assertEquals(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, error.code)
                error.message
            }
        assertEquals(1, messages.toSet().size)
    }

    @Test
    fun a_payload_with_only_enc_and_tag_opens_to_empty_text_and_a_shorter_one_does_not() {
        val key = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, ByteArray(0), info, suite)

        assertEquals(48, payload.size)
        assertArrayEquals(ByteArray(0), vault.decrypt(key, payload, info, suite))
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) {
            vault.decrypt(key, payload.copyOfRange(0, 47), info, suite)
        }
    }

    @Test
    fun a_payload_for_another_flow_cannot_be_opened() {
        val key = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, data, "crypto_vault/test/v1/login-42".toByteArray(), suite)

        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) {
            vault.decrypt(key, payload, "crypto_vault/test/v1/login-43".toByteArray(), suite)
        }
    }

    @Test
    fun small_order_enc_is_refused_when_opening() {
        val key = vault.generateKey(suite)
        smallOrderPoints.forEach { point ->
            assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) {
                vault.decrypt(key, point + ByteArray(data.size + 16), info, suite)
            }
        }
    }

    @Test
    fun small_order_public_key_is_refused_when_encrypting() {
        smallOrderPoints.forEach { point ->
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.encrypt(point, data, info, suite) }
        }
    }

    @Test
    fun key_problems_are_invalid_key() {
        val key = vault.generateKey(suite)
        val other = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, data, info, suite)

        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.encrypt(ByteArray(31), data, info, suite) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.encrypt(ByteArray(33), data, info, suite) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.encrypt(ByteArray(0), data, info, suite) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.decrypt(CryptoVaultKeyPair(ByteArray(31), key.publicKeyBytes), payload, info, suite)
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.decrypt(CryptoVaultKeyPair(key.privateKeyBytes, ByteArray(31)), payload, info, suite)
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.decrypt(CryptoVaultKeyPair(key.privateKeyBytes, other.publicKeyBytes), payload, info, suite)
        }
    }

    @Test
    fun argument_problems_are_invalid_argument() {
        val key = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, data, info, suite)

        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { vault.decrypt(key, payload, ByteArray(0), suite) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.encrypt(key.publicKeyBytes, data, ByteArray(0), suite)
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.encrypt(key.publicKeyBytes, ByteArray(16 * 1024 * 1024 + 1), info, suite)
        }
    }

    /** The desktop JVM has no X-Wing provider, so this is the unsupported path. */
    @Test
    fun x_wing_is_reported_as_unsupported() {
        assertFalse(vault.isSupported(HPKESuite.X_WING))
        assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) { vault.generateKey(HPKESuite.X_WING) }
        assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) {
            vault.encrypt(ByteArray(1216), data, info, HPKESuite.X_WING)
        }
        assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) {
            vault.decrypt(CryptoVaultKeyPair(ByteArray(32), ByteArray(1216)), ByteArray(2000), info, HPKESuite.X_WING)
        }
    }
}
