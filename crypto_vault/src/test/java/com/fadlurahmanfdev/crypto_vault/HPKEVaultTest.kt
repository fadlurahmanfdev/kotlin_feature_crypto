package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.api.hpke.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import org.bouncycastle.crypto.hpke.HPKE
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HPKEVaultTest {
    private val vault = CryptoVaultHPKE.create()
    private val data = "Passw0rd!".toByteArray()
    private val info = "test/hpke".toByteArray()
    private val suite = HPKESuite.X25519

    /** An independent RFC 9180 implementation: X25519, HKDF-SHA256, AES-256-GCM in base mode. */
    private val bouncyCastle = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)

    private fun assertCode(
        code: CryptoVaultErrorCode,
        block: () -> Unit,
    ) {
        assertEquals(code, assertThrows(CryptoVaultException::class.java) { block() }.code)
    }

    private fun ByteArray.tampered() = copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

    @Test
    fun x25519_round_trips() {
        val key = vault.generateKey(suite)
        val first = vault.encrypt(key.publicKeyBytes, data, info, suite)

        assertTrue(vault.isSupported(suite))
        assertEquals(32 + data.size + 16, first.size)
        assertArrayEquals(data, vault.decrypt(key, first, info, suite))
        assertFalse(first.contentEquals(vault.encrypt(key.publicKeyBytes, data, info, suite)))
    }

    @Test
    fun x25519_works_with_keys_from_the_x25519_vault() {
        val key = CryptoVaultX25519.create().generateKey()
        assertArrayEquals(data, vault.decrypt(key, vault.encrypt(key.publicKeyBytes, data, info, suite), info, suite))
    }

    @Test
    fun x25519_interoperates_with_bouncy_castle() {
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
    fun x25519_reports_errors_with_codes() {
        val key = vault.generateKey(suite)
        val other = vault.generateKey(suite)
        val payload = vault.encrypt(key.publicKeyBytes, data, info, suite)

        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(key, payload.tampered(), info, suite) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(key, ByteArray(2), info, suite) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(key, payload, data, suite) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(other, payload, info, suite) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { vault.decrypt(key, payload, ByteArray(0), suite) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.encrypt(key.publicKeyBytes, data, ByteArray(0), suite)
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.encrypt(ByteArray(31), data, info, suite) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.encrypt(ByteArray(32), data, info, suite) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.decrypt(CryptoVaultKeyPair(key.privateKeyBytes, other.publicKeyBytes), payload, info, suite)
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
    }
}
