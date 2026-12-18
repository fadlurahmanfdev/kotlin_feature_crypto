package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.Hkdf
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class X25519VaultTest {
    private val vault = CryptoVaultX25519.create()
    private val info = "test/x25519".toByteArray()

    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun assertCode(
        code: CryptoVaultErrorCode,
        block: () -> Unit,
    ) {
        assertEquals(code, assertThrows(CryptoVaultException::class.java) { block() }.code)
    }

    @Test
    fun matches_rfc_7748_section_6_1() {
        val alicePrivate = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        val bobPrivate = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        val shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        val expected = Hkdf.derive(shared, ByteArray(0), info)

        assertArrayEquals(expected, vault.deriveAESKey(alicePrivate, bobPublic, infoBytes = info))
        assertArrayEquals(expected, vault.deriveAESKey(bobPrivate, alicePublic, infoBytes = info))
    }

    @Test
    fun both_sides_derive_the_same_key_from_generated_keys() {
        val alice = vault.generateKey()
        val bob = vault.generateKey()

        assertEquals(32, alice.privateKeyBytes.size)
        assertEquals(32, alice.publicKeyBytes.size)
        assertArrayEquals(
            vault.deriveAESKey(alice.privateKeyBytes, bob.publicKeyBytes, infoBytes = info),
            vault.deriveAESKey(bob.privateKeyBytes, alice.publicKeyBytes, infoBytes = info),
        )
    }

    @Test
    fun rejects_unsafe_input() {
        val key = vault.generateKey()
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.deriveAESKey(key.privateKeyBytes, key.publicKeyBytes, infoBytes = ByteArray(0))
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.deriveAESKey(key.privateKeyBytes, ByteArray(31), infoBytes = info)
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.deriveAESKey(ByteArray(33), key.publicKeyBytes, infoBytes = info)
        }
        // A low-order point would make the shared secret all zero.
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.deriveAESKey(key.privateKeyBytes, ByteArray(32), infoBytes = info)
        }
    }
}
