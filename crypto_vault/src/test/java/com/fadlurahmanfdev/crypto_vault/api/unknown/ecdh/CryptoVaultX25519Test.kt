package com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.toHex
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDH
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.internal.ecdh.Hkdf
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class CryptoVaultX25519Test {
    private val x25519 = CryptoVaultX25519.create()
    private val info = "crypto_vault/test/v1/first-to-second".toByteArray()

    /** RFC 7748, section 6.1: the two key pairs and the shared secret. */
    private val alicePrivate = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    private val alicePublic = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    private val bobPrivate = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    private val bobPublic = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    private val sharedSecret = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    @Test
    fun the_public_key_comes_from_the_private_key_as_in_rfc_7748() {
        assertEquals(alicePublic.toHex(), x25519.derivePublicKey(alicePrivate).toHex())
        assertEquals(bobPublic.toHex(), x25519.derivePublicKey(bobPrivate).toHex())
    }

    @Test
    fun either_party_derives_the_key_from_the_published_secret() {
        val expected = Hkdf.derive(sharedSecret, ByteArray(0), info)
        assertEquals(expected.toHex(), x25519.deriveAESKey(alicePrivate, bobPublic, info).toHex())
        assertEquals(expected.toHex(), x25519.deriveAESKey(bobPrivate, alicePublic, info).toHex())
    }

    @Test
    fun info_and_salt_are_used_as_they_are() {
        val salt = "salt".toByteArray()
        val key = x25519.deriveAESKey(alicePrivate, bobPublic, info, salt)
        assertEquals(Hkdf.derive(sharedSecret, salt, info).toHex(), key.toHex())
        assertFalse(key.contentEquals(x25519.deriveAESKey(alicePrivate, bobPublic, info)))
        assertFalse(
            x25519.deriveAESKey(alicePrivate, bobPublic, "other".toByteArray()).contentEquals(
                x25519.deriveAESKey(alicePrivate, bobPublic, info),
            ),
        )
    }

    @Test
    fun any_pair_works_as_a_one_time_key_or_a_kept_key() {
        val first = x25519.generateKey()
        val second = x25519.generateKey()
        assertFalse(first.privateKeyBytes.contentEquals(second.privateKeyBytes))
        assertArrayEquals(first.publicKeyBytes, x25519.derivePublicKey(first.privateKeyBytes))
        val a = x25519.deriveAESKey(first.privateKeyBytes, second.publicKeyBytes, info)
        val b = x25519.deriveAESKey(second.privateKeyBytes, first.publicKeyBytes, info)
        assertArrayEquals(a, b)
    }

    @Test
    fun a_peer_key_of_small_order_is_refused() {
        val zero = ByteArray(32)
        val one = ByteArray(32).also { it[0] = 1 }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { x25519.deriveAESKey(alicePrivate, zero, info) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { x25519.deriveAESKey(alicePrivate, one, info) }
    }

    @Test
    fun keys_of_the_wrong_length_are_refused() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { x25519.derivePublicKey(ByteArray(31)) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { x25519.deriveAESKey(ByteArray(31), bobPublic, info) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { x25519.deriveAESKey(alicePrivate, ByteArray(33), info) }
    }

    @Test
    fun one_key_belongs_to_one_curve() {
        val p256 = CryptoVaultECDH.create().generateKey()
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { x25519.deriveAESKey(alicePrivate, p256.publicKeyBytes, info) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            CryptoVaultECDH.create().deriveAESKey(p256, bobPublic, info)
        }
    }
}
