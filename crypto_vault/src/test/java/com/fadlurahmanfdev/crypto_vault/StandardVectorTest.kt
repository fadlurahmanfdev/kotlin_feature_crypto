package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.internal.ecdh.Hkdf
import com.fadlurahmanfdev.crypto_vault.internal.shared.Curve25519
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Published test vectors, so that replacing BouncyCastle cannot change any output. */
class StandardVectorTest {
    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun hkdf_matches_rfc_5869_case_1() {
        val output =
            Hkdf.derive(
                inputKeyMaterial = ByteArray(22) { 0x0b },
                salt = hex("000102030405060708090a0b0c"),
                info = hex("f0f1f2f3f4f5f6f7f8f9"),
                length = 42,
            )
        assertArrayEquals(
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
            output,
        )
    }

    @Test
    fun hkdf_matches_rfc_5869_case_3_without_salt_or_info() {
        val output = Hkdf.derive(ByteArray(22) { 0x0b }, ByteArray(0), ByteArray(0), length = 42)
        assertArrayEquals(
            hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
            output,
        )
    }

    @Test
    fun curve25519_public_keys_are_told_apart_by_their_encoding() {
        // RFC 8410 header for OID 1.3.101.112 (Ed25519) and for 1.3.101.110 (X25519), then a 32-byte key.
        val ed25519 = hex("302a300506032b6570032100") + ByteArray(32) { 1 }
        val x25519 = hex("302a300506032b656e032100") + ByteArray(32) { 1 }
        assertTrue(Curve25519.isEd25519(ed25519))
        assertFalse(Curve25519.isEd25519(x25519))
        assertArrayEquals(ByteArray(32) { 1 }, Curve25519.rawPublicKey(ed25519))
    }
}
