package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.internal.Curve25519
import com.fadlurahmanfdev.crypto_vault.internal.Hkdf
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
    fun ed25519_matches_rfc_8032_test_1() {
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val signature =
            hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b" +
                    "d25bf5f0595bbe24655141438e7a100b",
            )
        val vault = CryptoVaultED25519.create()

        assertArrayEquals(signature, vault.sign(seed, ByteArray(0)))
        assertTrue(vault.verify(publicKey, ByteArray(0), signature))
    }

    @Test
    fun curve25519_public_keys_are_told_apart_by_their_encoding() {
        val x25519 = Curve25519.x25519Encoded(ByteArray(32) { 1 })
        assertTrue(Curve25519.isX25519(x25519))
        assertFalse(Curve25519.isEd25519(x25519))
        assertArrayEquals(ByteArray(32) { 1 }, Curve25519.rawPublicKey(x25519))
    }
}
