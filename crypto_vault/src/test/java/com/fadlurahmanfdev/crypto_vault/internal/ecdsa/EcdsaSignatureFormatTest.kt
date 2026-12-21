package com.fadlurahmanfdev.crypto_vault.internal.ecdsa

import com.fadlurahmanfdev.crypto_vault.EcTestVectors
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.fixed32
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class EcdsaSignatureFormatTest {
    private fun raw(
        r: BigInteger,
        s: BigInteger,
    ) = fixed32(r) + fixed32(s)

    private fun roundTrip(raw: ByteArray) {
        val der = EcdsaSignatureFormat.toDer(raw)
        assertNotNull(der)
        assertArrayEquals(raw, EcdsaSignatureFormat.toRaw(der!!))
    }

    @Test
    fun round_trips_numbers_of_every_shape() {
        roundTrip(raw(BigInteger.ONE, BigInteger.TWO))
        // Leading zero byte, so DER has fewer bytes.
        roundTrip(raw(BigInteger("00ff", 16), BigInteger("0100", 16)))
        // Top bit set, so DER gains a zero byte.
        roundTrip(raw(BigInteger("80" + "00".repeat(31), 16), BigInteger("ff".repeat(32), 16).mod(EcTestVectors.ORDER)))
        // Shorter than 32 bytes.
        roundTrip(raw(BigInteger("7f", 16), BigInteger("80", 16)))
        roundTrip(raw(EcTestVectors.ORDER.subtract(BigInteger.ONE), EcTestVectors.ORDER.subtract(BigInteger.ONE)))
    }

    @Test
    fun the_der_form_is_minimal() {
        val der = EcdsaSignatureFormat.toDer(raw(BigInteger("80", 16), BigInteger.ONE))!!
        assertArrayEquals(hex("3007020200800201" + "01"), der)
    }

    @Test
    fun rejects_a_raw_signature_of_the_wrong_length() {
        listOf(0, 1, 63, 65, 96).forEach { assertNull(EcdsaSignatureFormat.toDer(ByteArray(it) { 1 })) }
    }

    @Test
    fun rejects_r_or_s_that_is_zero_or_not_smaller_than_the_order() {
        val one = BigInteger.ONE
        val n = EcTestVectors.ORDER
        assertNull(EcdsaSignatureFormat.toDer(raw(BigInteger.ZERO, one)))
        assertNull(EcdsaSignatureFormat.toDer(raw(one, BigInteger.ZERO)))
        assertNull(EcdsaSignatureFormat.toDer(raw(n, one)))
        assertNull(EcdsaSignatureFormat.toDer(raw(one, n)))
        assertNull(EcdsaSignatureFormat.toDer(raw(n.add(one), one)))
        assertNull(EcdsaSignatureFormat.toDer(ByteArray(64) { -1 }))
    }

    @Test
    fun accepts_only_strict_der_from_the_signer() {
        EcdsaSignatureFormat.toRaw(hex("3006020101020102"))
        listOf(
            "3006020101020102" + "00", // trailing byte
            "300702020001020102", // extra leading zero in r
            "3006020180020102", // negative r
            "30800201010201020000", // indefinite length (BER)
            "3006020101020100", // s is 0, which is not a valid signature
            "30", // truncated
            "",
        ).forEach { assertCode(CryptoVaultErrorCode.UNKNOWN) { EcdsaSignatureFormat.toRaw(hex(it)) } }
    }

    @Test
    fun rejects_a_signature_from_the_signer_that_is_out_of_range() {
        assertCode(CryptoVaultErrorCode.UNKNOWN) { EcdsaSignatureFormat.toRaw(hex("3006020100020101")) }
    }

    @Test
    fun converted_rfc_6979_signature_verifies_with_the_platform() {
        // RFC 6979, appendix A.2.5, SHA-256, message "sample".
        val raw =
            hex(
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716" +
                    "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            )
        val key =
            KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(EcTestVectors.rfc6979.publicKeyBytes))
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initVerify(key)
        signature.update("sample".toByteArray())
        assertTrue(signature.verify(EcdsaSignatureFormat.toDer(raw)))
        assertArrayEquals(raw, EcdsaSignatureFormat.toRaw(EcdsaSignatureFormat.toDer(raw)!!))
    }
}
