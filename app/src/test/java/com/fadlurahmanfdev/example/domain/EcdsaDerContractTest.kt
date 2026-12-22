package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdsa.CryptoVaultECDSA
import com.fadlurahmanfdev.example.domain.contract.EcdsaDerContract
import com.fadlurahmanfdev.example.domain.contract.HpkeContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.runner.EcdsaDerBestPracticeRunner
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

class EcdsaDerContractTest {
    private val ecdsa = CryptoVaultECDSA.create()

    private fun javaVerifies(
        publicKey: ByteArray,
        message: ByteArray,
        der: ByteArray,
    ) = Signature.getInstance("SHA256withECDSA").run {
        initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKey)))
        update(message)
        verify(der)
    }

    @Test
    fun a_java_verifier_accepts_the_der_of_a_library_signature_and_the_raw_form_comes_back() {
        val key = ecdsa.generateKey()
        // Enough signatures to meet r and s with a leading zero byte and with the top bit set.
        repeat(300) { i ->
            val message = "message $i".toByteArray()
            val raw = ecdsa.sign(key.privateKeyBytes, message)
            val der = EcdsaDerContract.toDer(raw)
            assertTrue(javaVerifies(key.publicKeyBytes, message, der))
            assertArrayEquals(raw, EcdsaDerContract.toRaw(der))
        }
    }

    @Test
    fun small_and_large_numbers_use_the_shortest_der() {
        val small = ByteArray(64).also { it[31] = 1; it[63] = 2 }
        assertArrayEquals(byteArrayOf(0x30, 6, 2, 1, 1, 2, 1, 2), EcdsaDerContract.toDer(small))
        val topBit = ByteArray(64).also { it[0] = 0x80.toByte(); it[31] = 1; it[32] = 0x7f; it[63] = 1 }
        val der = EcdsaDerContract.toDer(topBit)
        assertEquals(0, der[4].toInt()) // 0x00 in front of r, because its top bit is set
        assertArrayEquals(topBit, EcdsaDerContract.toRaw(der))
    }

    @Test
    fun only_the_one_shortest_der_is_read() {
        val der = EcdsaDerContract.toDer(ByteArray(64).also { it[31] = 1; it[63] = 2 })
        assertArrayEquals(ByteArray(64).also { it[31] = 1; it[63] = 2 }, EcdsaDerContract.toRaw(der))
        assertNull("long-form length", EcdsaDerContract.toRaw(byteArrayOf(0x30, 0x81.toByte(), 6) + der.copyOfRange(2, der.size)))
        assertNull("extra leading zero", EcdsaDerContract.toRaw(byteArrayOf(0x30, 7, 2, 2, 0, 1, 2, 1, 2)))
        assertNull("negative number", EcdsaDerContract.toRaw(byteArrayOf(0x30, 6, 2, 1, 0x81.toByte(), 2, 1, 2)))
        assertNull("empty number", EcdsaDerContract.toRaw(byteArrayOf(0x30, 5, 2, 0, 2, 1, 2).copyOf(7)))
        assertNull("byte after the sequence", EcdsaDerContract.toRaw(der + byteArrayOf(0)))
        assertNull("cut short", EcdsaDerContract.toRaw(der.copyOf(der.size - 1)))
        assertNull("wrong tag", EcdsaDerContract.toRaw(der.copyOf().also { it[0] = 0x31 }))
        assertNull("number over 32 bytes", EcdsaDerContract.toRaw(byteArrayOf(0x30, 38, 2, 34, 1) + ByteArray(33) { 1 } + byteArrayOf(2, 1, 1)))
        assertNull("empty", EcdsaDerContract.toRaw(byteArrayOf()))
        assertThrows(IllegalArgumentException::class.java) { EcdsaDerContract.toDer(ByteArray(63)) }
    }

    @Test
    fun the_example_reports_what_it_accepts_and_refuses() {
        val result = EcdsaDerBestPracticeRunner().run()
        fun value(label: String) = result.lines.first { it.label == label }.value
        assertEquals("accepted", value("Java verifier accepts the DER"))
        assertEquals("rejected", value("Java verifier accepts the raw bytes"))
        assertEquals("accepted", value("DER back to raw, library verifies"))
        listOf(
            "DER with a length in long form", "DER with an extra leading zero", "DER with a byte after it", "DER cut short",
        ).forEach { assertEquals(it, "rejected", value(it)) }
    }

    @Test
    fun the_hpke_info_is_32_bytes_and_changes_with_every_field() {
        val challenge = ByteArray(16) { it.toByte() }
        val base = HpkeContract.info(ExampleLabels.HPKE_REQUEST, "user-42", challenge)
        assertEquals(32, base.size)
        assertArrayEquals(base, HpkeContract.info(ExampleLabels.HPKE_REQUEST, "user-42", challenge))
        assertFalse(base.contentEquals(HpkeContract.info(ExampleLabels.LOGIN, "user-42", challenge)))
        assertFalse(base.contentEquals(HpkeContract.info(ExampleLabels.HPKE_REQUEST, "user-43", challenge)))
        assertFalse(base.contentEquals(HpkeContract.info(ExampleLabels.HPKE_REQUEST, "user-42", ByteArray(16))))
    }
}
