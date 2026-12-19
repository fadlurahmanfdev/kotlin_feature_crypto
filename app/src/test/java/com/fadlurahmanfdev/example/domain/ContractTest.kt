package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.example.domain.contract.KdfContract
import com.fadlurahmanfdev.example.domain.contract.LengthPrefixed
import com.fadlurahmanfdev.example.domain.contract.MessageCounter
import com.fadlurahmanfdev.example.domain.contract.P256Point
import com.fadlurahmanfdev.example.domain.contract.PayloadHeader
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class ContractTest {
    private fun p256PublicKey(): ByteArray =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair().public.encoded

    @Test
    fun length_prefix_keeps_different_fields_apart() {
        val first = LengthPrefixed.encode("ab".toByteArray(), "c".toByteArray())
        val second = LengthPrefixed.encode("a".toByteArray(), "bc".toByteArray())
        assertFalse(first.contentEquals(second))
        assertEquals(4 + 2 + 4 + 1, first.size)
    }

    @Test
    fun header_round_trips_and_rejects_bad_input() {
        val payload = PayloadHeader.write("key-1") + byteArrayOf(9, 8, 7)
        val parsed = PayloadHeader.read(payload)
        assertNotNull(parsed)
        assertEquals("key-1", parsed!!.keyId)
        assertArrayEquals(byteArrayOf(9, 8, 7), parsed.body)
        assertNull(PayloadHeader.read(payload.copyOf().also { it[0] = 2 }))
        assertNull(PayloadHeader.read(payload.copyOf(4)))
        assertNull(PayloadHeader.read(byteArrayOf()))
        assertNull(PayloadHeader.read(byteArrayOf(1, 0, 0)))
    }

    @Test
    fun signature_payload_needs_the_exact_signature_length() {
        val payload = SignedMessageContract.pack("key-1", ByteArray(64))
        assertNotNull(SignedMessageContract.unpack(payload, 64))
        assertNull(SignedMessageContract.unpack(payload, 63))
        assertNull(SignedMessageContract.unpack(payload.copyOf(payload.size - 1), 64))
    }

    @Test
    fun signed_message_changes_with_every_field() {
        val base = SignedMessageContract.message("l", "k", "i", byteArrayOf(1), 5, byteArrayOf(2))
        val others = listOf(
            SignedMessageContract.message("L", "k", "i", byteArrayOf(1), 5, byteArrayOf(2)),
            SignedMessageContract.message("l", "K", "i", byteArrayOf(1), 5, byteArrayOf(2)),
            SignedMessageContract.message("l", "k", "I", byteArrayOf(1), 5, byteArrayOf(2)),
            SignedMessageContract.message("l", "k", "i", byteArrayOf(9), 5, byteArrayOf(2)),
            SignedMessageContract.message("l", "k", "i", byteArrayOf(1), 6, byteArrayOf(2)),
            SignedMessageContract.message("l", "k", "i", byteArrayOf(1), 5, byteArrayOf(3)),
        )
        others.forEach { assertFalse(base.contentEquals(it)) }
    }

    @Test
    fun p256_point_is_the_65_byte_uncompressed_form() {
        val point = P256Point.uncompressed(p256PublicKey())
        assertEquals(65, point.size)
        assertEquals(0x04.toByte(), point[0])
        assertThrows(IllegalArgumentException::class.java) { P256Point.uncompressed(ByteArray(32)) }
    }

    @Test
    fun kdf_info_depends_on_purpose_and_on_the_order_of_the_keys() {
        val a = p256PublicKey()
        val b = p256PublicKey()
        val challenge = ByteArray(16) { it.toByte() }
        fun info(
            sender: ByteArray,
            recipient: ByteArray,
            purpose: String,
        ) = KdfContract.info("label", sender, recipient, "id", challenge, purpose)
        val base = info(a, b, KdfContract.SENDER_TO_RECIPIENT)
        assertArrayEquals(base, info(a, b, KdfContract.SENDER_TO_RECIPIENT))
        assertFalse(base.contentEquals(info(a, b, KdfContract.RECIPIENT_TO_SENDER)))
        assertFalse(base.contentEquals(info(b, a, KdfContract.SENDER_TO_RECIPIENT)))
    }

    @Test
    fun message_counter_stops_at_the_limit() {
        val counter = MessageCounter(limit = 2)
        counter.next()
        counter.next()
        assertEquals(2L, counter.used)
        assertThrows(IllegalStateException::class.java) { counter.next() }
    }
}
