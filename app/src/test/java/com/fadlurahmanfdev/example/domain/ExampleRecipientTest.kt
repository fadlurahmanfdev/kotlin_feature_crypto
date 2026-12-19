package com.fadlurahmanfdev.example.domain

import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import com.fadlurahmanfdev.example.domain.recipient.ExampleRecipient
import com.fadlurahmanfdev.example.domain.recipient.SignatureVerifier
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/** The recipient's rules, with the JDK's own Ed25519 so no Crypto Vault code is involved. */
class ExampleRecipientTest {
    private var now = 1_000_000L
    private val identifier = "account-42"
    private val content = "Transfer 10".toByteArray()
    private val pair: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    private val recipient = ExampleRecipient(
        verifier = SignatureVerifier { publicKey, message, signature ->
            runCatching {
                Signature.getInstance("Ed25519").run {
                    initVerify(KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(publicKey)))
                    update(message)
                    verify(signature)
                }
            }.getOrDefault(false)
        },
        signatureBytes = 64,
        clock = { now },
    )

    private fun sign(message: ByteArray): ByteArray =
        Signature.getInstance("Ed25519").run {
            initSign(pair.private)
            update(message)
            sign()
        }

    private fun enroll(): Boolean {
        val challenge = recipient.challenges.issue(identifier)
        val message = SignedMessageContract.message(
            ExampleLabels.ENROLL, "key-1", identifier, challenge.value, challenge.expiresAt, pair.public.encoded,
        )
        return recipient.enroll(
            identifier, pair.public.encoded, challenge.value, SignedMessageContract.pack("key-1", sign(message)),
        )
    }

    private fun login(label: String = ExampleLabels.LOGIN): Pair<ByteArray, ByteArray> {
        val challenge = recipient.challenges.issue(identifier)
        val message = SignedMessageContract.message(label, "key-1", identifier, challenge.value, challenge.expiresAt, content)
        return challenge.value to SignedMessageContract.pack("key-1", sign(message))
    }

    private fun accepted(request: Pair<ByteArray, ByteArray>) = recipient.verifyChallengeResponse(
        ExampleLabels.LOGIN, identifier, request.first, request.second, content,
    )

    @Test
    fun an_unenrolled_key_is_refused() {
        assertFalse(accepted(login()))
    }

    @Test
    fun enrolled_key_logs_in_once_per_challenge() {
        assertTrue(enroll())
        val request = login()
        assertTrue(accepted(request))
        assertFalse(accepted(request))
    }

    @Test
    fun enrollment_needs_proof_of_possession() {
        val challenge = recipient.challenges.issue(identifier)
        val other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val message = SignedMessageContract.message(
            ExampleLabels.ENROLL, "key-1", identifier, challenge.value, challenge.expiresAt, other.public.encoded,
        )
        // The signature is made by a different key than the one being enrolled.
        val payload = SignedMessageContract.pack("key-1", sign(message))
        assertFalse(recipient.enroll(identifier, other.public.encoded, challenge.value, payload))
    }

    @Test
    fun other_label_other_content_and_expiry_are_refused() {
        assertTrue(enroll())
        assertFalse(accepted(login(ExampleLabels.TRANSFER)))
        val request = login()
        assertFalse(
            recipient.verifyChallengeResponse(ExampleLabels.LOGIN, identifier, request.first, request.second, "other".toByteArray()),
        )
        val late = login()
        now += 120_000
        assertFalse(accepted(late))
    }

    @Test
    fun a_challenge_is_used_up_even_when_verification_fails() {
        assertTrue(enroll())
        val request = login()
        assertFalse(
            recipient.verifyChallengeResponse(ExampleLabels.LOGIN, identifier, request.first, request.second, "other".toByteArray()),
        )
        assertFalse(accepted(request))
    }

    @Test
    fun a_challenge_belongs_to_one_identifier() {
        val challenge = recipient.challenges.issue(identifier)
        assertNull(recipient.challenges.consume("someone-else", challenge.value))
        assertNull(recipient.challenges.consume(identifier, challenge.value))
    }

    @Test
    fun revoked_key_is_refused() {
        assertTrue(enroll())
        recipient.revoke(identifier, "key-1")
        assertFalse(accepted(login()))
    }

    @Test
    fun signed_payload_needs_a_fresh_timestamp_and_a_new_message_id() {
        assertTrue(enroll())
        fun payload(id: ByteArray, timestamp: Long) = SignedMessageContract.pack(
            "key-1",
            sign(SignedMessageContract.message(ExampleLabels.TRANSFER, "key-1", identifier, id, timestamp, content)),
        )
        fun check(id: ByteArray, timestamp: Long) = recipient.verifySignedPayload(
            ExampleLabels.TRANSFER, identifier, id, timestamp, payload(id, timestamp), content,
        )
        val id = "m-1".toByteArray()
        assertTrue(check(id, now))
        assertFalse(check(id, now))
        assertFalse(check("m-2".toByteArray(), now - 600_000))
        assertNotNull(recipient.challenges)
    }
}
