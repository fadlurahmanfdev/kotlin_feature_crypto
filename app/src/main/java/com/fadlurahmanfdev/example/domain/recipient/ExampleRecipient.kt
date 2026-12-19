package com.fadlurahmanfdev.example.domain.recipient

import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import com.fadlurahmanfdev.example.domain.contract.toHex
import java.util.concurrent.ConcurrentHashMap

/** Checks one signature. Any scheme fits: Ed25519, ECDSA or RSA-PSS. */
fun interface SignatureVerifier {
    /** True when [signature] is valid for [message] under [publicKey]. */
    fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean
}

/**
 * A stand-in for the server that verifies signatures. The sample app plays both sides, so this class shows what
 * the recipient does in the `/cryptography` signing flows.
 *
 * - It registers a key only after proof of possession (the new key signs an enrollment challenge). A real server
 *   also authenticates the enrollment request itself, for example from a signed-in session.
 * - It verifies in a fixed order: check the payload, load the active key, consume the single-use state, rebuild the
 *   message from its own state, then verify.
 * - Every failure gives the same answer: false.
 */
class ExampleRecipient(
    private val verifier: SignatureVerifier,
    private val signatureBytes: Int,
    private val clock: () -> Long = System::currentTimeMillis,
    private val freshnessWindowMillis: Long = DEFAULT_FRESHNESS_MILLIS,
    val challenges: ChallengeStore = ChallengeStore(clock),
) {
    private val keys = ConcurrentHashMap<String, ByteArray>()
    private val seenMessageIds = ConcurrentHashMap<String, Long>()

    /** Enrollment: stores [publicKey] only when the matching private key signed the enrollment [challenge]. */
    fun enroll(
        identifier: String,
        publicKey: ByteArray,
        challenge: ByteArray,
        payload: ByteArray,
    ): Boolean {
        val unpacked = SignedMessageContract.unpack(payload, signatureBytes) ?: return false
        val expiresAt = challenges.consume(identifier, challenge) ?: return false
        val message = SignedMessageContract.message(
            ExampleLabels.ENROLL,
            unpacked.keyId,
            identifier,
            challenge,
            expiresAt,
            publicKey,
        )
        if (!verifier.verify(publicKey, message, unpacked.signature)) return false
        keys[keyOf(identifier, unpacked.keyId)] = publicKey
        return true
    }

    /** Stops accepting [keyId]. Do this at once when a private key may be exposed. */
    fun revoke(
        identifier: String,
        keyId: String,
    ) {
        keys.remove(keyOf(identifier, keyId))
    }

    /** Flow A: the sender signed a challenge that this recipient issued. [expectedContent] is the recipient's own. */
    fun verifyChallengeResponse(
        label: String,
        identifier: String,
        challenge: ByteArray,
        payload: ByteArray,
        expectedContent: ByteArray,
    ): Boolean {
        val unpacked = SignedMessageContract.unpack(payload, signatureBytes) ?: return false
        val publicKey = keys[keyOf(identifier, unpacked.keyId)] ?: return false
        // Consumed before verifying, and consumed even when the verification fails.
        val expiresAt = challenges.consume(identifier, challenge) ?: return false
        val message = SignedMessageContract.message(
            label,
            unpacked.keyId,
            identifier,
            challenge,
            expiresAt,
            expectedContent,
        )
        return verifier.verify(publicKey, message, unpacked.signature)
    }

    /** Flow B: a signed payload with a message ID and a timestamp. A repeated ID or an old timestamp is refused. */
    fun verifySignedPayload(
        label: String,
        identifier: String,
        messageId: ByteArray,
        timestamp: Long,
        payload: ByteArray,
        expectedContent: ByteArray,
    ): Boolean {
        val unpacked = SignedMessageContract.unpack(payload, signatureBytes) ?: return false
        val publicKey = keys[keyOf(identifier, unpacked.keyId)] ?: return false
        if (kotlin.math.abs(clock() - timestamp) > freshnessWindowMillis) return false
        // Remembered before verifying, so two requests cannot both pass.
        if (seenMessageIds.putIfAbsent(messageId.toHex(), timestamp) != null) return false
        val message = SignedMessageContract.message(
            label,
            unpacked.keyId,
            identifier,
            messageId,
            timestamp,
            expectedContent,
        )
        return verifier.verify(publicKey, message, unpacked.signature)
    }

    private fun keyOf(
        identifier: String,
        keyId: String,
    ) = "$identifier/$keyId"

    private companion object {
        const val DEFAULT_FRESHNESS_MILLIS = 60_000L
    }
}
