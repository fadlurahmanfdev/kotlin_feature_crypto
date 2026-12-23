package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import com.fadlurahmanfdev.example.domain.recipient.Challenge
import com.fadlurahmanfdev.example.domain.recipient.ExampleRecipient
import com.fadlurahmanfdev.example.domain.recipient.SignatureVerifier

/**
 * Signing the way the `/cryptography` practice files describe, on top of the raw sign and verify calls of Crypto
 * Vault. The same flow runs for Ed25519, ECDSA and RSA-PSS.
 *
 * The library signs the bytes it gets. What those bytes hold (label, key ID, identifier, challenge, timestamp,
 * content) is the contract in [SignedMessageContract], and the checks around the signature are in
 * [ExampleRecipient]. Your app and your server decide both.
 */
class SigningBestPracticeRunner(
    private val scheme: SignatureScheme,
) {
    private var now = System.currentTimeMillis()
    private val identifier = "account-42"
    private val keyId = "key-1"
    private val content = "Transfer 10 to account 42".toByteArray()

    private val recipient = ExampleRecipient(
        verifier = SignatureVerifier { publicKey, message, signature -> scheme.verify(publicKey, message, signature) },
        signatureBytes = scheme.signatureBytes,
        clock = { now },
    )

    /** A signed challenge, ready to send. */
    private class Request(
        val challenge: Challenge,
        val payload: ByteArray,
    )

    /** Enrolls a key with proof of possession, signs a challenge, signs a payload, and shows what is refused. */
    fun run(): ExampleResult = scenario("${scheme.title} best practice") {
        val log = DemoLog()
        val key = scheme.generateKey()
        val privateKey = key.privateKeyBytes
        try {
            log.add("contract", "label | key ID | identifier | challenge or message ID | timestamp | content")

            val enrollment = recipient.challenges.issue(identifier)
            val enrollMessage = SignedMessageContract.message(
                ExampleLabels.ENROLL, keyId, identifier, enrollment.value, enrollment.expiresAt, key.publicKeyBytes,
            )
            val enrollPayload = SignedMessageContract.pack(keyId, scheme.sign(privateKey, enrollMessage))
            val enrolled = recipient.enroll(identifier, key.publicKeyBytes, enrollment.value, enrollPayload)
            log.add("enroll key (proof of possession)", enrolled.verdict())

            val login = request(privateKey, ExampleLabels.LOGIN)
            val loggedIn = submit(login)
            log.add("login: signed challenge", loggedIn.verdict())

            val ownSignature = scheme.sign(privateKey, enrollMessage)
            val ownCheck = scheme.verify(key.publicKeyBytes, enrollMessage, ownSignature)
            log.add("own signature checked before sending", ownCheck.verdict())

            // Each request below has one thing wrong. All of them must be rejected.
            val otherLabel = submit(request(privateKey, ExampleLabels.TRANSFER))
            log.add("other label (transfer, not login)", otherLabel.verdict())

            val otherContent = "Transfer 99 to account 42".toByteArray()
            val changedContent = submit(request(privateKey, ExampleLabels.LOGIN, signedContent = otherContent))
            log.add("changed content", changedContent.verdict())

            log.add("challenge used once", loggedIn.verdict())
            log.add("same challenge used again", submit(login).verdict())

            val full = request(privateKey, ExampleLabels.LOGIN)
            val tooShort = Request(full.challenge, full.payload.copyOf(full.payload.size - 1))
            log.add("signature too short", submit(tooShort).verdict())

            val current = request(privateKey, ExampleLabels.LOGIN)
            val oldVersion = Request(current.challenge, current.payload.copyOf())
            oldVersion.payload[0] = 2
            log.add("unknown version", submit(oldVersion).verdict())

            val unknownKeyId = submit(request(privateKey, ExampleLabels.LOGIN, signingKeyId = "key-9"))
            log.add("unknown key ID", unknownKeyId.verdict())

            val late = request(privateKey, ExampleLabels.LOGIN)
            now += CLOCK_JUMP_MILLIS
            log.add("challenge expired", submit(late).verdict())

            // Flow B: a message ID and a timestamp instead of a challenge.
            val messageId = "message-$now".toByteArray()
            log.add("payload: message ID and timestamp", submitPayload(privateKey, messageId, now).verdict())
            log.add("payload: same message ID again", submitPayload(privateKey, messageId, now).verdict())

            val oldTimestamp = now - CLOCK_JUMP_MILLIS
            val old = submitPayload(privateKey, "old-$now".toByteArray(), oldTimestamp)
            log.add("payload: old timestamp", old.verdict())

            recipient.revoke(identifier, keyId)
            log.add("key revoked, then login", submit(request(privateKey, ExampleLabels.LOGIN)).verdict())

            log.lines
        } finally {
            privateKey.fill(0)
        }
    }

    /** A new challenge, signed. */
    private fun request(
        privateKey: ByteArray,
        label: String,
        signedContent: ByteArray = content,
        signingKeyId: String = keyId,
    ): Request {
        val challenge = recipient.challenges.issue(identifier)
        val message = SignedMessageContract.message(
            label, signingKeyId, identifier, challenge.value, challenge.expiresAt, signedContent,
        )
        return Request(challenge, SignedMessageContract.pack(signingKeyId, scheme.sign(privateKey, message)))
    }

    private fun submit(request: Request) = recipient.verifyChallengeResponse(
        ExampleLabels.LOGIN, identifier, request.challenge.value, request.payload, content,
    )

    /** Signs a transfer with a message ID and a timestamp, and sends it. */
    private fun submitPayload(
        privateKey: ByteArray,
        messageId: ByteArray,
        timestamp: Long,
    ): Boolean {
        val message = SignedMessageContract.message(
            ExampleLabels.TRANSFER, keyId, identifier, messageId, timestamp, content,
        )
        val payload = SignedMessageContract.pack(keyId, scheme.sign(privateKey, message))
        return recipient.verifySignedPayload(
            ExampleLabels.TRANSFER, identifier, messageId, timestamp, payload, content,
        )
    }

    private companion object {
        const val CLOCK_JUMP_MILLIS = 5 * 60_000L
    }
}

/** What the recipient says. It is the same word for every kind of failure, on purpose. */
internal fun Boolean.verdict(): String = if (this) "accepted" else "rejected"
