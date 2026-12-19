package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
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
        val key = scheme.generateKey()
        val privateKey = key.privateKeyBytes
        try {
            listOf(
                ResultLine("contract", "label | key ID | identifier | challenge or message ID | timestamp | content"),
                ResultLine("enroll key (proof of possession)", enroll(key.publicKeyBytes, privateKey).verdict()),
                ResultLine("login: signed challenge", submit(request(privateKey, ExampleLabels.LOGIN)).verdict()),
                ResultLine("own signature checked before sending", ownCheck(key.publicKeyBytes, privateKey).verdict()),
            ) + failures(privateKey) + signedPayloads(privateKey) + revoked(privateKey)
        } finally {
            privateKey.fill(0)
        }
    }

    private fun enroll(
        publicKey: ByteArray,
        privateKey: ByteArray,
    ): Boolean {
        val challenge = recipient.challenges.issue(identifier)
        val message = SignedMessageContract.message(
            ExampleLabels.ENROLL, keyId, identifier, challenge.value, challenge.expiresAt, publicKey,
        )
        val payload = SignedMessageContract.pack(keyId, scheme.sign(privateKey, message))
        return recipient.enroll(identifier, publicKey, challenge.value, payload)
    }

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

    private fun ownCheck(
        publicKey: ByteArray,
        privateKey: ByteArray,
    ): Boolean {
        val challenge = recipient.challenges.issue(identifier)
        val message = SignedMessageContract.message(
            ExampleLabels.LOGIN, keyId, identifier, challenge.value, challenge.expiresAt, content,
        )
        return scheme.verify(publicKey, message, scheme.sign(privateKey, message))
    }

    private fun failures(privateKey: ByteArray): List<ResultLine> {
        val once = request(privateKey, ExampleLabels.LOGIN)
        val used = submit(once)
        val again = submit(once)
        val tooShort = request(privateKey, ExampleLabels.LOGIN).let { Request(it.challenge, it.payload.copyOf(it.payload.size - 1)) }
        val oldVersion = request(privateKey, ExampleLabels.LOGIN).let {
            Request(it.challenge, it.payload.copyOf().also { p -> p[0] = 2 })
        }
        val late = request(privateKey, ExampleLabels.LOGIN)
        now += CLOCK_JUMP_MILLIS
        return listOf(
            ResultLine("other label (transfer, not login)", submit(request(privateKey, ExampleLabels.TRANSFER)).verdict()),
            ResultLine("changed content", submit(request(privateKey, ExampleLabels.LOGIN, "Transfer 99 to account 42".toByteArray())).verdict()),
            ResultLine("challenge used once", used.verdict()),
            ResultLine("same challenge used again", again.verdict()),
            ResultLine("signature too short", submit(tooShort).verdict()),
            ResultLine("unknown version", submit(oldVersion).verdict()),
            ResultLine("unknown key ID", submit(request(privateKey, ExampleLabels.LOGIN, signingKeyId = "key-9")).verdict()),
            ResultLine("challenge expired", submit(late).verdict()),
        )
    }

    /** Flow B: a payload with a message ID and a timestamp instead of a challenge. */
    private fun signedPayloads(privateKey: ByteArray): List<ResultLine> {
        fun payload(
            messageId: ByteArray,
            timestamp: Long,
        ) = SignedMessageContract.pack(
            keyId,
            scheme.sign(
                privateKey,
                SignedMessageContract.message(ExampleLabels.TRANSFER, keyId, identifier, messageId, timestamp, content),
            ),
        )

        fun accepted(
            messageId: ByteArray,
            timestamp: Long,
        ) = recipient.verifySignedPayload(
            ExampleLabels.TRANSFER, identifier, messageId, timestamp, payload(messageId, timestamp), content,
        )

        val first = "message-0001".toByteArray()
        return listOf(
            ResultLine("payload: message ID and timestamp", accepted(first, now).verdict()),
            ResultLine("payload: same message ID again", accepted(first, now).verdict()),
            ResultLine("payload: old timestamp", accepted("message-0002".toByteArray(), now - CLOCK_JUMP_MILLIS).verdict()),
        )
    }

    private fun revoked(privateKey: ByteArray): List<ResultLine> {
        recipient.revoke(identifier, keyId)
        return listOf(ResultLine("key revoked, then login", submit(request(privateKey, ExampleLabels.LOGIN)).verdict()))
    }

    private companion object {
        const val CLOCK_JUMP_MILLIS = 5 * 60_000L
    }
}

/** What the recipient says. It is the same word for every kind of failure, on purpose. */
internal fun Boolean.verdict(): String = if (this) "accepted" else "rejected"
