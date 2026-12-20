package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hpke.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.HpkeContract
import com.fadlurahmanfdev.example.domain.contract.PayloadHeader
import com.fadlurahmanfdev.example.domain.contract.toHex
import com.fadlurahmanfdev.example.domain.recipient.Challenge
import com.fadlurahmanfdev.example.domain.recipient.ChallengeStore

/**
 * HPKE the way the `/cryptography` practice describes: the recipient issues a short-lived, single-use challenge
 * with a key pair for that request, and the sender encrypts to it.
 *
 * The library does HPKE (RFC 9180) with the `info` it gets. The `info` layout and the payload header are the
 * contract in [HpkeContract]. The recipient's challenge handling is in [ChallengeStore].
 */
class HpkeBestPracticeRunner(
    private val hpke: CryptoVaultHPKE = CryptoVaultHPKE.create(),
) {
    private val identifier = "user-42"
    private val keyId = "hpke-1"
    private val label = ExampleLabels.HPKE_REQUEST
    private var now = System.currentTimeMillis()
    private val challenges = ChallengeStore(clock = { now })
    private val recipientKeys = HashMap<String, CryptoVaultKeyPair>()

    /** The recipient's step 1: a challenge and a key pair, kept only until the challenge is used. */
    private fun issue(): Pair<Challenge, ByteArray> {
        val challenge = challenges.issue(identifier)
        val key = hpke.generateKey()
        recipientKeys[challenge.value.toHex()] = key
        return challenge to key.publicKeyBytes
    }

    private fun send(
        challenge: Challenge,
        publicKey: ByteArray,
        plainText: ByteArray,
    ): ByteArray = HpkeContract.pack(
        keyId,
        hpke.encrypt(publicKey, plainText, HpkeContract.info(label, identifier, challenge.value)),
    )

    /** The recipient's step 2: consume the challenge, check the payload, decrypt, delete the key. */
    private fun receive(
        asIdentifier: String,
        challengeValue: ByteArray,
        payload: ByteArray,
    ): ByteArray? {
        val key = recipientKeys.remove(challengeValue.toHex())
        challenges.consume(asIdentifier, challengeValue) ?: return null
        val parsed = PayloadHeader.read(payload)
        if (key == null || parsed == null || parsed.keyId != keyId) return null
        return try {
            hpke.decrypt(key, parsed.body, HpkeContract.info(label, asIdentifier, challengeValue))
        } catch (_: CryptoVaultException) {
            null
        } finally {
            key.privateKeyBytes.fill(0)
        }
    }

    /** One request from start to finish, then the failures. */
    fun run(): ExampleResult = scenario("HPKE best practice") {
        val (challenge, publicKey) = issue()
        val payload = send(challenge, publicKey, PLAIN_TEXT.toByteArray())
        val opened = receive(identifier, challenge.value, payload)
        listOf(
            ResultLine("contract", "info = SHA-256(label | identifier | challenge), 32 bytes, under the 64 bytes that RFC 9180 recommends"),
            ResultLine("payload", "version | key ID | enc 32 | cipher text | tag 16 (${payload.size} bytes)"),
            ResultLine("challenge (single use, 60 s)", challenge.value.toHex()),
            ResultLine("recipient opened", opened?.let { String(it) } ?: "rejected"),
            ResultLine("recipient key deleted after use", (!recipientKeys.containsKey(challenge.value.toHex())).toString()),
        ) + failures()
    }

    private fun failures(): List<ResultLine> {
        fun request(
            asIdentifier: String = identifier,
            change: (ByteArray) -> ByteArray = { it },
            jump: Long = 0,
        ): String {
            val (challenge, publicKey) = issue()
            val payload = change(send(challenge, publicKey, PLAIN_TEXT.toByteArray()))
            now += jump
            return (receive(asIdentifier, challenge.value, payload) != null).verdict()
        }

        val (challenge, publicKey) = issue()
        val payload = send(challenge, publicKey, PLAIN_TEXT.toByteArray())
        receive(identifier, challenge.value, payload)
        val again = (receive(identifier, challenge.value, payload) != null).verdict()
        return listOf(
            ResultLine("challenge used again", again),
            ResultLine("other identifier", request(asIdentifier = "user-43")),
            ResultLine("changed byte", request(change = { it.copyOf().also { p -> p[p.lastIndex] = (p.last() + 1).toByte() } })),
            ResultLine("unknown version", request(change = { it.copyOf().also { p -> p[0] = 2 } })),
            ResultLine("challenge expired", request(jump = CLOCK_JUMP_MILLIS)),
        )
    }

    private companion object {
        const val PLAIN_TEXT = "Passw0rd!"
        const val CLOCK_JUMP_MILLIS = 5 * 60_000L
    }
}
