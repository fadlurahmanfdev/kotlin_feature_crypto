package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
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

    /** The sender: encrypts to the public key, with the request bound into `info`. */
    private fun send(
        challenge: Challenge,
        publicKey: ByteArray,
    ): ByteArray = HpkeContract.pack(
        keyId,
        hpke.encrypt(publicKey, PLAIN_TEXT.toByteArray(), HpkeContract.info(label, identifier, challenge.value)),
    )

    /**
     * The recipient's step 2: consume the challenge, check the payload, decrypt, delete the key. Returns null for
     * every failure, so the sender cannot tell the reasons apart.
     */
    private fun receive(
        asIdentifier: String,
        challengeValue: ByteArray,
        payload: ByteArray,
    ): ByteArray? {
        val key = recipientKeys.remove(challengeValue.toHex())
        return try {
            // Consumed even when a later check fails, so a challenge can never be tried twice.
            val consumed = challenges.consume(asIdentifier, challengeValue) != null
            val parsed = PayloadHeader.read(payload)
            if (consumed && key != null && parsed != null && parsed.keyId == keyId) {
                hpke.decrypt(key, parsed.body, HpkeContract.info(label, asIdentifier, challengeValue))
            } else {
                null
            }
        } catch (_: CryptoVaultException) {
            null
        } finally {
            key?.privateKeyBytes?.fill(0)
        }
    }

    /** One request from start to finish, then the failures. */
    fun run(): ExampleResult = scenario("HPKE best practice") {
        val (challenge, publicKey) = issue()
        val payload = send(challenge, publicKey)
        val opened = receive(identifier, challenge.value, payload)
        val replayed = receive(identifier, challenge.value, payload)
        listOf(
            ResultLine("contract", "info = SHA-256(label | identifier | challenge), 32 bytes, under the 64 bytes that RFC 9180 recommends"),
            ResultLine("payload", "version | key ID | enc 32 | cipher text | tag 16 (${payload.size} bytes)"),
            ResultLine("challenge (single use, 60 s)", challenge.value.toHex()),
            ResultLine("recipient opened", opened?.let { String(it) } ?: "rejected"),
            ResultLine("recipient key deleted after use", (!recipientKeys.containsKey(challenge.value.toHex())).toString()),
            ResultLine("challenge used again", (replayed != null).verdict()),
            ResultLine("other identifier", request(asIdentifier = "user-43")),
            ResultLine("changed byte", request(tamper = { it.copyOf().also { p -> p[p.lastIndex] = (p.last() + 1).toByte() } })),
            ResultLine("unknown version", request(tamper = { it.copyOf().also { p -> p[0] = 2 } })),
            ResultLine("challenge expired", request(wait = EXPIRY_WAIT_MILLIS)),
        )
    }

    /** A new request that goes wrong on purpose: [tamper] changes the payload, [wait] lets time pass. */
    private fun request(
        asIdentifier: String = identifier,
        tamper: (ByteArray) -> ByteArray = { it },
        wait: Long = 0,
    ): String {
        val (challenge, publicKey) = issue()
        val payload = tamper(send(challenge, publicKey))
        now += wait
        return (receive(asIdentifier, challenge.value, payload) != null).verdict()
    }

    private companion object {
        const val PLAIN_TEXT = "Passw0rd!"
        const val EXPIRY_WAIT_MILLIS = 5 * 60_000L
    }
}
