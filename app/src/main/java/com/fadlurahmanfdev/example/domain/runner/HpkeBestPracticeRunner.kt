package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.example.data.ExampleResult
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
        val log = DemoLog()
        log.add("contract", "info = SHA-256(label | identifier | challenge), 32 bytes")

        val (challenge, publicKey) = issue()
        log.add("challenge (single use, 60 s)", challenge.value.toHex())

        val payload = send(challenge, publicKey)
        log.add("payload", "version | key ID | enc 32 | cipher text | tag 16 (${payload.size} bytes)")

        val opened = receive(identifier, challenge.value, payload)!!
        log.add("recipient opened", String(opened))
        log.add("recipient key deleted after use", !recipientKeys.containsKey(challenge.value.toHex()))

        // Each case below goes wrong on purpose. All of them must be rejected.
        val replayed = receive(identifier, challenge.value, payload)
        log.add("challenge used again", (replayed != null).verdict())

        val (challenge2, publicKey2) = issue()
        val otherIdentifier = receive("user-43", challenge2.value, send(challenge2, publicKey2))
        log.add("other identifier", (otherIdentifier != null).verdict())

        val (challenge3, publicKey3) = issue()
        val changed = send(challenge3, publicKey3)
        changed[changed.lastIndex] = (changed.last() + 1).toByte()
        val changedByte = receive(identifier, challenge3.value, changed)
        log.add("changed byte", (changedByte != null).verdict())

        val (challenge4, publicKey4) = issue()
        val otherVersion = send(challenge4, publicKey4)
        otherVersion[0] = 2
        val unknownVersion = receive(identifier, challenge4.value, otherVersion)
        log.add("unknown version", (unknownVersion != null).verdict())

        val (challenge5, publicKey5) = issue()
        val late = send(challenge5, publicKey5)
        now += EXPIRY_WAIT_MILLIS
        val expired = receive(identifier, challenge5.value, late)
        log.add("challenge expired", (expired != null).verdict())

        log.lines
    }

    private companion object {
        const val PLAIN_TEXT = "Passw0rd!"
        const val EXPIRY_WAIT_MILLIS = 5 * 60_000L
    }
}
