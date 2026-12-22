package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.AeadContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.KdfContract
import com.fadlurahmanfdev.example.domain.contract.toHex
import com.fadlurahmanfdev.example.domain.recipient.Challenge
import com.fadlurahmanfdev.example.domain.recipient.ChallengeStore

/**
 * ECDH and HKDF the way the `/cryptography` practice describes (one-shot exchange, one key for each direction),
 * on the curve of [curve]: P-256 or X25519.
 *
 * The library does the agreement and HKDF with the `info` and salt it gets. The `info` layout, the salt, the
 * purposes and the canonical public keys are the contract in [KdfContract].
 */
class KeyAgreementBestPracticeRunner(
    private val curve: AgreementCurve,
    private val aes: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val label = ExampleLabels.SESSION
    private val identifier = "device-7"
    private val keyId = "session-key"
    private var now = System.currentTimeMillis()
    private val challenges = ChallengeStore(clock = { now })

    /** The two direction keys of one exchange. */
    private class DirectionKeys(
        val senderToRecipient: ByteArray,
        val recipientToSender: ByteArray,
    ) {
        fun wipe() {
            senderToRecipient.fill(0)
            recipientToSender.fill(0)
        }
    }

    /** What the recipient issued for one request: a challenge and a key pair that is used once. */
    private class Offer(
        val challenge: Challenge,
        val recipientKey: CryptoVaultKeyPair,
    )

    private fun offer() = Offer(challenges.issue(identifier), curve.generateKey())

    private fun derive(
        local: CryptoVaultKeyPair,
        peerPublicKey: ByteArray,
        senderPublicKey: ByteArray,
        recipientPublicKey: ByteArray,
        challenge: ByteArray,
        salt: ByteArray = KdfContract.salt(label),
    ): DirectionKeys {
        fun key(purpose: String) = curve.deriveAESKey(
            local,
            peerPublicKey,
            KdfContract.info(
                label, senderPublicKey, recipientPublicKey, identifier, challenge, purpose, curve.canonicalPublicKey,
            ),
            salt,
        )
        return DirectionKeys(key(KdfContract.SENDER_TO_RECIPIENT), key(KdfContract.RECIPIENT_TO_SENDER))
    }

    private fun recordId(challenge: ByteArray) = "$identifier/${challenge.toHex()}"

    /** The sender's side: a new key pair for this exchange, both direction keys, one sealed message. */
    private class Sent(
        val senderKey: CryptoVaultKeyPair,
        val keys: DirectionKeys,
        val payload: ByteArray,
    )

    private fun send(
        offer: Offer,
        salt: ByteArray = KdfContract.salt(label),
    ): Sent {
        val sender = curve.generateKey()
        val keys = derive(sender, offer.recipientKey.publicKeyBytes, sender.publicKeyBytes, offer.recipientKey.publicKeyBytes, offer.challenge.value, salt)
        val payload = AeadContract.seal(aes, keys.senderToRecipient, keyId, label, recordId(offer.challenge.value), PLAIN_TEXT.toByteArray())
        sender.privateKeyBytes.fill(0)
        return Sent(sender, keys, payload)
    }

    /** The recipient's side: consume the challenge, derive, open. Returns the plain text and the keys, or null. */
    private fun receive(
        offer: Offer,
        sent: Sent,
        recipientSalt: ByteArray = KdfContract.salt(label),
        direction: (DirectionKeys) -> ByteArray = { it.senderToRecipient },
        payload: ByteArray = sent.payload,
        asIdentifier: String = identifier,
    ): Pair<ByteArray, DirectionKeys>? {
        challenges.consume(asIdentifier, offer.challenge.value) ?: return null
        val keys = derive(offer.recipientKey, sent.senderKey.publicKeyBytes, sent.senderKey.publicKeyBytes, offer.recipientKey.publicKeyBytes, offer.challenge.value, recipientSalt)
        val plain = AeadContract.open(aes, direction(keys), keyId, label, recordId(offer.challenge.value), payload)
        return plain?.let { it to keys }
    }

    private fun verdict(result: Pair<ByteArray, DirectionKeys>?) = (result != null).verdict()

    /** One exchange from start to confirmation, then the failures. */
    fun run(): ExampleResult = scenario("${curve.name} best practice") {
        val offer = offer()
        val sent = send(offer)
        val received = receive(offer, sent)
        val confirmation = received?.let { (_, keys) ->
            AeadContract.seal(aes, keys.recipientToSender, keyId, label, recordId(offer.challenge.value), "ok".toByteArray())
        }
        val confirmed = confirmation?.let {
            AeadContract.open(aes, sent.keys.recipientToSender, keyId, label, recordId(offer.challenge.value), it)
        }
        val keysMatch = received?.second?.senderToRecipient?.contentEquals(sent.keys.senderToRecipient) == true
        val lines = listOf(
            ResultLine("contract", "info = label | sender key | recipient key | identifier | challenge | purpose"),
            ResultLine("salt", "the flow label, fixed in the contract"),
            ResultLine("public keys in info", curve.publicKeyInInfo),
            ResultLine("challenge (single use, 60 s)", offer.challenge.value.toHex()),
            ResultLine("recipient opened the message", received?.first?.let { String(it) } ?: "rejected"),
            ResultLine("sender-to-recipient keys match", keysMatch.toString()),
            ResultLine("directions use different keys", (!sent.keys.senderToRecipient.contentEquals(sent.keys.recipientToSender)).toString()),
            ResultLine("sender opened the confirmation", confirmed?.let { String(it) } ?: "rejected"),
        ) + failures()
        sent.keys.wipe()
        received?.second?.wipe()
        offer.recipientKey.privateKeyBytes.fill(0)
        lines
    }

    private fun failures(): List<ResultLine> {
        fun exchange(block: (Offer, Sent) -> String): String {
            val offer = offer()
            val sent = send(offer)
            return block(offer, sent).also {
                sent.keys.wipe()
                offer.recipientKey.privateKeyBytes.fill(0)
            }
        }
        val replayed = exchange { offer, sent ->
            receive(offer, sent)?.second?.wipe()
            verdict(receive(offer, sent))
        }
        val expired = exchange { offer, sent ->
            now += CLOCK_JUMP_MILLIS
            verdict(receive(offer, sent))
        }
        return listOf(
            ResultLine("other salt on one side", exchange { o, s -> verdict(receive(o, s, recipientSalt = "other".toByteArray())) }),
            ResultLine("wrong direction key", exchange { o, s -> verdict(receive(o, s, direction = { it.recipientToSender })) }),
            ResultLine("changed byte", exchange { o, s -> verdict(receive(o, s, payload = s.payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() })) }),
            ResultLine("other identifier", exchange { o, s -> verdict(receive(o, s, asIdentifier = "device-8")) }),
            ResultLine("challenge used again", replayed),
            ResultLine("challenge expired", expired),
        )
    }

    private companion object {
        const val PLAIN_TEXT = "Passw0rd!"
        const val CLOCK_JUMP_MILLIS = 5 * 60_000L
    }
}
