package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.contract.AeadContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.KdfContract
import com.fadlurahmanfdev.example.domain.contract.toHex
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

    /** One exchange from start to confirmation, then the failures. */
    fun run(): ExampleResult = scenario("${curve.name} best practice") {
        val log = DemoLog()
        val salt = KdfContract.salt(label)
        log.add("contract", "info = label | sender key | recipient key | identifier | challenge | purpose")
        log.add("salt", "the flow label, fixed in the contract")
        log.add("public keys in info", curve.publicKeyInInfo)

        // The recipient issues a challenge and a key pair that is used once.
        val challenge = challenges.issue(identifier)
        val recipient = curve.generateKey()
        val recordId = "$identifier/${challenge.value.toHex()}"
        log.add("challenge (single use, 60 s)", challenge.value.toHex())

        // The sender makes a new key pair, one key for each direction, and seals a message.
        val sender = curve.generateKey()
        val toRecipientInfo = info(sender, recipient, challenge.value, KdfContract.SENDER_TO_RECIPIENT)
        val toSenderInfo = info(sender, recipient, challenge.value, KdfContract.RECIPIENT_TO_SENDER)
        val senderSendKey = curve.deriveAESKey(sender, recipient.publicKeyBytes, toRecipientInfo, salt)
        val senderReceiveKey = curve.deriveAESKey(sender, recipient.publicKeyBytes, toSenderInfo, salt)
        val payload = AeadContract.seal(aes, senderSendKey, keyId, label, recordId, PLAIN_TEXT.toByteArray())
        log.add("directions use different keys", !senderSendKey.contentEquals(senderReceiveKey))

        // The recipient consumes the challenge first, then derives the same keys and opens the message.
        checkNotNull(challenges.consume(identifier, challenge.value))
        val recipientReceiveKey = curve.deriveAESKey(recipient, sender.publicKeyBytes, toRecipientInfo, salt)
        val recipientSendKey = curve.deriveAESKey(recipient, sender.publicKeyBytes, toSenderInfo, salt)
        log.add("sender-to-recipient keys match", recipientReceiveKey.contentEquals(senderSendKey))
        val opened = AeadContract.open(aes, recipientReceiveKey, keyId, label, recordId, payload)!!
        log.add("recipient opened the message", String(opened))

        // The recipient answers, so the sender knows that both have the same keys.
        val confirmation = AeadContract.seal(aes, recipientSendKey, keyId, label, recordId, "ok".toByteArray())
        val confirmed = AeadContract.open(aes, senderReceiveKey, keyId, label, recordId, confirmation)!!
        log.add("sender opened the confirmation", String(confirmed))

        // Each case below changes one thing. All of them must be rejected.
        val otherSaltKey =
            curve.deriveAESKey(recipient, sender.publicKeyBytes, toRecipientInfo, "other".toByteArray())
        val otherSalt = AeadContract.open(aes, otherSaltKey, keyId, label, recordId, payload)
        log.add("other salt on one side", (otherSalt != null).verdict())

        val wrongDirection = AeadContract.open(aes, recipientSendKey, keyId, label, recordId, payload)
        log.add("wrong direction key", (wrongDirection != null).verdict())

        val changed = payload.copyOf()
        changed[changed.lastIndex] = (changed.last() + 1).toByte()
        val changedByte = AeadContract.open(aes, recipientReceiveKey, keyId, label, recordId, changed)
        log.add("changed byte", (changedByte != null).verdict())

        val otherChallenge = challenges.issue(identifier)
        val otherIdentifier = challenges.consume("device-8", otherChallenge.value)
        log.add("other identifier", (otherIdentifier != null).verdict())

        val usedAgain = challenges.consume(identifier, challenge.value)
        log.add("challenge used again", (usedAgain != null).verdict())

        val lateChallenge = challenges.issue(identifier)
        now += CLOCK_JUMP_MILLIS
        val expired = challenges.consume(identifier, lateChallenge.value)
        log.add("challenge expired", (expired != null).verdict())

        sender.privateKeyBytes.fill(0)
        recipient.privateKeyBytes.fill(0)
        listOf(senderSendKey, senderReceiveKey, recipientReceiveKey, recipientSendKey, otherSaltKey)
            .forEach { it.fill(0) }
        log.lines
    }

    /** Both sides build the same `info`: the sender public key is always first. */
    private fun info(
        sender: CryptoVaultKeyPair,
        recipient: CryptoVaultKeyPair,
        challenge: ByteArray,
        purpose: String,
    ): ByteArray = KdfContract.info(
        label,
        sender.publicKeyBytes,
        recipient.publicKeyBytes,
        identifier,
        challenge,
        purpose,
        curve.canonicalPublicKey,
    )

    private companion object {
        const val PLAIN_TEXT = "Passw0rd!"
        const val CLOCK_JUMP_MILLIS = 5 * 60_000L
    }
}
