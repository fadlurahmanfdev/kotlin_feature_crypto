package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.contract.AeadContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.PayloadHeader
import com.fadlurahmanfdev.example.domain.contract.RsaKeyTransportContract

/**
 * Sending data to an RSA public key the way the `/cryptography` RSA practice describes: RSA wraps a fresh AES key,
 * and AES encrypts the data.
 *
 * The library wraps and unwraps a key with RSA-OAEP, and encrypts with AES. The payload layout and the `aad` are
 * the contract in [RsaKeyTransportContract]. Signing with RSA-PSS follows the same flow as the other signature
 * schemes, see [SigningBestPracticeRunner].
 */
class RsaBestPracticeRunner(
    private val oaep: CryptoVaultRSAOAEP = CryptoVaultRSAOAEP.create(),
    private val aes: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val keyId = "rsa-key-1"
    private val label = ExampleLabels.KEY_TRANSPORT
    private val recordId = "order-17"
    private val plainText = "Passw0rd!".toByteArray()

    /** One message to a 3072-bit key, then the failures that all look the same. */
    fun run(): ExampleResult = scenario("RSA-OAEP best practice") {
        val log = DemoLog()
        val key = oaep.generateKey()
        val other = oaep.generateKey()
        try {
            log.add("contract", "version | key ID | wrapped key (modulus length) | AES payload")

            val payload = RsaKeyTransportContract.seal(oaep, aes, key.publicKeyBytes, keyId, label, recordId, plainText)
            val headerBytes = PayloadHeader.write(keyId).size
            val aesBytes = payload.size - headerBytes - MODULUS_BYTES
            log.add("payload size", "${payload.size} = $headerBytes header + $MODULUS_BYTES wrapped key + $aesBytes AES")
            log.add("most that RSA can wrap", "${MODULUS_BYTES - OAEP_OVERHEAD_BYTES} bytes, so only an AES key goes in")
            log.add("wrap parameters", "OAEP SHA-256, MGF1 SHA-256, empty label")

            val unwrap: (ByteArray) -> ByteArray = { oaep.decrypt(key.privateKeyBytes, it) }
            val opened =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, recordId, payload)!!
            log.add("opened", String(opened))

            // Every message gets its own AES key, so the wrapped key differs.
            val second = RsaKeyTransportContract.seal(oaep, aes, key.publicKeyBytes, keyId, label, recordId, plainText)
            val wrappedKey = payload.copyOfRange(headerBytes, headerBytes + MODULUS_BYTES)
            val secondWrappedKey = second.copyOfRange(headerBytes, headerBytes + MODULUS_BYTES)
            log.add("two messages, two wrapped keys", !wrappedKey.contentEquals(secondWrappedKey))

            // Each open below changes one thing. All of them must be rejected.
            val otherUnwrap: (ByteArray) -> ByteArray = { oaep.decrypt(other.privateKeyBytes, it) }
            val otherPrivateKey =
                RsaKeyTransportContract.open(aes, otherUnwrap, MODULUS_BYTES, keyId, label, recordId, payload)
            log.add("other private key", (otherPrivateKey != null).verdict())

            val otherRecordId =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, "order-18", payload)
            log.add("other record ID", (otherRecordId != null).verdict())

            val otherKeyId =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, "rsa-key-2", label, recordId, payload)
            log.add("other key ID", (otherKeyId != null).verdict())

            val otherVersion = payload.copyOf()
            otherVersion[0] = 2
            val unknownVersion =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, recordId, otherVersion)
            log.add("unknown version", (unknownVersion != null).verdict())

            val changedKey = payload.copyOf()
            changedKey[headerBytes + 10] = (changedKey[headerBytes + 10] + 1).toByte()
            val changedInKey =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, recordId, changedKey)
            log.add("changed byte in wrapped key", (changedInKey != null).verdict())

            val changedData = payload.copyOf()
            changedData[changedData.lastIndex] = (changedData.last() + 1).toByte()
            val changedInData =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, recordId, changedData)
            log.add("changed byte in AES part", (changedInData != null).verdict())

            val cut = payload.copyOf(headerBytes + 100)
            val tooShort = RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, recordId, cut)
            log.add("wrapped key too short", (tooShort != null).verdict())

            // A well-formed payload that wraps a 16-byte key: the length check after unwrapping must catch it.
            val shortKey = aes.generateKey().copyOf(SHORT_KEY_BYTES)
            val wrappedShortKey = oaep.encrypt(key.publicKeyBytes, shortKey)
            val shortKeyPayload = PayloadHeader.write(keyId) + wrappedShortKey + ByteArray(NONCE_AND_TAG_BYTES)
            val notAesKey =
                RsaKeyTransportContract.open(aes, unwrap, MODULUS_BYTES, keyId, label, recordId, shortKeyPayload)
            log.add("wrapped key is not 32 bytes", (notAesKey != null).verdict())

            log.lines
        } finally {
            key.privateKeyBytes.fill(0)
            other.privateKeyBytes.fill(0)
        }
    }

    private companion object {
        const val MODULUS_BYTES = 384
        const val OAEP_OVERHEAD_BYTES = 66
        const val SHORT_KEY_BYTES = 16
        const val NONCE_AND_TAG_BYTES = 28
    }
}
