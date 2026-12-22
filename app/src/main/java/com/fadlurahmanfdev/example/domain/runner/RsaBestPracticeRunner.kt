package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.unknown.rsa.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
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
        val key = oaep.generateKey()
        val other = oaep.generateKey()
        val modulusBytes = MODULUS_BYTES
        try {
            val payload = RsaKeyTransportContract.seal(oaep, aes, key.publicKeyBytes, keyId, label, recordId, plainText)

            fun open(
                data: ByteArray = payload,
                privateKey: ByteArray = key.privateKeyBytes,
                openKeyId: String = keyId,
                openRecordId: String = recordId,
            ) = RsaKeyTransportContract.open(
                aes, { oaep.unwrapKey(privateKey, it) }, modulusBytes, openKeyId, label, openRecordId, data,
            )

            fun changed(index: Int) = payload.copyOf().also { it[index] = (it[index] + 1).toByte() }
            val headerBytes = PayloadHeader.write(keyId).size
            // A well-formed payload that wraps a 16-byte key: the length check after unwrapping must catch it.
            val shortKey = aes.generateKey().copyOf(SHORT_KEY_BYTES)
            val shortKeyPayload = PayloadHeader.write(keyId) + oaep.wrapKey(key.publicKeyBytes, shortKey) + ByteArray(NONCE_AND_TAG_BYTES)

            listOf(
                ResultLine("contract", "version | key ID | wrapped key (modulus length) | AES payload"),
                ResultLine("payload size", "${payload.size} bytes = $headerBytes header + $modulusBytes wrapped key + ${payload.size - headerBytes - modulusBytes} AES"),
                ResultLine("most that RSA can wrap", "${modulusBytes - OAEP_OVERHEAD_BYTES} bytes, so only a 32-byte AES key goes in"),
                ResultLine("wrap parameters", "OAEP SHA-256, MGF1 SHA-1 (Android Keystore needs it), empty label"),
                ResultLine("opened", open()?.let { String(it) } ?: "rejected"),
                ResultLine("two messages, two wrapped keys", (payload.copyOfRange(headerBytes, headerBytes + modulusBytes).contentEquals(RsaKeyTransportContract.seal(oaep, aes, key.publicKeyBytes, keyId, label, recordId, plainText).copyOfRange(headerBytes, headerBytes + modulusBytes)).not()).toString()),
                ResultLine("other private key", (open(privateKey = other.privateKeyBytes) != null).verdict()),
                ResultLine("other record ID", (open(openRecordId = "order-18") != null).verdict()),
                ResultLine("other key ID", (open(openKeyId = "rsa-key-2") != null).verdict()),
                ResultLine("unknown version", (open(data = changed(0)) != null).verdict()),
                ResultLine("changed byte in wrapped key", (open(data = changed(headerBytes + 10)) != null).verdict()),
                ResultLine("changed byte in AES part", (open(data = changed(payload.lastIndex)) != null).verdict()),
                ResultLine("wrapped key too short", (open(data = payload.copyOf(headerBytes + 100)) != null).verdict()),
                ResultLine("wrapped key is not 32 bytes", (open(data = shortKeyPayload) != null).verdict()),
            )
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
