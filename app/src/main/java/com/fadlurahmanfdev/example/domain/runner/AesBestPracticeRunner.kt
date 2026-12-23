package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.domain.contract.AeadContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.MessageCounter

/**
 * AES-256-GCM the way the `/cryptography` AES practice describes, on top of the raw encrypt and decrypt calls.
 *
 * The library returns `nonce | cipher text | tag`. The version, the key ID and the `aad` that binds the flow, the key
 * and the record are the contract in [AeadContract].
 */
class AesBestPracticeRunner(
    private val aes: CryptoVaultAES = CryptoVaultAES.create(),
) {
    private val keyId = "key-1"
    private val label = ExampleLabels.NOTE
    private val plainText = "Passw0rd!".toByteArray()

    /** One message: layout, what is bound, and the failures that all look the same. */
    fun runMessage(): ExampleResult = scenario("AES best practice") {
        val log = DemoLog()
        val key = aes.generateKey()
        val counter = MessageCounter()
        try {
            counter.next()
            val payload = AeadContract.seal(aes, key, keyId, label, "note-1", plainText)
            val headerBytes = 2 + keyId.length
            log.add("payload", "version 1 | key ID length 1 | key ID $keyId | nonce 12 | cipher text | tag 16")
            log.add("payload size", "${payload.size} bytes = $headerBytes header + ${payload.size - headerBytes} from the library")
            log.add("aad", "label | key ID | suite | record ID | extra, every field with a length in front")

            val opened = AeadContract.open(aes, key, keyId, label, "note-1", payload)!!
            log.add("opened", String(opened))

            // Each open below changes one thing. All of them must be rejected.
            val wrongRecordId = AeadContract.open(aes, key, keyId, label, "note-2", payload)
            log.add("wrong record ID", (wrongRecordId != null).verdict())

            val otherLabel = AeadContract.open(aes, key, keyId, ExampleLabels.SESSION, "note-1", payload)
            log.add("other flow label", (otherLabel != null).verdict())

            val otherKeyId = AeadContract.open(aes, key, "key-2", label, "note-1", payload)
            log.add("other key ID", (otherKeyId != null).verdict())

            val wrongKey = AeadContract.open(aes, aes.generateKey(), keyId, label, "note-1", payload)
            log.add("wrong key", (wrongKey != null).verdict())

            val otherVersion = payload.copyOf()
            otherVersion[0] = 2
            val unknownVersion = AeadContract.open(aes, key, keyId, label, "note-1", otherVersion)
            log.add("unknown version", (unknownVersion != null).verdict())

            val shortPayload = AeadContract.open(aes, key, keyId, label, "note-1", payload.copyOf(5))
            log.add("short payload", (shortPayload != null).verdict())

            val changed = payload.copyOf()
            changed[changed.lastIndex] = (changed.last() + 1).toByte()
            val changedByte = AeadContract.open(aes, key, keyId, label, "note-1", changed)
            log.add("changed byte", (changedByte != null).verdict())

            log.add("messages with this key", "${counter.used} of ${MessageCounter.DEFAULT_LIMIT}, then rotate")
            log.lines
        } finally {
            key.fill(0)
        }
    }

    /** Big data: split in chunks, with the chunk index and a final flag bound into the `aad`. */
    fun runChunks(): ExampleResult = scenario("AES chunked data") {
        val key = aes.generateKey()
        try {
            val data = ByteArray(DATA_BYTES) { it.toByte() }
            val chunks = data.toList().chunked(CHUNK_BYTES).map { it.toByteArray() }
            val sealed = chunks.mapIndexed { index, chunk ->
                AeadContract.seal(aes, key, keyId, label, "file-1", chunk, AeadContract.chunkExtra(index, index == chunks.lastIndex))
            }

            val log = DemoLog()
            log.add("data", "$DATA_BYTES bytes in ${chunks.size} chunks of up to $CHUNK_BYTES bytes")
            log.add("aad extra", "chunk index | final flag")
            log.add("all chunks", reassemble(key, data, sealed))
            log.add("last chunk dropped", reassemble(key, data, sealed.dropLast(1)))
            log.add("chunks reordered", reassemble(key, data, listOf(sealed[1], sealed[0]) + sealed.drop(2)))
            log.add("chunk repeated", reassemble(key, data, listOf(sealed[0], sealed[0]) + sealed.drop(2)))
            log.lines
        } finally {
            key.fill(0)
        }
    }

    /** Opens the chunks in order and joins them. */
    private fun reassemble(
        key: ByteArray,
        data: ByteArray,
        parts: List<ByteArray>,
    ): String {
        var joined = ByteArray(0)
        for ((index, part) in parts.withIndex()) {
            val extra = AeadContract.chunkExtra(index, index == parts.lastIndex)
            val opened = AeadContract.open(aes, key, keyId, label, "file-1", part, extra) ?: return "rejected"
            joined += opened
        }
        return joined.contentEquals(data).verdict()
    }

    private companion object {
        const val DATA_BYTES = 50
        const val CHUNK_BYTES = 20
    }
}
