package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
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
        val key = aes.generateKey()
        val counter = MessageCounter()
        try {
            counter.next()
            val payload = AeadContract.seal(aes, key, keyId, label, "note-1", plainText)
            val headerBytes = 2 + keyId.length
            fun open(
                openKey: ByteArray = key,
                openKeyId: String = keyId,
                openLabel: String = label,
                recordId: String = "note-1",
                data: ByteArray = payload,
            ) = (AeadContract.open(aes, openKey, openKeyId, openLabel, recordId, data) != null).verdict()
            listOf(
                ResultLine("payload", "version 1 | key ID length 1 | key ID $keyId | nonce 12 | cipher text | tag 16"),
                ResultLine("payload size", "${payload.size} bytes = $headerBytes header + ${payload.size - headerBytes} from the library"),
                ResultLine("aad", "label | key ID | suite | record ID | extra, every field with a length in front"),
                ResultLine("opened", String(AeadContract.open(aes, key, keyId, label, "note-1", payload)!!)),
                ResultLine("wrong record ID", open(recordId = "note-2")),
                ResultLine("other flow label", open(openLabel = ExampleLabels.SESSION)),
                ResultLine("other key ID", open(openKeyId = "key-2")),
                ResultLine("wrong key", open(openKey = aes.generateKey())),
                ResultLine("unknown version", open(data = payload.copyOf().also { it[0] = 2 })),
                ResultLine("short payload", open(data = payload.copyOf(5))),
                ResultLine("changed byte", open(data = payload.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() })),
                ResultLine("messages with this key", "${counter.used} of ${MessageCounter.DEFAULT_LIMIT}, then rotate"),
            )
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

            fun reassemble(parts: List<ByteArray>): String {
                val opened = parts.mapIndexed { index, part ->
                    AeadContract.open(aes, key, keyId, label, "file-1", part, AeadContract.chunkExtra(index, index == parts.lastIndex))
                        ?: return "rejected"
                }
                return if (opened.fold(ByteArray(0)) { all, chunk -> all + chunk }.contentEquals(data)) "accepted" else "rejected"
            }

            listOf(
                ResultLine("data", "$DATA_BYTES bytes in ${chunks.size} chunks of up to $CHUNK_BYTES bytes"),
                ResultLine("aad extra", "chunk index | final flag"),
                ResultLine("all chunks", reassemble(sealed)),
                ResultLine("last chunk dropped", reassemble(sealed.dropLast(1))),
                ResultLine("chunks reordered", reassemble(listOf(sealed[1], sealed[0]) + sealed.drop(2))),
                ResultLine("chunk repeated", reassemble(listOf(sealed[0], sealed[0]) + sealed.drop(2))),
            )
        } finally {
            key.fill(0)
        }
    }

    private companion object {
        const val DATA_BYTES = 50
        const val CHUNK_BYTES = 20
    }
}
