package com.fadlurahmanfdev.crypto_vault.internal

import java.nio.ByteBuffer

/**
 * Builds a message from fields, each written as a 4-byte big-endian length followed by its bytes. Without
 * the lengths, two different sets of fields could give the same bytes.
 */
internal object LengthPrefixed {
    const val LENGTH_BYTES = 4

    fun length(size: Int): ByteArray = ByteBuffer.allocate(LENGTH_BYTES).putInt(size).array()

    fun build(vararg fields: ByteArray): ByteArray {
        val buffer = ByteBuffer.allocate(fields.sumOf { LENGTH_BYTES + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }
}
