package com.fadlurahmanfdev.example.domain.contract

import java.nio.ByteBuffer

/**
 * Joins fields into one byte string with a 4-byte big-endian length in front of each field.
 *
 * Joining bare fields lets two different messages give the same bytes ("ab"+"c" and "a"+"bc"). A length in front
 * of every field removes that. This is part of the sample app's contract, not of Crypto Vault.
 */
object LengthPrefixed {
    /** Encodes [fields] in the given order. */
    fun encode(vararg fields: ByteArray): ByteArray {
        val buffer = ByteBuffer.allocate(fields.sumOf { Int.SIZE_BYTES + it.size })
        fields.forEach { buffer.putInt(it.size).put(it) }
        return buffer.array()
    }

    /** A number as 8 big-endian bytes, for a timestamp or a counter field. */
    fun number(value: Long): ByteArray = ByteBuffer.allocate(Long.SIZE_BYTES).putLong(value).array()
}
