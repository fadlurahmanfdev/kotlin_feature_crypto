package com.fadlurahmanfdev.crypto_vault.internal.ecdh

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** HKDF-SHA256 (RFC 5869). */
internal object Hkdf {
    private const val ALGORITHM = "HmacSHA256"
    private const val HASH_LENGTH = 32

    /** Output may be at most 255 blocks of the hash length (RFC 5869, section 2.3). */
    private const val MAX_BLOCKS = 255

    fun derive(
        inputKeyMaterial: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        length: Int = HASH_LENGTH,
    ): ByteArray {
        require(length in 1..MAX_BLOCKS * HASH_LENGTH)
        val mac = Mac.getInstance(ALGORITHM)
        // An absent salt is a string of zeros of the hash length (RFC 5869, section 2.2).
        mac.init(SecretKeySpec(if (salt.isEmpty()) ByteArray(HASH_LENGTH) else salt, ALGORITHM))
        val pseudoRandomKey = mac.doFinal(inputKeyMaterial)

        mac.init(SecretKeySpec(pseudoRandomKey, ALGORITHM))
        val output = ByteArray(length)
        var block = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.update(block)
            mac.update(info)
            mac.update(counter.toByte())
            block = mac.doFinal()
            val count = minOf(block.size, length - offset)
            block.copyInto(output, offset, 0, count)
            offset += count
            counter++
        }
        return output
    }
}
