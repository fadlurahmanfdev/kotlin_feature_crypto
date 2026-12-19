package com.fadlurahmanfdev.crypto_vault.internal

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import java.security.Signature

/**
 * The message that every signature scheme of this library signs: `label | context | data`, where every field
 * has a 4-byte big-endian length in front. The label is different for each scheme.
 */
internal object SignedMessage {
    /** One message this big is a sign that the data should be hashed or split first. */
    const val MAX_DATA_BYTES = 16 * 1024 * 1024

    fun requireInput(
        contextBytes: ByteArray,
        data: ByteArray,
    ) {
        if (contextBytes.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "contextBytes must not be empty")
        }
        if (data.size > MAX_DATA_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Data is ${data.size} bytes, but at most $MAX_DATA_BYTES can be signed at once. " +
                    "Sign a hash of the data instead.",
            )
        }
    }

    /** Feeds the message to [signature] without making a second copy of the data. */
    fun update(
        signature: Signature,
        labelBytes: ByteArray,
        contextBytes: ByteArray,
        data: ByteArray,
    ) {
        listOf(labelBytes, contextBytes, data).forEach {
            signature.update(LengthPrefixed.length(it.size))
            signature.update(it)
        }
    }
}
