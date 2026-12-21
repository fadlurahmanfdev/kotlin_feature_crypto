package com.fadlurahmanfdev.crypto_vault.internal.shared

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException

/** The input check that every signature scheme of this library shares. */
internal object SignInput {
    /** One message this big is a sign that the data should be hashed or split first. */
    const val MAX_DATA_BYTES = 16 * 1024 * 1024

    fun requireSize(data: ByteArray) {
        if (data.size > MAX_DATA_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Data is ${data.size} bytes, but at most $MAX_DATA_BYTES can be signed at once. " +
                    "Sign a hash of the data instead.",
            )
        }
    }
}
