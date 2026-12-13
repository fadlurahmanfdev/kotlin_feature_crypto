package com.fadlurahmanfdev.crypto_vault.exception

/** The only exception thrown by the public Crypto Vault API. */
class CryptoVaultException(
    val code: CryptoVaultErrorCode,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
