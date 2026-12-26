package com.fadlurahmanfdev.crypto_vault.internal.shared

import android.os.Build
import android.security.KeyStoreException
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import javax.crypto.AEADBadTagException

/** How many levels of [Throwable.cause] are inspected when mapping a failure. */
private const val MAX_CAUSE_DEPTH = 8

/** Runs [block] so that only [CryptoVaultException] can leave the public API. */
internal inline fun <T> vaultCall(
    action: String,
    block: () -> T,
): T {
    try {
        return block()
    } catch (e: CryptoVaultException) {
        throw e
    } catch (e: Exception) {
        throw mapFailure(action, e)
    }
}

/** Keystore does not always throw [UserNotAuthenticatedException]: a per-use key fails when it finishes. */
private fun isUserNotAuthenticated(error: Throwable): Boolean =
    error is UserNotAuthenticatedException ||
        error.message?.startsWith("Key user not authenticated") == true ||
        (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                error is KeyStoreException &&
                error.numericErrorCode == KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED
        )

/**
 * `true` when the key itself cannot be used right now, whatever the input is: the key was invalidated, or the
 * user must authenticate first. Such a failure does not depend on secret input, so it is safe to report.
 */
internal fun isKeyStateFailure(error: Throwable): Boolean =
    generateSequence(error) { it.cause }
        .take(MAX_CAUSE_DEPTH)
        .any { it is KeyPermanentlyInvalidatedException || isUserNotAuthenticated(it) }

internal fun mapFailure(
    action: String,
    error: Exception,
): CryptoVaultException {
    // Keystore often wraps the real reason inside a generic JCA exception.
    val causes = generateSequence<Throwable>(error) { it.cause }.take(MAX_CAUSE_DEPTH).toList()
    val code =
        when {
            causes.any { it is KeyPermanentlyInvalidatedException } -> CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED
            causes.any(::isUserNotAuthenticated) -> CryptoVaultErrorCode.USER_NOT_AUTHENTICATED
            causes.any { it is AEADBadTagException } -> CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && causes.any { it is StrongBoxUnavailableException } ->
                CryptoVaultErrorCode.STRONG_BOX_NOT_SUPPORTED
            else -> CryptoVaultErrorCode.UNKNOWN
        }
    return CryptoVaultException(code, "Failed to $action: ${error.message}", error)
}
