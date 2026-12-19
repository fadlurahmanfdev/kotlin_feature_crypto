package com.fadlurahmanfdev.example.domain.recipient

import com.fadlurahmanfdev.example.domain.contract.toHex
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/** A challenge that the recipient issued, and the time (milliseconds) after which it is not valid. */
class Challenge(
    val value: ByteArray,
    val expiresAt: Long,
)

/**
 * The recipient's side of a challenge: short-lived, single-use and bound to one identifier.
 *
 * In a real app this is the server's database. [consume] removes the challenge in one atomic step and removes it
 * even when the caller then fails, so two requests can never both use it.
 */
class ChallengeStore(
    private val clock: () -> Long = System::currentTimeMillis,
    private val lifetimeMillis: Long = DEFAULT_LIFETIME_MILLIS,
) {
    private class Pending(
        val identifier: String,
        val expiresAt: Long,
    )

    private val pending = ConcurrentHashMap<String, Pending>()
    private val random = SecureRandom()

    /** Issues a new 16-byte random challenge for [identifier]. */
    fun issue(identifier: String): Challenge {
        val value = ByteArray(CHALLENGE_BYTES).also(random::nextBytes)
        val expiresAt = clock() + lifetimeMillis
        pending[value.toHex()] = Pending(identifier, expiresAt)
        return Challenge(value, expiresAt)
    }

    /** Takes the challenge. Returns its expiry, or null when it is unknown, used, expired or for another identifier. */
    fun consume(
        identifier: String,
        value: ByteArray,
    ): Long? {
        val taken = pending.remove(value.toHex()) ?: return null
        return if (taken.identifier == identifier && clock() <= taken.expiresAt) taken.expiresAt else null
    }

    private companion object {
        const val CHALLENGE_BYTES = 16
        const val DEFAULT_LIFETIME_MILLIS = 60_000L
    }
}
