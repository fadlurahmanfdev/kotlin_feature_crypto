package com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh

import com.fadlurahmanfdev.crypto_vault.EcTestVectors
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.toHex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.withByteFlipped
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

class CryptoVaultP256Test {
    private val ecdh = CryptoVaultP256.create()
    private val info = "crypto_vault/test/v1/initiator-to-responder".toByteArray()
    private val initiator = EcTestVectors.rfc5903Initiator
    private val responder = EcTestVectors.rfc5903Responder

    private fun initiatorKey(
        info: ByteArray = this.info,
        salt: ByteArray = ByteArray(0),
    ) = ecdh.deriveAESKey(initiator, responder.publicKeyBytes, info, salt)

    private fun responderKey(
        info: ByteArray = this.info,
        salt: ByteArray = ByteArray(0),
    ) = ecdh.deriveAESKey(responder, initiator.publicKeyBytes, info, salt)

    @Test
    fun the_platform_agrees_with_the_published_shared_secret() {
        val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(responder.publicKeyBytes))
        val private = com.fadlurahmanfdev.crypto_vault.internal.shared.P256.decodePrivateKey(initiator.privateKeyBytes)
        val secret =
            KeyAgreement.getInstance("ECDH").run {
                init(private)
                doPhase(peer, true)
                generateSecret()
            }
        assertEquals(EcTestVectors.RFC5903_SHARED_SECRET.lowercase(), secret.toHex())
    }

    @Test
    fun both_sides_derive_the_documented_key() {
        // Made outside the library: HKDF-SHA256 over the RFC 5903 secret with exactly these info and salt bytes.
        assertEquals(KEY_WITHOUT_SALT, initiatorKey().toHex())
        assertEquals(KEY_WITHOUT_SALT, responderKey().toHex())
        assertEquals(KEY_WITH_SALT, initiatorKey(salt = SALT).toHex())
        assertEquals(KEY_WITH_SALT, responderKey(salt = SALT).toHex())
    }

    @Test
    fun the_info_is_used_as_it_is_and_may_be_empty() {
        assertEquals(KEY_WITH_EMPTY_INFO, initiatorKey(info = ByteArray(0)).toHex())
        assertEquals(KEY_WITH_OTHER_INFO, initiatorKey(info = "other".toByteArray()).toHex())
    }

    @Test
    fun new_key_pairs_agree_and_give_32_bytes() {
        val alice = ecdh.generateKey()
        val bob = ecdh.generateKey()
        val aliceKey = ecdh.deriveAESKey(alice, bob.publicKeyBytes, info)
        val bobKey = ecdh.deriveAESKey(bob, alice.publicKeyBytes, info)
        assertEquals(32, aliceKey.size)
        assertArrayEquals(aliceKey, bobKey)
    }

    @Test
    fun the_info_and_the_salt_change_the_key() {
        val key = initiatorKey()
        assertFalse(key.contentEquals(initiatorKey(info = "other".toByteArray())))
        assertFalse(key.contentEquals(initiatorKey(salt = SALT)))
        assertFalse(key.contentEquals(responderKey(info = "other".toByteArray())))
    }

    @Test
    fun rejects_a_bad_peer_key() {
        val p = EcTestVectors.FIELD.toString(16).padStart(64, '0')
        listOf(
            ByteArray(0),
            ByteArray(65) { 4 },
            responder.publicKeyBytes.copyOf(90),
            responder.publicKeyBytes.withByteFlipped(90),
            EcTestVectors.p384().public.encoded,
            EcTestVectors.publicKey(p, "00".repeat(32)),
            EcTestVectors.publicKey("00".repeat(32), "00".repeat(32)),
        ).forEach {
            assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdh.deriveAESKey(initiator, it, info) }
        }
    }

    @Test
    fun rejects_a_key_pair_that_does_not_match() {
        val mixed = CryptoVaultKeyPair(initiator.privateKeyBytes, responder.publicKeyBytes)
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { ecdh.deriveAESKey(mixed, responder.publicKeyBytes, info) }
        val p384 = EcTestVectors.p384()
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdh.deriveAESKey(
                CryptoVaultKeyPair(p384.private.encoded, p384.public.encoded),
                responder.publicKeyBytes,
                info,
            )
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdh.deriveAESKey(
                CryptoVaultKeyPair(ByteArray(5), initiator.publicKeyBytes),
                responder.publicKeyBytes,
                info,
            )
        }
    }

    private companion object {
        val SALT = "crypto_vault/test/salt".toByteArray()

        /** HKDF-SHA256, made with Python, over the RFC 5903 secret with the info and salt bytes used above. */
        const val KEY_WITHOUT_SALT = "f8265c29353ef58ca37687910690cb8f091d9ebd9903494ad7775138662bf166"
        const val KEY_WITH_SALT = "8dfec8762040bd4748664105a13c51b9a44d094f19199141126b05b6754a4084"
        const val KEY_WITH_EMPTY_INFO = "3bf511eebadf44c1f7b0282a1262fe4ddd9da23bb1555cfda591ac46b088c441"
        const val KEY_WITH_OTHER_INFO = "e3b34f56520626579f434b3d8f58f17737df658695a713411561a4e7a347c68a"
    }
}
