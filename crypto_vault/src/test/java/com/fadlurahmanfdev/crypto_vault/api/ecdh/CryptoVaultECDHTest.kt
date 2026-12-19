package com.fadlurahmanfdev.crypto_vault.api.ecdh

import com.fadlurahmanfdev.crypto_vault.EcTestVectors
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.toHex
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.withByteFlipped
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.ECDHRole
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

class CryptoVaultECDHTest {
    private val ecdh = CryptoVaultECDH.create()
    private val context = "crypto_vault/test/v1/initiator-to-responder".toByteArray()
    private val initiator = EcTestVectors.rfc5903Initiator
    private val responder = EcTestVectors.rfc5903Responder

    private fun initiatorKey(
        context: ByteArray = this.context,
        salt: ByteArray = ByteArray(0),
    ) = ecdh.deriveAESKey(initiator, responder.publicKeyBytes, ECDHRole.INITIATOR, context, salt)

    private fun responderKey(
        context: ByteArray = this.context,
        salt: ByteArray = ByteArray(0),
    ) = ecdh.deriveAESKey(responder, initiator.publicKeyBytes, ECDHRole.RESPONDER, context, salt)

    @Test
    fun the_platform_agrees_with_the_published_shared_secret() {
        val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(responder.publicKeyBytes))
        val private = com.fadlurahmanfdev.crypto_vault.internal.P256.decodePrivateKey(initiator.privateKeyBytes)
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
        // Made outside the library: HKDF-SHA256 over the RFC 5903 secret with the documented info.
        assertEquals(KEY_WITHOUT_SALT, initiatorKey().toHex())
        assertEquals(KEY_WITHOUT_SALT, responderKey().toHex())
        assertEquals(KEY_WITH_SALT, initiatorKey(salt = SALT).toHex())
        assertEquals(KEY_WITH_SALT, responderKey(salt = SALT).toHex())
    }

    @Test
    fun new_key_pairs_agree_and_give_32_bytes() {
        val alice = ecdh.generateKey()
        val bob = ecdh.generateKey()
        val aliceKey = ecdh.deriveAESKey(alice, bob.publicKeyBytes, ECDHRole.INITIATOR, context)
        val bobKey = ecdh.deriveAESKey(bob, alice.publicKeyBytes, ECDHRole.RESPONDER, context)
        assertEquals(32, aliceKey.size)
        assertArrayEquals(aliceKey, bobKey)
    }

    @Test
    fun the_role_the_context_and_the_salt_change_the_key() {
        val key = initiatorKey()
        val sameRoleBoth = ecdh.deriveAESKey(responder, initiator.publicKeyBytes, ECDHRole.INITIATOR, context)
        assertFalse(key.contentEquals(sameRoleBoth))
        assertFalse(key.contentEquals(initiatorKey(context = "other".toByteArray())))
        assertFalse(key.contentEquals(initiatorKey(salt = SALT)))
        assertFalse(initiatorKey().contentEquals(responderKey(context = "other".toByteArray())))
    }

    @Test
    fun rejects_an_empty_context() {
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { initiatorKey(context = ByteArray(0)) }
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
            assertCode(CryptoVaultErrorCode.INVALID_KEY) {
                ecdh.deriveAESKey(initiator, it, ECDHRole.INITIATOR, context)
            }
        }
    }

    @Test
    fun rejects_a_key_pair_that_does_not_match() {
        val mixed = CryptoVaultKeyPair(initiator.privateKeyBytes, responder.publicKeyBytes)
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdh.deriveAESKey(mixed, responder.publicKeyBytes, ECDHRole.INITIATOR, context)
        }
        val p384 = EcTestVectors.p384()
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdh.deriveAESKey(
                CryptoVaultKeyPair(p384.private.encoded, p384.public.encoded),
                responder.publicKeyBytes,
                ECDHRole.INITIATOR,
                context,
            )
        }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            ecdh.deriveAESKey(
                CryptoVaultKeyPair(ByteArray(5), initiator.publicKeyBytes),
                responder.publicKeyBytes,
                ECDHRole.INITIATOR,
                context,
            )
        }
    }

    private companion object {
        val SALT = "crypto_vault/test/salt".toByteArray()

        /** HKDF-SHA256, made with Python, over the RFC 5903 secret and the documented info. */
        const val KEY_WITHOUT_SALT = "8596bab74a69ebf0ab5d6cd3d6cfa5e54517432367cd8e7702f1aa6b64765e95"
        const val KEY_WITH_SALT = "8feafe9f64d7e2786d974d54cda43f13d191d4dee598b69849c67f51d183ee63"
    }
}
