package com.fadlurahmanfdev.crypto_vault

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDH
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDHAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSA
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyOptions
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

@RunWith(AndroidJUnit4::class)
class AndroidKeyStoreVaultTest {
    private val data = "Passw0rd!".toByteArray()
    private val aad = "com.example/v1/test".toByteArray()
    private val keys = CryptoVaultKeyStoreManager.create()
    private val aliases = mutableListOf<String>()

    /** Removes a key left by an earlier run that stopped early, because AES `generateKey` will not replace it. */
    private fun alias(name: String) =
        "crypto_vault_test_$name".also {
            aliases += it
            keys.deleteKey(it)
        }

    @After
    fun tearDown() = aliases.forEach { keys.deleteKey(it) }

    private fun assertCode(
        code: CryptoVaultErrorCode,
        block: () -> Unit,
    ) {
        assertEquals(code, assertThrows(CryptoVaultException::class.java) { block() }.code)
    }

    private fun ByteArray.tampered() = copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

    @Test
    fun aes_round_trips_and_makes_a_new_nonce_each_time() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("aes")
        vault.generateKey(alias)
        val first = vault.encrypt(alias, data, aad)
        val second = vault.encrypt(alias, data, aad)

        assertArrayEquals(data, vault.decrypt(alias, first, aad))
        assertEquals(12 + data.size + 16, first.size)
        assertFalse(first.copyOfRange(0, 12).contentEquals(second.copyOfRange(0, 12)))
        assertTrue(vault.isKeyExist(alias))
    }

    @Test
    fun aes_reports_errors_with_codes() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("aes_errors")
        vault.generateKey(alias)
        val payload = vault.encrypt(alias, data, aad)

        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(alias, payload.tampered(), aad) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(alias, payload, "other".toByteArray()) }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(alias, ByteArray(3), aad) }
        assertArrayEquals(data, vault.decrypt(alias, vault.encrypt(alias, data)))
        assertCode(CryptoVaultErrorCode.KEY_ALREADY_EXISTS) { vault.generateKey(alias) }
        assertCode(CryptoVaultErrorCode.KEY_NOT_FOUND) { vault.encrypt("crypto_vault_missing", data, aad) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY_ALIAS) { vault.generateKey(" ") }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.generateKey(
                alias("aes_bad_protection"),
                AESKeyOptions(protection = KeyProtection(userAuthenticationValiditySeconds = -1)),
            )
        }
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) {
            CryptoVaultECDSAAndroidKeyStore.create().sign(alias, data)
        }
    }

    @Test
    fun aes_key_can_be_replaced_after_it_is_deleted() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("aes_replace")
        vault.generateKey(alias)
        val payload = vault.encrypt(alias, data, aad)

        vault.deleteKey(alias)
        vault.generateKey(alias)

        // The new key cannot open what the old key made.
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { vault.decrypt(alias, payload, aad) }
    }

    @Test
    fun aes_generate_key_from_many_threads_makes_exactly_one_key() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("aes_race")
        val start = CountDownLatch(1)
        val made = AtomicInteger()
        val threads =
            List(8) {
                thread {
                    start.await()
                    runCatching { vault.generateKey(alias) }.onSuccess { made.incrementAndGet() }
                }
            }

        start.countDown()
        threads.forEach { it.join() }

        assertEquals(1, made.get())
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.VANILLA_ICE_CREAM)
    fun rsa_oaep_decrypts_what_the_software_vault_encrypts() {
        val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
        val software = CryptoVaultRSAOAEP.create()
        val alias = alias("rsa_oaep")
        val secret = ByteArray(32) { it.toByte() }

        val publicKey = vault.generateKey(alias)
        val info = vault.getKeyInfo(alias)

        assertArrayEquals(publicKey, vault.getPublicKey(alias))
        assertTrue(info.keySize == 3072 || info.keySize == 2048)
        assertNotEquals(KeyProtectionLevel.UNKNOWN, info.protectionLevel)
        assertArrayEquals(secret, vault.decrypt(alias, vault.encrypt(alias, secret)))
        assertArrayEquals(secret, vault.decrypt(alias, software.encrypt(publicKey, secret)))
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) {
            vault.decrypt(alias, software.encrypt(software.generateKey(2048).publicKeyBytes, secret))
        }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.VANILLA_ICE_CREAM)
    fun rsa_oaep_key_uses_the_fallback_size_only_when_it_has_to() {
        val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
        val alias = alias("rsa_oaep_size")

        vault.generateKey(alias, RSAKeyOptions(keySize = 2048, fallbackKeySize = null))

        assertEquals(2048, vault.getKeyInfo(alias).keySize)
        assertCode(CryptoVaultErrorCode.INVALID_KEY_SIZE) {
            vault.generateKey(alias("rsa_oaep_bad"), RSAKeyOptions(keySize = 1024))
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.generateKey(alias("rsa_oaep_bad2"), RSAKeyOptions(keySize = 2048, fallbackKeySize = 2048))
        }
    }

    @Test
    fun the_manager_tells_where_a_key_of_any_type_is_kept() {
        val aesAlias = alias("level_aes")
        val ecAlias = alias("level_ec")
        CryptoVaultAESAndroidKeyStore.create().generateKey(aesAlias)
        CryptoVaultECDSAAndroidKeyStore.create().generateKey(ecAlias)

        assertNotEquals(KeyProtectionLevel.UNKNOWN, keys.getKeyProtectionLevel(aesAlias))
        assertEquals(
            CryptoVaultECDSAAndroidKeyStore.create().getKeyInfo(ecAlias).protectionLevel,
            keys.getKeyProtectionLevel(ecAlias),
        )
        assertEquals(keys.getKeyProtectionLevel(ecAlias) != KeyProtectionLevel.SOFTWARE, keys.isTeeSupported())
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals(keys.isStrongBoxSupported(context) || keys.isTeeSupported(), keys.isHardwareKeySupported(context))
        assertCode(CryptoVaultErrorCode.KEY_NOT_FOUND) { keys.getKeyProtectionLevel(alias("level_missing")) }
    }

    @Test
    fun rsa_pss_signs_what_the_software_vault_verifies() {
        val vault = CryptoVaultRSAPSSAndroidKeyStore.create()
        val software = CryptoVaultRSAPSS.create()
        val alias = alias("rsa_pss")

        val publicKey = vault.generateKey(alias)
        val signature = vault.sign(alias, data)

        assertEquals(vault.getKeyInfo(alias).keySize / 8, signature.size)
        assertTrue(vault.verify(alias, data, signature))
        assertTrue(software.verify(publicKey, data, signature))
        val otherSignature = software.sign(software.generateKey(2048).privateKeyBytes, data)
        assertFalse(vault.verify(alias, data, otherSignature))
        assertFalse(vault.verify(alias, data, signature.tampered()))
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.VANILLA_ICE_CREAM)
    fun rsa_keys_are_for_one_purpose_and_are_never_replaced() {
        val oaep = CryptoVaultRSAOAEPAndroidKeyStore.create()
        val pss = CryptoVaultRSAPSSAndroidKeyStore.create()
        val oaepAlias = alias("rsa_purpose_oaep")
        val pssAlias = alias("rsa_purpose_pss")
        oaep.generateKey(oaepAlias, RSAKeyOptions(keySize = 2048, fallbackKeySize = null))
        pss.generateKey(pssAlias, RSAKeyOptions(keySize = 2048, fallbackKeySize = null))

        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) { pss.sign(oaepAlias, data) }
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) { oaep.decrypt(pssAlias, ByteArray(256)) }
        assertCode(CryptoVaultErrorCode.KEY_ALREADY_EXISTS) { oaep.generateKey(oaepAlias) }
        assertCode(CryptoVaultErrorCode.KEY_NOT_FOUND) { oaep.getKeyInfo(alias("rsa_missing")) }
    }

    @Test
    fun ecdsa_signs_raw_signatures_that_the_software_vault_verifies() {
        val vault = CryptoVaultECDSAAndroidKeyStore.create()
        val alias = alias("ecdsa")
        val publicKey = vault.generateKey(alias)

        assertEquals(91, publicKey.size)
        assertArrayEquals(publicKey, vault.getPublicKey(alias))
        val signature = vault.sign(alias, data)
        assertEquals(64, signature.size)
        assertTrue(vault.verify(alias, data, signature))
        assertTrue(CryptoVaultECDSA.create().verify(publicKey, data, signature))
        assertFalse(vault.verify(alias, "other".toByteArray(), signature))
        assertFalse(vault.verify(alias, data, signature.tampered()))
    }

    @Test
    fun ecdsa_keys_are_never_replaced_and_are_for_signing_only() {
        val vault = CryptoVaultECDSAAndroidKeyStore.create()
        val alias = alias("ecdsa_one_purpose")
        vault.generateKey(alias)

        assertCode(CryptoVaultErrorCode.KEY_ALREADY_EXISTS) { vault.generateKey(alias) }
        assertCode(CryptoVaultErrorCode.KEY_NOT_FOUND) { vault.sign("crypto_vault_missing", data) }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.generateKey(alias("ecdsa_empty_challenge"), ECKeyOptions(attestationChallenge = ByteArray(0)))
        }
        val aes = alias("ecdsa_aes")
        CryptoVaultAESAndroidKeyStore.create().generateKey(aes)
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) { vault.sign(aes, data) }
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) { vault.getPublicKey(aes) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) {
                CryptoVaultECDHAndroidKeyStore.create().getPublicKey(alias)
            }
        }
    }

    @Test
    fun ecdsa_key_info_and_attestation() {
        val vault = CryptoVaultECDSAAndroidKeyStore.create()
        val alias = alias("ecdsa_info")
        vault.generateKey(alias, ECKeyOptions(attestationChallenge = "challenge-from-server".toByteArray()))

        val level = vault.getKeyInfo(alias).protectionLevel
        assertNotEquals(KeyProtectionLevel.UNKNOWN, level)
        assertTrue(CryptoVaultCertificateManager.create().getCertificateChain(alias).isNotEmpty())
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.S)
    fun ecdh_keystore_key_agrees_with_a_software_key() {
        val vault = CryptoVaultECDHAndroidKeyStore.create()
        val software = CryptoVaultECDH.create()
        val alias = alias("ecdh")
        val publicKey = vault.generateKey(alias)
        val peer = software.generateKey()

        assertArrayEquals(publicKey, vault.getPublicKey(alias))
        val deviceKey = vault.deriveAESKey(alias, peer.publicKeyBytes, aad)
        val peerKey = software.deriveAESKey(peer, publicKey, aad)
        assertEquals(32, deviceKey.size)
        assertArrayEquals(peerKey, deviceKey)
        assertNotEquals(KeyProtectionLevel.UNKNOWN, vault.getKeyInfo(alias).protectionLevel)

        assertCode(CryptoVaultErrorCode.KEY_ALREADY_EXISTS) { vault.generateKey(alias) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) {
            vault.deriveAESKey(alias, ByteArray(91), aad)
        }
        // A key for agreement cannot sign, and a key for signing cannot agree.
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) {
            CryptoVaultECDSAAndroidKeyStore.create().sign(alias, data)
        }
        val signingAlias = alias("ecdh_signing")
        CryptoVaultECDSAAndroidKeyStore.create().generateKey(signingAlias)
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) {
            vault.deriveAESKey(signingAlias, peer.publicKeyBytes, aad)
        }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.TIRAMISU)
    fun ed25519_keystore_keys_work_with_the_software_vault() {
        val vault = CryptoVaultED25519AndroidKeyStore.create()
        val alias = alias("ed25519")
        val publicKey = vault.generateKey(alias)

        assertEquals(32, publicKey.size)
        assertArrayEquals(publicKey, vault.getPublicKey(alias))
        val signature = vault.sign(alias, data)
        assertEquals(64, signature.size)
        assertTrue(vault.verify(alias, data, signature))
        assertTrue(CryptoVaultED25519.create().verify(publicKey, data, signature))
        assertFalse(vault.verify(alias, "other".toByteArray(), signature))
        assertFalse(vault.verify(alias, data, signature.tampered()))
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.TIRAMISU)
    fun ed25519_keystore_keys_are_never_replaced_and_are_for_signing_only() {
        val vault = CryptoVaultED25519AndroidKeyStore.create()
        val alias = alias("ed25519_one_purpose")
        vault.generateKey(alias)

        assertCode(CryptoVaultErrorCode.KEY_ALREADY_EXISTS) { vault.generateKey(alias) }
        assertCode(CryptoVaultErrorCode.KEY_NOT_FOUND) { vault.sign("crypto_vault_missing", data) }
        assertCode(CryptoVaultErrorCode.STRONG_BOX_NOT_SUPPORTED) {
            vault.generateKey(alias("ed25519_strong_box"), Ed25519KeyOptions(KeyProtection(strongBoxBacked = true)))
        }
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) {
            vault.generateKey(alias("ed25519_empty_challenge"), Ed25519KeyOptions(attestationChallenge = ByteArray(0)))
        }
        // An ECDSA key and an ECDH key are not Ed25519 keys.
        val ecdsa = alias("ed25519_ecdsa")
        CryptoVaultECDSAAndroidKeyStore.create().generateKey(ecdsa)
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) { vault.sign(ecdsa, data) }
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) {
            CryptoVaultECDSAAndroidKeyStore.create().sign(alias, data)
        }
        val ecdh = alias("ed25519_ecdh")
        CryptoVaultECDHAndroidKeyStore.create().generateKey(ecdh)
        assertCode(CryptoVaultErrorCode.KEY_TYPE_MISMATCH) { vault.getPublicKey(ecdh) }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.TIRAMISU)
    fun ed25519_keystore_signs_data_of_at_most_16_kib() {
        val vault = CryptoVaultED25519AndroidKeyStore.create()
        val alias = alias("ed25519_size")
        vault.generateKey(alias)

        val room = 16 * 1024
        assertTrue(vault.verify(alias, ByteArray(room), vault.sign(alias, ByteArray(room))))
        assertCode(CryptoVaultErrorCode.INVALID_ARGUMENT) { vault.sign(alias, ByteArray(room + 1)) }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.TIRAMISU)
    fun ed25519_key_info_and_attestation() {
        val vault = CryptoVaultED25519AndroidKeyStore.create()
        val alias = alias("ed25519_info")
        vault.generateKey(alias, Ed25519KeyOptions(attestationChallenge = "challenge-from-server".toByteArray()))

        assertNotEquals(KeyProtectionLevel.UNKNOWN, vault.getKeyInfo(alias).protectionLevel)
        assertTrue(CryptoVaultCertificateManager.create().getCertificateChain(alias).isNotEmpty())
    }

    @Test
    fun hpke_x_wing_round_trips_where_supported() {
        val vault = CryptoVaultHPKE.create()
        assumeTrue(vault.isSupported(HPKESuite.X_WING))
        val key = vault.generateKey(HPKESuite.X_WING)
        val payload = vault.encrypt(key.publicKeyBytes, data, data, HPKESuite.X_WING)

        assertEquals(1216, key.publicKeyBytes.size)
        assertEquals(1120 + data.size + 16, payload.size)
        assertArrayEquals(data, vault.decrypt(key, payload, data, HPKESuite.X_WING))
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) {
            vault.decrypt(key, payload.tampered(), data, HPKESuite.X_WING)
        }
    }

    @Test
    fun certificates_are_returned_as_bytes() {
        val certificates = CryptoVaultCertificateManager.create()
        val alias = alias("cert")
        CryptoVaultECDSAAndroidKeyStore.create().generateKey(alias)

        val certificate = certificates.getCertificate(alias)
        assertArrayEquals(certificate, certificates.getCertificateChain(alias).first())
        assertEquals(alias, certificates.getCertificateAlias(certificate))
        assertCode(CryptoVaultErrorCode.KEY_NOT_FOUND) { certificates.getCertificate("crypto_vault_missing") }
    }

    @Test
    fun strong_box_keys_work_or_report_that_they_are_unsupported() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("strongbox")
        val supported = keys.isStrongBoxSupported(InstrumentationRegistry.getInstrumentation().targetContext)
        if (supported) {
            vault.generateKey(alias, AESKeyOptions(protection = KeyProtection(strongBoxBacked = true)))
            val payload = vault.encrypt(alias, data, aad)
            assertArrayEquals(data, vault.decrypt(alias, payload, aad))
        } else {
            assertCode(CryptoVaultErrorCode.STRONG_BOX_NOT_SUPPORTED) {
                vault.generateKey(alias, AESKeyOptions(protection = KeyProtection(strongBoxBacked = true)))
            }
        }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.TIRAMISU)
    fun x25519_keystore_keys_agree_with_the_software_vault() {
        val vault = CryptoVaultX25519AndroidKeyStore.create()
        val software = CryptoVaultX25519.create()
        val alias = alias("x25519")
        val publicKey =
            try {
                vault.generateKey(alias)
            } catch (e: CryptoVaultException) {
                assumeTrue(
                    "This device cannot make X25519 keys in Keystore",
                    e.code != CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                )
                throw e
            }
        val peer = software.generateKey()

        assertEquals(32, publicKey.size)
        assertArrayEquals(publicKey, vault.getPublicKey(alias))
        assertArrayEquals(
            software.deriveAESKey(peer.privateKeyBytes, publicKey, aad),
            vault.deriveAESKey(alias, peer.publicKeyBytes, aad),
        )
        assertNotEquals(KeyProtectionLevel.UNKNOWN, vault.getKeyInfo(alias).protectionLevel)
        assertCode(CryptoVaultErrorCode.KEY_ALREADY_EXISTS) { vault.generateKey(alias) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.deriveAESKey(alias, ByteArray(31), aad) }
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { vault.deriveAESKey(alias, ByteArray(32), aad) }
        assertCode(CryptoVaultErrorCode.STRONG_BOX_NOT_SUPPORTED) {
            vault.generateKey(alias("x25519_strong_box"), X25519KeyOptions(KeyProtection(strongBoxBacked = true)))
        }
    }

    @Test
    fun a_deleted_aes_key_is_gone() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("aes_delete")
        vault.generateKey(alias)
        assertTrue(vault.isKeyExist(alias))
        assertTrue(vault.encrypt(alias, data, aad).isNotEmpty())
        vault.deleteKey(alias)
        assertFalse(vault.isKeyExist(alias))
    }

    @Test
    fun a_short_lived_ecdsa_key_signs_and_is_then_gone() {
        val vault = CryptoVaultECDSAAndroidKeyStore.create()
        val alias = alias("ecdsa_short_lived")
        val publicKey = vault.generateKey(alias)
        val signature = vault.sign(alias, data)
        assertTrue(CryptoVaultECDSA.create().verify(publicKey, data, signature))
        vault.deleteKey(alias)
        assertFalse(vault.isKeyExist(alias))
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.S)
    fun two_parties_agree_in_either_role() {
        val vault = CryptoVaultECDHAndroidKeyStore.create()
        val software = CryptoVaultECDH.create()
        val peer = software.generateKey()
        val alias = alias("ecdh_either_role")
        val publicKey = vault.generateKey(alias)
        assertArrayEquals(
            software.deriveAESKey(peer, publicKey, aad),
            vault.deriveAESKey(alias, peer.publicKeyBytes, aad),
        )
        vault.deleteKey(alias)
        assertFalse(vault.isKeyExist(alias))
    }
}
