package com.fadlurahmanfdev.crypto_vault

import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDHAndroidKeyStore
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
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.UserAuthenticationType
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What can be checked without a finger on the sensor. The keys for every use need a device with an enrolled
 * strong biometric, so those tests are skipped where there is none.
 */
@RunWith(AndroidJUnit4::class)
class UserAuthenticationTest {
    private val data = "Passw0rd!".toByteArray()
    private val aad = "com.example/v1/test".toByteArray()
    private val keys = CryptoVaultKeyStoreManager.create()
    private val aliases = mutableListOf<String>()
    private val perUse =
        KeyProtection(
            userAuthenticationValiditySeconds = 0,
            userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
        )

    private fun alias(name: String) =
        "crypto_vault_auth_$name".also {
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

    /** Skips the test when the device cannot make a key for every use, for example with no biometric. */
    private fun <T> generatePerUse(generate: () -> T): T =
        try {
            generate()
        } catch (e: CryptoVaultException) {
            assumeTrue("No enrolled strong biometric: ${e.message}", e.code != CryptoVaultErrorCode.UNKNOWN)
            throw e
        }

    @Test
    fun init_and_finish_use_the_same_formats_as_the_direct_calls() {
        val aes = CryptoVaultAESAndroidKeyStore.create()
        val aesAlias = alias("aes_plain")
        aes.generateKey(aesAlias)
        val payload = aes.initEncrypt(aesAlias, data, aad).finish()
        assertArrayEquals(data, aes.decrypt(aesAlias, payload, aad))
        assertArrayEquals(data, aes.initDecrypt(aesAlias, aes.encrypt(aesAlias, data, aad), aad).finish())
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.initDecrypt(aesAlias, payload).finish() }
        assertCode(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED) { aes.initDecrypt(aesAlias, ByteArray(3)) }

        val ecdsa = CryptoVaultECDSAAndroidKeyStore.create()
        val ecAlias = alias("ecdsa_plain")
        val ecPublicKey = ecdsa.generateKey(ecAlias)
        val ecSignature = ecdsa.initSign(ecAlias, data).finish()
        assertTrue(CryptoVaultECDSA.create().verify(ecPublicKey, data, ecSignature))

        val pss = CryptoVaultRSAPSSAndroidKeyStore.create()
        val pssAlias = alias("pss_plain")
        val pssPublicKey = pss.generateKey(pssAlias, RSAKeyOptions(keySize = 2048, fallbackKeySize = null))
        assertTrue(CryptoVaultRSAPSS.create().verify(pssPublicKey, data, pss.initSign(pssAlias, data).finish()))
    }

    @Test
    fun aes_key_for_every_use_refuses_to_work_without_the_prompt() {
        val vault = CryptoVaultAESAndroidKeyStore.create()
        val alias = alias("aes_per_use")
        generatePerUse { vault.generateKey(alias, AESKeyOptions(perUse)) }

        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.initEncrypt(alias, data, aad).finish() }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.encrypt(alias, data, aad) }
        // A payload made by another key: the answer must be "authenticate", not a verdict on the data.
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.initDecrypt(alias, ByteArray(40)).finish() }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.decrypt(alias, ByteArray(40)) }
    }

    @Test
    fun signing_keys_for_every_use_refuse_to_work_without_the_prompt() {
        val ecdsa = CryptoVaultECDSAAndroidKeyStore.create()
        val ecAlias = alias("ecdsa_per_use")
        generatePerUse { ecdsa.generateKey(ecAlias, ECKeyOptions(perUse)) }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { ecdsa.initSign(ecAlias, data).finish() }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { ecdsa.sign(ecAlias, data) }

        val pss = CryptoVaultRSAPSSAndroidKeyStore.create()
        val pssAlias = alias("pss_per_use")
        pss.generateKey(pssAlias, RSAKeyOptions(keySize = 2048, fallbackKeySize = null, protection = perUse))
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { pss.initSign(pssAlias, data).finish() }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { pss.sign(pssAlias, data) }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.TIRAMISU)
    fun ed25519_key_for_every_use_refuses_to_work_without_the_prompt() {
        val vault = CryptoVaultED25519AndroidKeyStore.create()
        val software = CryptoVaultED25519.create()
        val plain = alias("ed25519_plain")
        val publicKey =
            try {
                vault.generateKey(plain)
            } catch (e: CryptoVaultException) {
                assumeTrue("No Ed25519 in Keystore", e.code != CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED)
                throw e
            }
        assertTrue(software.verify(publicKey, data, vault.initSign(plain, data).finish()))

        val alias = alias("ed25519_per_use")
        generatePerUse { vault.generateKey(alias, Ed25519KeyOptions(perUse)) }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.initSign(alias, data).finish() }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.VANILLA_ICE_CREAM)
    fun rsa_oaep_key_for_every_use_encrypts_but_does_not_decrypt_without_the_prompt() {
        val vault = CryptoVaultRSAOAEPAndroidKeyStore.create()
        val alias = alias("oaep_per_use")
        generatePerUse {
            vault.generateKey(
                alias,
                RSAKeyOptions(keySize = 2048, fallbackKeySize = null, protection = perUse),
            )
        }
        val encrypted = vault.encrypt(alias, data)

        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.initDecrypt(alias, encrypted).finish() }
        assertCode(CryptoVaultErrorCode.USER_NOT_AUTHENTICATED) { vault.decrypt(alias, encrypted) }
    }

    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.S)
    fun ecdh_refuses_a_key_for_every_use() {
        assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) {
            CryptoVaultECDHAndroidKeyStore.create().generateKey(alias("ecdh_per_use"), ECKeyOptions(perUse))
        }
    }
}
