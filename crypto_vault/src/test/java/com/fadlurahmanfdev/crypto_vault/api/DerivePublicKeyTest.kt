package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.EcTestVectors.assertCode
import com.fadlurahmanfdev.crypto_vault.EcTestVectors.hex
import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdh.CryptoVaultP256
import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdsa.CryptoVaultECDSA
import com.fadlurahmanfdev.crypto_vault.api.unknown.rsa.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.api.unknown.rsa.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import org.junit.Assert.assertArrayEquals
import org.junit.Test

/** A key that an app kept as private bytes only must give back the public key that `generateKey` made. */
class DerivePublicKeyTest {
    @Test
    fun p256_public_key_comes_back_for_many_keys() {
        val ecdh = CryptoVaultP256.create()
        val ecdsa = CryptoVaultECDSA.create()
        repeat(P256_KEYS) {
            val pair = ecdh.generateKey()
            assertArrayEquals(pair.publicKeyBytes, ecdh.derivePublicKey(pair.privateKeyBytes))
            val signing = ecdsa.generateKey()
            assertArrayEquals(signing.publicKeyBytes, ecdsa.derivePublicKey(signing.privateKeyBytes))
        }
    }

    @Test
    fun p256_rejects_a_key_that_is_not_p256() {
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { CryptoVaultP256.create().derivePublicKey(ByteArray(32)) }
    }

    @Test
    fun ed25519_matches_rfc_8032_test_1() {
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        assertArrayEquals(publicKey, CryptoVaultED25519.create().derivePublicKey(seed))
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { CryptoVaultED25519.create().derivePublicKey(ByteArray(31)) }
    }

    @Test
    fun rsa_public_key_comes_back() {
        val pair = CryptoVaultRSAOAEP.create().generateKey(2048)
        assertArrayEquals(pair.publicKeyBytes, CryptoVaultRSAOAEP.create().derivePublicKey(pair.privateKeyBytes))
        assertArrayEquals(pair.publicKeyBytes, CryptoVaultRSAPSS.create().derivePublicKey(pair.privateKeyBytes))
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { CryptoVaultRSAPSS.create().derivePublicKey(ByteArray(8)) }
    }

    @Test
    fun hpke_public_key_comes_back_and_opens_a_message() {
        val hpke = CryptoVaultHPKE.create()
        val pair = hpke.generateKey()
        val derived = hpke.derivePublicKey(pair.privateKeyBytes)
        assertArrayEquals(pair.publicKeyBytes, derived)
        val info = "crypto_vault/test/v1".toByteArray()
        val plain = "hello".toByteArray()
        val sealed = hpke.encrypt(derived, plain, info)
        assertArrayEquals(plain, hpke.decrypt(pair.copy(publicKeyBytes = derived), sealed, info))
        assertCode(CryptoVaultErrorCode.INVALID_KEY) { hpke.derivePublicKey(ByteArray(31)) }
    }

    @Test
    fun hpke_x_wing_keeps_its_public_key_with_the_seed() {
        assertCode(CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED) {
            CryptoVaultHPKE.create().derivePublicKey(ByteArray(32), HPKESuite.X_WING)
        }
    }

    private companion object {
        const val P256_KEYS = 20
    }
}
