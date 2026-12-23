package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec

/** Keys are slow to make, so the tests share these. */
object RsaTestKeys {
    val key2048: CryptoVaultKeyPair by lazy { generate(2048) }
    val otherKey2048: CryptoVaultKeyPair by lazy { generate(2048) }
    val key3072: CryptoVaultKeyPair by lazy { CryptoVaultRSAOAEP.create().generateKey() }

    fun generate(bits: Int): CryptoVaultKeyPair {
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
        return CryptoVaultKeyPair(pair.private.encoded, pair.public.encoded)
    }

    private val exponent = BigInteger.valueOf(65537)

    /** The same modulus with the exponent 3. */
    fun withExponent3(publicKeyBytes: ByteArray): ByteArray {
        val factory = KeyFactory.getInstance("RSA")
        val key = factory.generatePublic(X509EncodedKeySpec(publicKeyBytes)) as RSAPublicKey
        return factory.generatePublic(RSAPublicKeySpec(key.modulus, BigInteger.valueOf(3))).encoded
    }

    /** A public key with a modulus of 4201 bits, which is more than the library accepts. */
    fun tooBigPublicKey(): ByteArray {
        val modulus = BigInteger.ONE.shiftLeft(4200).add(BigInteger.ONE)
        return KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(modulus, exponent)).encoded
    }

    fun ByteArray.withByteChanged(index: Int): ByteArray = copyOf().also { it[index] = (it[index] + 1).toByte() }
}
