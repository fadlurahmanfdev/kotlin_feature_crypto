package com.fadlurahmanfdev.crypto_vault.internal.rsa

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.Keys
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.RSAKey
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPublicKeySpec

/** Making and checking RSA keys. Every key that comes in from outside passes through here. */
internal object RsaKeys {
    const val ALGORITHM = "RSA"
    const val DEFAULT_KEY_SIZE = 3072
    private const val MIN_KEY_SIZE = 2048
    private const val MAX_KEY_SIZE = 4096
    private const val BITS_PER_BYTE = 8
    private const val PUBLIC_EXPONENT_VALUE = 65537L
    private val PUBLIC_EXPONENT: BigInteger = BigInteger.valueOf(PUBLIC_EXPONENT_VALUE)

    /** The sizes that a key can be made with. */
    val KEY_SIZES = setOf(MIN_KEY_SIZE, DEFAULT_KEY_SIZE, MAX_KEY_SIZE)

    fun requireKeySize(keySize: Int) {
        if (keySize !in KEY_SIZES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_KEY_SIZE,
                "RSA key size must be one of $KEY_SIZES, but was $keySize",
            )
        }
    }

    fun generate(keySize: Int): CryptoVaultKeyPair {
        requireKeySize(keySize)
        val generator = KeyPairGenerator.getInstance(ALGORITHM)
        generator.initialize(keySize)
        val pair = generator.generateKeyPair()
        return CryptoVaultKeyPair(pair.private.encoded, pair.public.encoded)
    }

    /** An X.509 key of 2048 to 4096 bits with the exponent 65537. Anything else is `INVALID_KEY`. */
    fun decodePublicKey(bytes: ByteArray): RSAPublicKey {
        val key = Keys.publicKey(ALGORITHM, bytes) as? RSAPublicKey ?: throw invalid("public key is not an RSA key")
        requireSize(key)
        if (key.publicExponent != PUBLIC_EXPONENT) {
            throw invalid("public exponent must be $PUBLIC_EXPONENT")
        }
        return key
    }

    /** A PKCS#8 key of 2048 to 4096 bits. Anything else is `INVALID_KEY`. */
    fun decodePrivateKey(bytes: ByteArray): RSAPrivateKey {
        val key = Keys.privateKey(ALGORITHM, bytes) as? RSAPrivateKey ?: throw invalid("private key is not an RSA key")
        requireSize(key)
        if (key is RSAPrivateCrtKey && key.publicExponent != PUBLIC_EXPONENT) {
            throw invalid("public exponent must be $PUBLIC_EXPONENT")
        }
        return key
    }

    /** The X.509 public key of a PKCS#8 private key. Only a key with CRT values holds the public exponent. */
    fun derivePublicKey(privateKeyBytes: ByteArray): ByteArray {
        val key =
            decodePrivateKey(
                privateKeyBytes,
            ) as? RSAPrivateCrtKey ?: throw invalid("private key has no public exponent")
        return KeyFactory.getInstance(
            ALGORITHM,
        ).generatePublic(RSAPublicKeySpec(key.modulus, key.publicExponent)).encoded
    }

    /** The size of the modulus in bytes. A wrapped key and an RSA signature have exactly this size. */
    fun modulusBytes(key: RSAKey): Int = (key.modulus.bitLength() + BITS_PER_BYTE - 1) / BITS_PER_BYTE

    private fun requireSize(key: RSAKey) {
        val bits = key.modulus.bitLength()
        if (bits !in MIN_KEY_SIZE..MAX_KEY_SIZE) {
            throw invalid("key size must be $MIN_KEY_SIZE to $MAX_KEY_SIZE bits, but was $bits")
        }
    }

    private fun invalid(reason: String) =
        CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid RSA key: $reason")
}
