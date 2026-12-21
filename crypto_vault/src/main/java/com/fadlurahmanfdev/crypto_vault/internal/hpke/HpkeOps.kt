package com.fadlurahmanfdev.crypto_vault.internal.hpke

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.Keys
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite
import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.Key
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.subtle.X25519
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.MessageDigest

/**
 * HPKE (RFC 9180) in base mode with HKDF-SHA256 and AES-256-GCM. Tink does the scheme. This object adds the
 * input checks, the one error for every failure to open a payload, and the X25519 point check that RFC 9180,
 * section 7.1.4, asks for.
 *
 * The payload is `enc | cipher text | tag`. Tink's `NO_PREFIX` variant gives exactly this, without a key id.
 */
internal object HpkeOps {
    /** One message this big is a sign that the data should be split or stored as a file first. */
    const val MAX_PLAIN_TEXT_BYTES = 16 * 1024 * 1024

    /** The AES-256-GCM tag at the end of every payload. */
    const val TAG_BYTES = 16

    private const val X25519_KEY_BYTES = 32
    private const val X_WING_PUBLIC_KEY_BYTES = 1216
    private const val X_WING_SEED_BYTES = 32
    private const val X_WING_ENCAPSULATED_KEY_BYTES = 1120
    private const val OPEN_FAILED = "Failed to decrypt with HPKE"

    private val register: Unit by lazy { HybridConfig.register() }

    /**
     * A real round trip, because support depends on the platform's crypto provider.
     *
     * Only a [GeneralSecurityException] (the provider has no X-Wing, or rejects it) means "not supported".
     * Any other exception is a real failure and is not hidden as `false`.
     */
    private val xWingSupported: Boolean by lazy {
        try {
            register
            encrypter(newPrivateKey(HPKESuite.X_WING).publicKey).encrypt(ByteArray(1), ByteArray(1))
            true
        } catch (expectedUnsupported: GeneralSecurityException) {
            false
        }
    }

    fun publicKeySize(suite: HPKESuite): Int =
        when (suite) {
            HPKESuite.X25519 -> X25519_KEY_BYTES
            HPKESuite.X_WING -> X_WING_PUBLIC_KEY_BYTES
        }

    fun privateKeySize(suite: HPKESuite): Int =
        when (suite) {
            HPKESuite.X25519 -> X25519_KEY_BYTES
            HPKESuite.X_WING -> X_WING_SEED_BYTES
        }

    /** The `enc` bytes at the start of every payload. */
    fun encapsulatedKeyBytes(suite: HPKESuite): Int =
        when (suite) {
            HPKESuite.X25519 -> X25519_KEY_BYTES
            HPKESuite.X_WING -> X_WING_ENCAPSULATED_KEY_BYTES
        }

    fun isSupported(suite: HPKESuite): Boolean =
        when (suite) {
            HPKESuite.X25519 -> true
            HPKESuite.X_WING -> xWingSupported
        }

    fun generateKey(suite: HPKESuite): CryptoVaultKeyPair {
        prepare(suite)
        val privateKey = newPrivateKey(suite)
        return CryptoVaultKeyPair(
            privateKeyBytes = privateKey.privateKeyBytes.toByteArray(InsecureSecretKeyAccess.get()),
            publicKeyBytes = privateKey.publicKey.publicKeyBytes.toByteArray(),
        )
    }

    fun derivePublicKey(
        privateKeyBytes: ByteArray,
        suite: HPKESuite,
    ): ByteArray {
        prepare(suite)
        Keys.requireSize(privateKeyBytes, privateKeySize(suite), "HPKE private key")
        return when (suite) {
            HPKESuite.X25519 -> X25519.publicFromPrivate(privateKeyBytes)
            HPKESuite.X_WING ->
                throw CryptoVaultException(
                    CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                    "The X-Wing public key cannot be derived from its seed here. Keep the public key.",
                )
        }
    }

    fun encrypt(
        recipientPublicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
        infoBytes: ByteArray,
        suite: HPKESuite,
    ): ByteArray {
        if (plainTextBytes.size > MAX_PLAIN_TEXT_BYTES) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.INVALID_ARGUMENT,
                "Data is ${plainTextBytes.size} bytes, but at most $MAX_PLAIN_TEXT_BYTES can be encrypted at once.",
            )
        }
        prepare(suite)
        Keys.requireSize(recipientPublicKeyBytes, publicKeySize(suite), "HPKE public key")
        if (suite == HPKESuite.X25519 && isUnsafeX25519Point(recipientPublicKeyBytes)) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "The HPKE public key is not safe to use")
        }
        return rejectingKey { encrypter(publicKey(recipientPublicKeyBytes, suite)).encrypt(plainTextBytes, infoBytes) }
    }

    fun decrypt(
        recipientKeyPair: CryptoVaultKeyPair,
        encryptedBytes: ByteArray,
        infoBytes: ByteArray,
        suite: HPKESuite,
    ): ByteArray {
        prepare(suite)
        Keys.requireSize(recipientKeyPair.privateKeyBytes, privateKeySize(suite), "HPKE private key")
        Keys.requireSize(recipientKeyPair.publicKeyBytes, publicKeySize(suite), "HPKE public key")
        val decrypter =
            rejectingKey {
                val privateKey =
                    HpkePrivateKey.create(
                        publicKey(recipientKeyPair.publicKeyBytes, suite),
                        SecretBytes.copyFrom(recipientKeyPair.privateKeyBytes, InsecureSecretKeyAccess.get()),
                    )
                handle(privateKey).getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
            }
        val encSize = encapsulatedKeyBytes(suite)
        val isWellFormed =
            encryptedBytes.size in (encSize + TAG_BYTES)..(encSize + MAX_PLAIN_TEXT_BYTES + TAG_BYTES) &&
                (suite != HPKESuite.X25519 || !isUnsafeX25519Point(encryptedBytes.copyOfRange(0, encSize)))
        if (!isWellFormed) throw openFailed(null)
        try {
            return decrypter.decrypt(encryptedBytes, infoBytes)
        } catch (e: GeneralSecurityException) {
            throw openFailed(e)
        }
    }

    /** Every failure to open a payload looks the same, so a caller cannot learn which check failed. */
    private fun openFailed(cause: Throwable?) =
        CryptoVaultException(CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED, OPEN_FAILED, cause)

    /**
     * RFC 9180, section 7.1.4: stop when the X25519 result is all zeros. A point of small order gives zeros
     * for every private key, so a throw-away key is enough to find it. The result is compared in constant
     * time and wiped.
     */
    private fun isUnsafeX25519Point(point: ByteArray): Boolean {
        val probe = X25519.generatePrivateKey()
        var secret: ByteArray? = null
        return try {
            secret = X25519.computeSharedSecret(probe, point)
            MessageDigest.isEqual(secret, ByteArray(X25519_KEY_BYTES))
        } catch (expectedBadPoint: InvalidKeyException) {
            true
        } finally {
            probe.fill(0)
            secret?.fill(0)
        }
    }

    private fun parameters(suite: HPKESuite): HpkeParameters =
        HpkeParameters.builder()
            .setKemId(
                when (suite) {
                    HPKESuite.X25519 -> HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256
                    HPKESuite.X_WING -> HpkeParameters.KemId.X_WING
                },
            )
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            // The plain RFC 9180 output, without Tink's key id prefix.
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .build()

    private fun newPrivateKey(suite: HPKESuite): HpkePrivateKey =
        KeysetHandle.generateNew(parameters(suite)).primary.key as HpkePrivateKey

    private fun publicKey(
        bytes: ByteArray,
        suite: HPKESuite,
    ): HpkePublicKey = HpkePublicKey.create(parameters(suite), Bytes.copyFrom(bytes), null)

    private fun handle(key: Key): KeysetHandle =
        KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(key).withRandomId().makePrimary())
            .build()

    private fun encrypter(key: HpkePublicKey): HybridEncrypt =
        handle(key).getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)

    private fun prepare(suite: HPKESuite) {
        register
        if (!isSupported(suite)) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                "HPKE with $suite is not supported on this device",
            )
        }
    }

    private fun <T> rejectingKey(block: () -> T): T =
        try {
            block()
        } catch (e: GeneralSecurityException) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid HPKE key: ${e.message}", e)
        }
}
