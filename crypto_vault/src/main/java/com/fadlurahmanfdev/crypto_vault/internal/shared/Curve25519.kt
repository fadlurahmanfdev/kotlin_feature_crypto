package com.fadlurahmanfdev.crypto_vault.internal.shared

import android.os.Build
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.google.crypto.tink.subtle.X25519
import java.security.InvalidKeyException
import java.security.MessageDigest

/** Converts Curve25519 public keys between their 32 raw bytes and X.509 (RFC 8410). */
internal object Curve25519 {
    const val KEY_SIZE_BYTES = 32
    const val MIN_KEYSTORE_API = Build.VERSION_CODES.TIRAMISU

    /** Last arc of OID 1.3.101.112 (Ed25519) and 1.3.101.110 (X25519). */
    private const val ED25519_OID_LAST_ARC = 0x70
    private const val X25519_OID_LAST_ARC = 0x6e

    private val ED25519_PREFIX = prefix(ED25519_OID_LAST_ARC)
    private val X25519_PREFIX = prefix(X25519_OID_LAST_ARC)

    /**
     * SEQUENCE { SEQUENCE { OID 1.3.101.x } BIT STRING (32 bytes) }
     *
     * The bytes are the fixed DER header from RFC 8410, so they are listed as they appear in the spec.
     */
    @Suppress("MagicNumber")
    private fun prefix(oid: Int): ByteArray =
        intArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, oid, 0x03, 0x21, 0x00)
            .map { it.toByte() }.toByteArray()

    fun isEd25519(encoded: ByteArray): Boolean = hasPrefix(encoded, ED25519_PREFIX)

    fun isX25519(encoded: ByteArray): Boolean = hasPrefix(encoded, X25519_PREFIX)

    private fun hasPrefix(
        encoded: ByteArray,
        prefix: ByteArray,
    ): Boolean = encoded.size == prefix.size + KEY_SIZE_BYTES && prefix.indices.all { encoded[it] == prefix[it] }

    fun rawPublicKey(encoded: ByteArray): ByteArray = encoded.copyOfRange(encoded.size - KEY_SIZE_BYTES, encoded.size)

    fun x25519Encoded(raw: ByteArray): ByteArray {
        Keys.requireSize(raw, KEY_SIZE_BYTES, "X25519 public key")
        return X25519_PREFIX + raw
    }

    /**
     * RFC 9180, section 7.1.4: stop when the X25519 result is all zeros. A point of small order gives zeros
     * for every private key, so a throw-away key is enough to find it. The result is compared in constant
     * time and wiped.
     */
    fun isUnsafeX25519Point(point: ByteArray): Boolean {
        val probe = X25519.generatePrivateKey()
        var secret: ByteArray? = null
        return try {
            secret = X25519.computeSharedSecret(probe, point)
            MessageDigest.isEqual(secret, ByteArray(KEY_SIZE_BYTES))
        } catch (expectedBadPoint: InvalidKeyException) {
            true
        } finally {
            probe.fill(0)
            secret?.fill(0)
        }
    }

    fun requireKeystoreSupport(protection: KeyProtection = KeyProtection()) {
        if (Build.VERSION.SDK_INT < MIN_KEYSTORE_API) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                "Ed25519 and X25519 in Android Keystore require API $MIN_KEYSTORE_API",
            )
        }
        if (protection.strongBoxBacked) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.STRONG_BOX_NOT_SUPPORTED,
                "StrongBox does not support Ed25519 or X25519",
            )
        }
    }
}
