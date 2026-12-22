package com.fadlurahmanfdev.example.domain.contract

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.api.unknown.rsa.CryptoVaultRSAOAEP
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException

/**
 * How this app sends data to an RSA public key. The `/cryptography` RSA rules, as one example.
 *
 * ```text
 * payload = | version | key ID length | key ID | wrapped key (modulus length) | AES payload |
 * ```
 *
 * RSA does not encrypt the data. A fresh 32-byte AES key is made for every message, the data is encrypted with it
 * (`aad` from [AeadContract]), and only that key is wrapped with RSA-OAEP. Crypto Vault does each step. The layout
 * above is this app's contract.
 */
object RsaKeyTransportContract {
    private const val DATA_KEY_BYTES = 32
    private const val NONCE_AND_TAG_BYTES = 12 + 16

    /** Wraps a new data key for [publicKey] and encrypts [plainText] with it. */
    fun seal(
        oaep: CryptoVaultRSAOAEP,
        aes: CryptoVaultAES,
        publicKey: ByteArray,
        keyId: String,
        label: String,
        recordId: String,
        plainText: ByteArray,
    ): ByteArray {
        val dataKey = aes.generateKey()
        try {
            val wrapped = oaep.wrapKey(publicKey, dataKey)
            val aesPayload = aes.encrypt(dataKey, plainText, AeadContract.aad(label, keyId, recordId))
            return PayloadHeader.write(keyId) + wrapped + aesPayload
        } finally {
            dataKey.fill(0)
        }
    }

    /**
     * Opens a payload. [unwrap] is the unwrap call of the recipient's key, and [modulusBytes] is the size of that
     * key's modulus. Returns null for every failure, including an unwrapped key that is not 32 bytes.
     */
    fun open(
        aes: CryptoVaultAES,
        unwrap: (ByteArray) -> ByteArray,
        modulusBytes: Int,
        keyId: String,
        label: String,
        recordId: String,
        payload: ByteArray,
    ): ByteArray? {
        val parsed = PayloadHeader.read(payload)
        if (parsed == null || parsed.keyId != keyId || parsed.body.size < modulusBytes + NONCE_AND_TAG_BYTES) {
            return null
        }
        var dataKey: ByteArray? = null
        return try {
            dataKey = unwrap(parsed.body.copyOfRange(0, modulusBytes))
            if (dataKey.size != DATA_KEY_BYTES) return null
            aes.decrypt(
                dataKey,
                parsed.body.copyOfRange(modulusBytes, parsed.body.size),
                AeadContract.aad(label, keyId, recordId),
            )
        } catch (_: CryptoVaultException) {
            null
        } finally {
            dataKey?.fill(0)
        }
    }
}
