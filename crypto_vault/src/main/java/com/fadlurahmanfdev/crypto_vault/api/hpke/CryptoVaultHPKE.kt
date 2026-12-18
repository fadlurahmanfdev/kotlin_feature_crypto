package com.fadlurahmanfdev.crypto_vault.api.hpke

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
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
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import java.security.GeneralSecurityException

/**
 * Hybrid Public Key Encryption (HPKE, RFC 9180) in base mode: encrypt to a public key, so that only the
 * holder of the private key can decrypt. A new ephemeral key is created inside every [encrypt] call.
 *
 * HPKE does not prove who sent a message. Sign it, for example with Ed25519, if the recipient must know.
 *
 * Keys are raw bytes held by the caller. Android Keystore keys cannot be used here.
 *
 * | Suite | Public key | Private key | Added to the plain text |
 * |---|---|---|---|
 * | [HPKESuite.X25519] | 32 bytes | 32 bytes | 48 bytes |
 * | [HPKESuite.X_WING] | 1216 bytes | 32 bytes | 1136 bytes |
 *
 * Methods that take a suite throw `ALGORITHM_NOT_SUPPORTED` when the device cannot run it.
 */
class CryptoVaultHPKE private constructor() {
    companion object {
        fun create(): CryptoVaultHPKE = CryptoVaultHPKE()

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
                val privateKey = newPrivateKey(HPKESuite.X_WING)
                handle(privateKey.publicKey)
                    .getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
                    .encrypt(ByteArray(1), ByteArray(1))
                true
            } catch (expectedUnsupported: GeneralSecurityException) {
                false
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

        private fun handle(key: Key): KeysetHandle =
            KeysetHandle.newBuilder()
                .addEntry(KeysetHandle.importKey(key).withRandomId().makePrimary())
                .build()
    }

    fun isSupported(suite: HPKESuite): Boolean =
        when (suite) {
            HPKESuite.X25519 -> true
            HPKESuite.X_WING -> xWingSupported
        }

    fun generateKey(suite: HPKESuite): CryptoVaultKeyPair =
        vaultCall("generate an HPKE key pair") {
            prepare(suite)
            val privateKey = newPrivateKey(suite)
            CryptoVaultKeyPair(
                privateKeyBytes = privateKey.privateKeyBytes.toByteArray(InsecureSecretKeyAccess.get()),
                publicKeyBytes = privateKey.publicKey.publicKeyBytes.toByteArray(),
            )
        }

    /**
     * Returns the encapsulated key followed by the cipher text and tag.
     *
     * @param infoBytes required and not empty. Context that your app chooses to say what the message is
     *   for, such as `"com.example.chat/v1/message"`. It is not secret, but [decrypt] needs the same bytes.
     */
    fun encrypt(
        recipientPublicKeyBytes: ByteArray,
        plainTextBytes: ByteArray,
        infoBytes: ByteArray,
        suite: HPKESuite,
    ): ByteArray =
        vaultCall("encrypt with HPKE") {
            requireInfo(infoBytes)
            prepare(suite)
            rejectingKey {
                handle(publicKey(recipientPublicKeyBytes, suite))
                    .getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
                    .encrypt(plainTextBytes, infoBytes)
            }
        }

    /**
     * Opens a payload from [encrypt]. Throws `INTEGRITY_CHECK_FAILED` when the payload was changed, or
     * the key, suite or [infoBytes] differ.
     */
    fun decrypt(
        recipientKeyPair: CryptoVaultKeyPair,
        encryptedBytes: ByteArray,
        infoBytes: ByteArray,
        suite: HPKESuite,
    ): ByteArray =
        vaultCall("decrypt with HPKE") {
            requireInfo(infoBytes)
            prepare(suite)
            val decrypter =
                rejectingKey {
                    val privateKey =
                        HpkePrivateKey.create(
                            publicKey(recipientKeyPair.publicKeyBytes, suite),
                            SecretBytes.copyFrom(recipientKeyPair.privateKeyBytes, InsecureSecretKeyAccess.get()),
                        )
                    handle(privateKey).getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
                }
            try {
                decrypter.decrypt(encryptedBytes, infoBytes)
            } catch (e: GeneralSecurityException) {
                throw CryptoVaultException(
                    CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED,
                    "Failed to decrypt with HPKE",
                    e,
                )
            }
        }

    private fun publicKey(
        bytes: ByteArray,
        suite: HPKESuite,
    ): HpkePublicKey = HpkePublicKey.create(parameters(suite), Bytes.copyFrom(bytes), null)

    private fun prepare(suite: HPKESuite) {
        register
        if (!isSupported(suite)) {
            throw CryptoVaultException(
                CryptoVaultErrorCode.ALGORITHM_NOT_SUPPORTED,
                "HPKE with $suite is not supported on this device",
            )
        }
    }

    private fun requireInfo(infoBytes: ByteArray) {
        if (infoBytes.isEmpty()) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_ARGUMENT, "infoBytes must not be empty")
        }
    }

    private fun <T> rejectingKey(block: () -> T): T =
        try {
            block()
        } catch (e: GeneralSecurityException) {
            throw CryptoVaultException(CryptoVaultErrorCode.INVALID_KEY, "Not a valid HPKE key: ${e.message}", e)
        }
}
