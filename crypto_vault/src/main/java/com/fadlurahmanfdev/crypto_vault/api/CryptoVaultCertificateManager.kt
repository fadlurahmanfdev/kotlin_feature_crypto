package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.domain.contracts.CertificateManager
import com.fadlurahmanfdev.crypto_vault.internal.DefaultCertificateManager
import java.security.cert.Certificate

/**
 * Helper for reading certificates stored with Android Keystore entries.
 *
 * Use [create] for the default implementation.
 */
class CryptoVaultCertificateManager internal constructor(
    private val certificateManager: CertificateManager,
) {
    companion object {
        /**
         * Creates a [CryptoVaultCertificateManager] with the default implementation.
         */
        fun create(): CryptoVaultCertificateManager {
            return CryptoVaultCertificateManager(
                certificateManager = DefaultCertificateManager.create(),
            )
        }
    }

    /**
     * Finds the Keystore alias that holds [certificate].
     *
     * @param certificate Certificate previously stored in Android Keystore.
     * @return Alias string for that certificate, or `null` from the Keystore API when not found
     *         (Kotlin sees the platform return type as non-null; check for null carefully).
     */
    fun getCertificateAlias(certificate: Certificate): String =
        certificateManager.getCertificateAlias(certificate)

    /**
     * Loads the certificate for a Keystore alias.
     *
     * @param keyStoreAlias Alias of the Keystore entry that has a certificate.
     * @return The certificate for that alias.
     */
    fun getCertificate(keyStoreAlias: String): Certificate =
        certificateManager.getCertificate(keyStoreAlias)

    /**
     * Loads the certificate chain for a Keystore alias.
     *
     * @param keyStoreAlias Alias of the Keystore entry.
     * @return Certificate chain for that alias (may be empty depending on how the key was stored).
     */
    fun getCertificateChain(keyStoreAlias: String): Array<Certificate> =
        certificateManager.getCertificateChain(keyStoreAlias)
}
