package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory

/**
 * Reads the certificates of Android Keystore key pairs. Certificates are X.509 DER bytes.
 *
 * What this class does (flow): returns the certificate or the chain that Keystore holds for an alias. When a key
 * was made with an attestation challenge, the chain is the attestation chain.
 *
 * Your app decides (contract): who sends the challenge, how the chain is verified (trusted roots, key
 * properties, the challenge) and what policy follows from the result. This class does not verify anything.
 */
class CryptoVaultCertificateManager private constructor() {
    companion object {
        /** Creates a manager. */
        fun create(): CryptoVaultCertificateManager = CryptoVaultCertificateManager()
    }

    /** Returns the certificate of the key under [keyStoreAlias]. Throws `KEY_NOT_FOUND` when there is none. */
    fun getCertificate(keyStoreAlias: String): ByteArray =
        vaultCall("read the certificate") { AndroidKeyStore.certificate(keyStoreAlias).encoded }

    /**
     * Returns the certificate chain of the key under [keyStoreAlias], leaf first. Throws `KEY_NOT_FOUND` when
     * there is none.
     */
    fun getCertificateChain(keyStoreAlias: String): List<ByteArray> =
        vaultCall("read the certificate chain") {
            AndroidKeyStore.requireAlias(keyStoreAlias)
            val chain =
                AndroidKeyStore.load().getCertificateChain(keyStoreAlias)
                    ?: throw CryptoVaultException(
                        CryptoVaultErrorCode.KEY_NOT_FOUND,
                        "No certificate chain for alias \"$keyStoreAlias\"",
                    )
            chain.map { it.encoded }
        }

    /** Returns the alias that holds [certificateBytes], or `null` when there is none. */
    fun getCertificateAlias(certificateBytes: ByteArray): String? =
        vaultCall("find the certificate alias") {
            val certificate =
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(certificateBytes))
            AndroidKeyStore.load().getCertificateAlias(certificate)
        }
}
