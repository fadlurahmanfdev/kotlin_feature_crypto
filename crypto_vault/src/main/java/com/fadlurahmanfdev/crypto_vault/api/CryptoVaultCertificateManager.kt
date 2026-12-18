package com.fadlurahmanfdev.crypto_vault.api

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.internal.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.vaultCall
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory

/** Reads the certificates of Android Keystore key pairs. Certificates are DER bytes. */
class CryptoVaultCertificateManager private constructor() {
    companion object {
        fun create(): CryptoVaultCertificateManager = CryptoVaultCertificateManager()
    }

    fun getCertificate(keyStoreAlias: String): ByteArray =
        vaultCall("read the certificate") { AndroidKeyStore.certificate(keyStoreAlias).encoded }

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
