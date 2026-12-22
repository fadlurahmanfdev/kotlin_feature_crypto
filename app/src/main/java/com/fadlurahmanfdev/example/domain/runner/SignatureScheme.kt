package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdsa.CryptoVaultECDSA
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519
import com.fadlurahmanfdev.crypto_vault.api.unknown.rsa.CryptoVaultRSAPSS
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair

/** One signature scheme, as the best-practice signing example needs it. The flow is the same for every scheme. */
class SignatureScheme(
    val title: String,
    val signatureBytes: Int,
    val generateKey: () -> CryptoVaultKeyPair,
    val sign: (privateKey: ByteArray, message: ByteArray) -> ByteArray,
    val verify: (publicKey: ByteArray, message: ByteArray, signature: ByteArray) -> Boolean,
) {
    companion object {
        /** Ed25519: 64-byte signature. */
        fun ed25519(vault: CryptoVaultED25519 = CryptoVaultED25519.create()) = SignatureScheme(
            title = "Ed25519",
            signatureBytes = 64,
            generateKey = vault::generateKey,
            sign = vault::sign,
            verify = vault::verify,
        )

        /** ECDSA P-256: 64-byte raw `r | s` signature. */
        fun ecdsa(vault: CryptoVaultECDSA = CryptoVaultECDSA.create()) = SignatureScheme(
            title = "ECDSA P-256",
            signatureBytes = 64,
            generateKey = vault::generateKey,
            sign = vault::sign,
            verify = vault::verify,
        )

        /** RSA-PSS with a 3072-bit key: 384-byte signature. */
        fun rsaPss(vault: CryptoVaultRSAPSS = CryptoVaultRSAPSS.create()) = SignatureScheme(
            title = "RSA-PSS",
            signatureBytes = 384,
            generateKey = { vault.generateKey() },
            sign = vault::sign,
            verify = vault::verify,
        )
    }
}
