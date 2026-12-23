package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDH
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.example.domain.contract.P256Point

/**
 * What the key-agreement best-practice flow needs from one curve. The flow is the same on both curves: only the
 * key calls and the canonical form of a public key in the HKDF `info` change.
 */
class AgreementCurve(
    val name: String,
    /** Says in the result which form of the public keys goes into `info`. */
    val publicKeyInInfo: String,
    val generateKey: () -> CryptoVaultKeyPair,
    val deriveAESKey: (local: CryptoVaultKeyPair, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray) -> ByteArray,
    /** The one form of a public key that both sides put into `info`. */
    val canonicalPublicKey: (ByteArray) -> ByteArray,
) {
    companion object {
        fun p256(vault: CryptoVaultECDH = CryptoVaultECDH.create()) = AgreementCurve(
            name = "P-256",
            publicKeyInInfo = "65-byte uncompressed points, sender first",
            generateKey = vault::generateKey,
            deriveAESKey = { local, peer, info, salt -> vault.deriveAESKey(local, peer, info, salt) },
            canonicalPublicKey = P256Point::uncompressed,
        )

        fun x25519(vault: CryptoVaultX25519 = CryptoVaultX25519.create()) = AgreementCurve(
            name = "X25519",
            publicKeyInInfo = "32-byte raw keys, sender first",
            generateKey = vault::generateKey,
            deriveAESKey = { local, peer, info, salt -> vault.deriveAESKey(local.privateKeyBytes, peer, info, salt) },
            canonicalPublicKey = { it },
        )
    }
}
