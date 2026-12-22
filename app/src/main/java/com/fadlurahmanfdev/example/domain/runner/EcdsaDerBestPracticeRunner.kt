package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.unknown.ecdsa.CryptoVaultECDSA
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.EcdsaDerContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * A server that reads DER signatures (Java `Signature`, OpenSSL, X.509, WebAuthn), the way your app can serve it.
 *
 * The library gives a raw 64-byte signature. The wire form is the app's contract, in [EcdsaDerContract]. Here the
 * "server" is plain `java.security`, which knows nothing about Crypto Vault.
 */
class EcdsaDerBestPracticeRunner(
    private val ecdsa: CryptoVaultECDSA = CryptoVaultECDSA.create(),
) {
    private val content = "Transfer 10 to account 42".toByteArray()

    /** Signs, sends DER, checks it as a plain Java verifier, and shows which other forms are refused. */
    fun run(): ExampleResult = scenario("ECDSA DER best practice") {
        val key = ecdsa.generateKey()
        try {
            val message = SignedMessageContract.message(
                ExampleLabels.TRANSFER, "key-1", "account-42", ByteArray(CHALLENGE_BYTES) { it.toByte() }, 0L, content,
            )
            val raw = ecdsa.sign(key.privateKeyBytes, message)
            val der = EcdsaDerContract.toDer(raw)
            listOf(
                ResultLine("library signature", "raw r | s, ${raw.size} bytes"),
                ResultLine("sent on the wire", "DER, ${der.size} bytes (the size changes with r and s)"),
                ResultLine("Java verifier accepts the DER", javaVerify(key.publicKeyBytes, message, der).verdict()),
                ResultLine("Java verifier accepts the raw bytes", javaVerify(key.publicKeyBytes, message, raw).verdict()),
                ResultLine("DER back to raw, library verifies", libraryVerifies(key.publicKeyBytes, message, der).verdict()),
                ResultLine("DER with a length in long form", EcdsaDerContract.toRaw(longForm(der)).accepted()),
                ResultLine("DER with an extra leading zero", EcdsaDerContract.toRaw(extraZero(der)).accepted()),
                ResultLine("DER with a byte after it", EcdsaDerContract.toRaw(der + byteArrayOf(0)).accepted()),
                ResultLine("DER cut short", EcdsaDerContract.toRaw(der.copyOf(der.size - 1)).accepted()),
            )
        } finally {
            key.privateKeyBytes.fill(0)
        }
    }

    private fun libraryVerifies(
        publicKey: ByteArray,
        message: ByteArray,
        der: ByteArray,
    ): Boolean = EcdsaDerContract.toRaw(der)?.let { ecdsa.verify(publicKey, message, it) } == true

    /** What the server does: `SHA256withECDSA` over the public key in X.509 form. */
    private fun javaVerify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean = try {
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKey)))
            update(message)
            verify(signature)
        }
    } catch (_: java.security.GeneralSecurityException) {
        false
    }

    private fun ByteArray?.accepted() = (this != null).verdict()

    /** The same sequence with its length written in the long form (`0x81 length`). */
    private fun longForm(der: ByteArray) = byteArrayOf(der[0], 0x81.toByte(), der[1]) + der.copyOfRange(2, der.size)

    /** The same sequence with a 0x00 in front of r, which DER does not allow unless the top bit is set. */
    private fun extraZero(der: ByteArray): ByteArray {
        val rLength = der[3].toInt()
        val padded = byteArrayOf(0x02, (rLength + 1).toByte(), 0) + der.copyOfRange(4, 4 + rLength)
        val rest = der.copyOfRange(4 + rLength, der.size)
        return byteArrayOf(der[0], (padded.size + rest.size).toByte()) + padded + rest
    }

    private companion object {
        const val CHALLENGE_BYTES = 16
    }
}
