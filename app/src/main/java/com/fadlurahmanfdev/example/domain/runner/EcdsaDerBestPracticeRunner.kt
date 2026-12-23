package com.fadlurahmanfdev.example.domain.runner

import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSA
import com.fadlurahmanfdev.example.data.ExampleResult
import com.fadlurahmanfdev.example.data.ResultLine
import com.fadlurahmanfdev.example.domain.contract.EcdsaDerContract
import com.fadlurahmanfdev.example.domain.contract.ExampleLabels
import com.fadlurahmanfdev.example.domain.contract.SignedMessageContract
import java.security.KeyFactory
import java.security.SecureRandom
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
    /** What is signed, as in [SignedMessageContract]. A real server issues the message ID and checks it once. */
    private val message = SignedMessageContract.message(
        ExampleLabels.TRANSFER,
        "key-1",
        "account-42",
        ByteArray(16).also { SecureRandom().nextBytes(it) },
        System.currentTimeMillis(),
        "Transfer 10 to account 42".toByteArray(),
    )

    fun run(): ExampleResult = scenario("ECDSA DER best practice") {
        val key = ecdsa.generateKey()
        val raw = ecdsa.sign(key.privateKeyBytes, message)
        key.privateKeyBytes.fill(0)
        val der = EcdsaDerContract.toDer(raw)
        listOf(
            ResultLine("library signature", "raw r | s, ${raw.size} bytes"),
            ResultLine("sent on the wire", "DER, ${der.size} bytes (the size changes with r and s)"),
            ResultLine("Java verifier accepts the DER", javaVerify(key.publicKeyBytes, der).verdict()),
            ResultLine("Java verifier accepts the raw bytes", javaVerify(key.publicKeyBytes, raw).verdict()),
            ResultLine("DER back to raw, library verifies", libraryVerifies(key.publicKeyBytes, der).verdict()),
        )
    }

    private fun libraryVerifies(
        publicKey: ByteArray,
        der: ByteArray,
    ): Boolean = EcdsaDerContract.toRaw(der)?.let { ecdsa.verify(publicKey, message, it) } == true

    /** What the server does: `SHA256withECDSA` over the public key in X.509 form. It throws on a wrong format. */
    private fun javaVerify(
        publicKey: ByteArray,
        signature: ByteArray,
    ): Boolean = runCatching {
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicKey)))
            update(message)
            verify(signature)
        }
    }.getOrDefault(false)
}
