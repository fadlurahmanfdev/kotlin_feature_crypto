package com.fadlurahmanfdev.crypto_vault.internal.shared

import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException

internal fun Signature.signBytes(
    key: PrivateKey,
    data: ByteArray,
): ByteArray {
    initSign(key)
    return signData(data)
}

/** Finishes a signature that `initSign` has started. */
internal fun Signature.signData(data: ByteArray): ByteArray {
    update(data)
    return sign()
}

/** A signature that is malformed or does not match is `false`, not an error. */
internal fun Signature.verifyBytes(
    key: PublicKey,
    data: ByteArray,
    signatureBytes: ByteArray,
): Boolean {
    initVerify(key)
    update(data)
    return try {
        verify(signatureBytes)
    } catch (expectedInvalidSignature: SignatureException) {
        false
    }
}
