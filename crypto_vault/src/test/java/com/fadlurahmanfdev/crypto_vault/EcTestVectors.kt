package com.fadlurahmanfdev.crypto_vault

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultErrorCode
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec

/** Keys and values from the standards, and small helpers shared by the EC tests. */
object EcTestVectors {
    /** Header of an X.509 SubjectPublicKeyInfo for P-256, followed by `04 | x | y` (RFC 5480). */
    private const val SPKI_HEADER = "3059301306072a8648ce3d020106082a8648ce3d030107034200"

    /** The group order of P-256. */
    val ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    /** The field size of P-256. */
    val FIELD = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)

    private val p256: ECParameterSpec =
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)

    /** RFC 6979, appendix A.2.5: private key x and public key U. */
    val rfc6979 =
        keyPair(
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
        )

    /** RFC 5903, section 8.1: the initiator `i` and the responder `r`. */
    val rfc5903Initiator =
        keyPair(
            "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
            "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180",
            "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
        )
    val rfc5903Responder =
        keyPair(
            "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
            "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
            "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
        )

    /** RFC 5903, section 8.1: the shared secret `girx`. */
    const val RFC5903_SHARED_SECRET = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE"

    private fun keyPair(
        d: String,
        x: String,
        y: String,
    ): CryptoVaultKeyPair {
        val private = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(d, 16), p256))
        return CryptoVaultKeyPair(private.encoded, publicKey(x, y))
    }

    fun publicKey(
        x: String,
        y: String,
    ): ByteArray = hex(SPKI_HEADER + "04" + x + y)

    /** A public key with a point in any form, to test bad input. [point] is the bit string content. */
    fun publicKeyWithPoint(point: ByteArray): ByteArray = hex(SPKI_HEADER).copyOf(26) + point

    fun hex(text: String): ByteArray = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    fun ByteArray.tampered(): ByteArray = copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

    fun ByteArray.withByteFlipped(index: Int): ByteArray =
        copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }

    fun fixed32(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        val out = ByteArray(32)
        val length = minOf(32, bytes.size)
        bytes.copyInto(out, 32 - length, bytes.size - length, bytes.size)
        return out
    }

    /** A new P-256 key pair from the JCA, not from Crypto Vault. */
    fun jcaKeyPair() =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    /** A key pair on another curve, as PKCS#8 and X.509. */
    fun p384() =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()

    fun assertCode(
        code: CryptoVaultErrorCode,
        block: () -> Unit,
    ) {
        assertEquals(code, assertThrows(CryptoVaultException::class.java) { block() }.code)
    }
}
