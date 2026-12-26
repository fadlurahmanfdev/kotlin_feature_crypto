package com.fadlurahmanfdev.crypto_vault.api.encryption

import android.security.keystore.KeyProperties
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCipherOperation
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.internal.aes.AesAead
import com.fadlurahmanfdev.crypto_vault.internal.aes.AesCipher
import com.fadlurahmanfdev.crypto_vault.internal.shared.AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.internal.shared.vaultCall
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import javax.crypto.KeyGenerator

/**
 * AES-256-GCM with keys that never leave Android Keystore. The payload is the same as in [CryptoVaultAES]:
 * `| nonce (12) | cipher text | tag (16) |`.
 *
 * What this class does (flow):
 * - Uses AES-256-GCM with a 12-byte nonce and a 16-byte tag. Keystore makes the nonce and never takes one from you.
 * - Keeps the key inside Keystore. [generateKey] refuses an alias that is taken, so a key is not lost by mistake.
 * - Authenticates the `aadBytes` you pass, as they are. It adds no version, key ID or label.
 * - Refuses a plain text over 16 MiB.
 * - Gives the same `INTEGRITY_CHECK_FAILED` for every payload it cannot open. Problems with the key itself, such
 *   as `KEY_NOT_FOUND` or `USER_NOT_AUTHENTICATED`, keep their own code.
 *
 * Your app decides (contract):
 * - What `aadBytes` holds and how the payload is packed. Read [CryptoVaultAES] for the details.
 * - How many messages one key may protect. Keystore does not count messages. A random 96-bit nonce is safe for
 *   about 2^32 messages per key, so count your messages and generate a new key before that.
 * - How big data is split. Put the chunk index and a "last chunk" flag into the `aadBytes` of each chunk.
 * - Which alias is used for which purpose. Use one alias for one purpose only.
 * - What happens when the key is gone. Keystore keys do not survive an app reinstall or a device restore, and a
 *   key can be invalidated (for example when the screen lock is removed). Never keep data encrypted by this class
 *   as the only copy.
 */
class CryptoVaultAESAndroidKeyStore private constructor() : CryptoVaultKeyStoreManager() {
    companion object {
        private const val KEY_BITS = 256

        /** Creates a vault. */
        fun create(): CryptoVaultAESAndroidKeyStore = CryptoVaultAESAndroidKeyStore()
    }

    /**
     * Creates an AES-256-GCM key under [keyStoreAlias].
     *
     * Throws `KEY_ALREADY_EXISTS` when the alias is taken, so a key cannot be lost by mistake. Call
     * [deleteKey] first when you want to replace a key. The data it protected can then never be opened.
     */
    fun generateKey(
        keyStoreAlias: String,
        options: AESKeyOptions = AESKeyOptions(),
    ) {
        vaultCall("generate an AES key") {
            AndroidKeyStore.createNew(keyStoreAlias) {
                val spec =
                    AndroidKeyStore.spec(
                        keyStoreAlias,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                        options.protection,
                        perUseSupported = true,
                    ) {
                        setKeySize(KEY_BITS)
                        setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        setRandomizedEncryptionRequired(true)
                    }
                val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, AndroidKeyStore.PROVIDER)
                generator.init(spec)
                generator.generateKey()
            }
        }
    }

    /**
     * Encrypts [plainTextBytes] with the key under [keyStoreAlias] and returns the payload.
     *
     * @param plainTextBytes at most 16 MiB. Otherwise `INVALID_ARGUMENT`.
     * @param aadBytes optional, empty by default. Context that your app chooses to say what the message is
     *   for, such as `"com.example.notes/v1/note/42"`. It is authenticated, not encrypted, and it is not
     *   stored in the payload, but [decrypt] needs the same bytes. A payload made for one `aadBytes` cannot be
     *   opened with another. Using a different one for every flow is the safe use, and it is your contract.
     */
    fun encrypt(
        keyStoreAlias: String,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("encrypt with the Keystore AES key") {
            AesAead.seal(AndroidKeyStore.secretKey(keyStoreAlias, "AES"), plainTextBytes, aadBytes)
        }

    /**
     * Opens a payload from [encrypt] and returns the plain text.
     *
     * Throws `INTEGRITY_CHECK_FAILED`, always with the same message, when the payload is too short or too
     * long, was changed, or when the key or [aadBytes] differ from the ones used to encrypt.
     * Problems with the key itself, such as `KEY_NOT_FOUND` or `USER_NOT_AUTHENTICATED`, keep their own code.
     */
    fun decrypt(
        keyStoreAlias: String,
        payloadBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): ByteArray =
        vaultCall("decrypt with the Keystore AES key") {
            AesAead.open(AndroidKeyStore.secretKey(keyStoreAlias, "AES"), payloadBytes, aadBytes)
        }

    /**
     * Starts [encrypt] for a key that needs the user to authenticate.
     * [CryptoVaultCipherOperation.finish] returns the same
     * payload as [encrypt]. The input is copied now, so a later change of your arrays has no effect.
     */
    fun initEncrypt(
        keyStoreAlias: String,
        plainTextBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): CryptoVaultCipherOperation =
        vaultCall("start to encrypt with the Keystore AES key") {
            AesAead.requireSealSize(plainTextBytes)
            val plainText = plainTextBytes.copyOf()
            val aad = aadBytes.copyOf()
            val cipher = AesCipher.encryptor(AndroidKeyStore.secretKey(keyStoreAlias, "AES"))
            CryptoVaultCipherOperation(cipher, "encrypt with the Keystore AES key") { AesAead.seal(it, plainText, aad) }
        }

    /** Starts [decrypt] for a key that needs the user to authenticate, as [initEncrypt] does for [encrypt]. */
    fun initDecrypt(
        keyStoreAlias: String,
        payloadBytes: ByteArray,
        aadBytes: ByteArray = ByteArray(0),
    ): CryptoVaultCipherOperation =
        vaultCall("start to decrypt with the Keystore AES key") {
            val payload = payloadBytes.copyOf()
            val aad = aadBytes.copyOf()
            val cipher = AesAead.opener(AndroidKeyStore.secretKey(keyStoreAlias, "AES"), payload)
            CryptoVaultCipherOperation(cipher, "decrypt with the Keystore AES key") { AesAead.open(it, payload, aad) }
        }
}
