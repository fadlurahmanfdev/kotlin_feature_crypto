# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Android Kotlin cryptography SDK for AES, RSA, ECDSA and ECDH (P-256), Ed25519, X25519 and HPKE. Keys can be held by your code or kept inside Android Keystore (TEE or StrongBox).

- **Min SDK:** 24
- **Version:** `4.0.0`
- **Dependencies:** `androidx.annotation`, [Tink](https://github.com/tink-crypto/tink-java) (software Ed25519, X25519 and HPKE, and the P-256 key checks)

## Installation

```kotlin
dependencies {
    implementation("com.fadlurahmanfdev:crypto_vault:4.0.0")
}
```

## Quick start

1. Add the dependency (see above).
2. Create a vault with `create()`.
3. Call it off the main thread and catch `CryptoVaultException`.

```kotlin
suspend fun encryptNote(text: String): ByteArray =
    withContext(Dispatchers.IO) {
        val aes = CryptoVaultAESAndroidKeyStore.create()
        if (!aes.isKeyExist("notes")) aes.generateKey("notes")
        try {
            aes.encrypt("notes", text.toByteArray(), aadBytes = "com.example.notes/v1/note".toByteArray())
        } catch (e: CryptoVaultException) {
            Log.e("Crypto", "Failed with ${e.code}: ${e.message}", e)
            throw e
        }
    }
```

## Which class should I use?

| I want to... | Use |
|---|---|
| Encrypt data with a key that never leaves the device | `CryptoVaultAESAndroidKeyStore` |
| Encrypt data with a key I store myself | `CryptoVaultAES` |
| Encrypt to someone's public key | `CryptoVaultHPKE` (best) or `CryptoVaultRSAOAEP` |
| Open data that was encrypted to my RSA key, with a key that never leaves the device | `CryptoVaultRSAOAEPAndroidKeyStore` |
| Sign data on this device | `CryptoVaultECDSAAndroidKeyStore`, `CryptoVaultRSAPSSAndroidKeyStore` or `CryptoVaultED25519AndroidKeyStore` |
| Check a signature from anyone | `CryptoVaultECDSA`, `CryptoVaultRSAPSS` or `CryptoVaultED25519` |
| Agree on one shared key with a peer | `CryptoVaultX25519` or `CryptoVaultECDH` (`deriveAESKey`) |
| Check or delete a Keystore key | `CryptoVaultKeyManager` |
| Read a certificate of a Keystore key | `CryptoVaultCertificateManager` |

## Design

Every public call takes and returns plain values: `ByteArray`, `String`, `Boolean`, enums and small data classes. Keystore keys are referred to by alias. This lets a bridge such as a Flutter plugin with [Pigeon](https://pub.dev/packages/pigeon) expose the library without handling `java.security` objects.

The calls block, and Keystore operations can take noticeable time. Call them off the main thread.

Create each vault with `ClassName.create()`.

| Class | Keys | Operations |
|---|---|---|
| `api.aes.CryptoVaultAES` | yours | `generateKey`, `encrypt`, `decrypt` |
| `api.aes.CryptoVaultAESAndroidKeyStore` | Keystore | `generateKey`, `encrypt`, `decrypt` |
| `api.rsa.CryptoVaultRSAOAEP` | yours | `generateKey`, `encrypt`, `decrypt` |
| `api.rsa.CryptoVaultRSAOAEPAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `getKeyInfo`, `encrypt`, `decrypt` |
| `api.rsa.CryptoVaultRSAPSS` | yours | `generateKey`, `sign`, `verify` |
| `api.rsa.CryptoVaultRSAPSSAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify` |
| `api.ecdsa.CryptoVaultECDSA` | yours | `generateKey`, `sign`, `verify` |
| `api.ecdsa.CryptoVaultECDSAAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify` |
| `api.ecdh.CryptoVaultECDH` | yours | `generateKey`, `deriveAESKey` |
| `api.ecdh.CryptoVaultECDHAndroidKeyStore` | Keystore (API 31) | `generateKey`, `getPublicKey`, `getKeyInfo`, `deriveAESKey` |
| `api.ed25519.CryptoVaultED25519` | yours | `generateKey`, `sign`, `verify` |
| `api.ed25519.CryptoVaultED25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify` |
| `api.x25519.CryptoVaultX25519` | yours | `generateKey`, `deriveAESKey` |
| `api.x25519.CryptoVaultX25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `deriveAESKey` |
| `api.hpke.CryptoVaultHPKE` | yours | `isSupported`, `generateKey`, `encrypt`, `decrypt` |
| `api.CryptoVaultKeyManager` | Keystore | `isStrongBoxSupported`, `isKeyExist`, `deleteKey` |
| `api.CryptoVaultCertificateManager` | Keystore | `getCertificate`, `getCertificateChain`, `getCertificateAlias` |

Methods that need a newer Android are marked with `@RequiresApi`. Lint reports an error if you call them without checking the version, and on an older device they throw `ALGORITHM_NOT_SUPPORTED`.

| Methods | Android |
|---|---|
| `CryptoVaultX25519AndroidKeyStore`: `generateKey`, `getPublicKey`, `deriveAESKey` | 13 (API 33) |
| `CryptoVaultED25519AndroidKeyStore`: `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify` | 13 (API 33) |
| `CryptoVaultECDHAndroidKeyStore`: `generateKey`, `getPublicKey`, `getKeyInfo`, `deriveAESKey` | 12 (API 31) |

Every Keystore vault also has `isKeyExist` and `deleteKey`. For `CryptoVaultAESAndroidKeyStore`, `CryptoVaultRSAOAEPAndroidKeyStore`, `CryptoVaultRSAPSSAndroidKeyStore`, `CryptoVaultECDSAAndroidKeyStore`, `CryptoVaultECDHAndroidKeyStore` and `CryptoVaultED25519AndroidKeyStore`, `generateKey` throws `KEY_ALREADY_EXISTS` when the alias is taken. For the other Keystore vaults, `generateKey` replaces any key already stored under the alias.

## Key and data formats

| Algorithm | Public key | Private key (software) | Signature |
|---|---|---|---|
| AES | | 32 raw bytes | |
| RSA (OAEP, PSS) | X.509 DER, 2048 to 4096 bits, exponent 65537 | PKCS#8 DER | RSA-PSS, SHA-256, as long as the modulus (384 bytes for 3072 bits) |
| ECDSA P-256 | X.509 DER, 91 bytes | PKCS#8 DER | Raw `r` then `s`, 64 bytes |
| ECDH P-256 | X.509 DER, 91 bytes | PKCS#8 DER | |
| Ed25519 | 32 raw bytes | 32-byte seed | 64 bytes (`R` then `S`, RFC 8032) |
| X25519 | 32 raw bytes | 32 raw bytes | |
| HPKE X25519 | 32 raw bytes | 32 raw bytes | |
| HPKE X-Wing | 1216 raw bytes | 32-byte seed | |

- **AES:** AES-256-GCM only, with a 12-byte nonce and a 16-byte tag. The nonce is made for you. `encrypt` returns one payload: `[1-byte version, now 1][12-byte nonce][cipher text][16-byte tag]`. Keep the whole payload. `decrypt` takes it back with the same `aadBytes`. One message holds at most 16 MiB.
- **RSA:** OAEP for encryption and PSS for signatures only. PKCS#1 v1.5 is not supported. See [RSA](#rsa) for the exact payload and message, so the other side can match them.
- **ECDSA and ECDH (P-256):** only X.509 public keys on the NIST P-256 curve are accepted. A key on another curve, a compressed point, extra bytes or a point that is not on the curve gives `INVALID_KEY`. See [ECDSA (P-256)](#ecdsa-p-256) and [ECDH (P-256)](#ecdh-p-256) for the exact message and key derivation, so the other side can match them.
- **`deriveAESKey`:** key agreement followed by HKDF-SHA256, returning 32 bytes. For X25519, `infoBytes` is required and must not be empty: it is your app's own label for what the key is for, such as `com.example.chat/v1/session-key`. For ECDH you pass `contextBytes` and a role instead, and the library builds the HKDF info. Both sides must pass the same `saltBytes` and the same info or context. The raw shared secret is never returned.

## Usage

```kotlin
// AES key in Android Keystore
val aes = CryptoVaultAESAndroidKeyStore.create()
aes.generateKey("notes", AESKeyOptions(protection = KeyProtection(userAuthenticationValiditySeconds = 30)))
val aad = "com.example.notes/v1/note".toByteArray() // what the message is for, same on both sides
val payload = aes.encrypt("notes", "secret".toByteArray(), aad)
val plain = aes.decrypt("notes", payload, aad)

// Sign in the Keystore, verify anywhere
val ecdsa = CryptoVaultECDSAAndroidKeyStore.create()
val publicKey = ecdsa.generateKey("signing")
val signContext = "com.example.login/v1/challenge-8f3a".toByteArray() // what the signature is for
val signature = ecdsa.sign("signing", signContext, data) // 64 bytes
CryptoVaultECDSA.create().verify(publicKey, signContext, data, signature)

// Agree on a key with a peer
val x25519 = CryptoVaultX25519AndroidKeyStore.create()
val myPublicKey = x25519.generateKey("session") // send this to the peer
val info = "com.example.chat/v1/session-key".toByteArray() // your own label, same on both sides
val sessionKey = x25519.deriveAESKey("session", peerPublicKey, infoBytes = info)
CryptoVaultAES.create().encrypt(sessionKey, data, aadBytes = "com.example.chat/v1/message".toByteArray())
```

The example above with `userAuthenticationValiditySeconds` needs the user to have authenticated, with `BiometricPrompt` or a device unlock, within the last 30 seconds. Keys that require authentication on **every** use are not supported.

## Examples by algorithm

Each example is small on purpose. Run them off the main thread and catch `CryptoVaultException`.

### AES

```kotlin
// What the message is for. It is not secret and it is not stored in the payload.
// Use a different label for each kind of message, and pass the same bytes to decrypt.
val aad = "com.example.notes/v1/note/42".toByteArray()

// Your own key (software)
val aes = CryptoVaultAES.create()
val key = aes.generateKey()                              // 32 bytes
val payload = aes.encrypt(key, "secret".toByteArray(), aad)   // version + nonce + cipher text + tag
val plain = aes.decrypt(key, payload, aad)

// Key inside Android Keystore
val vault = CryptoVaultAESAndroidKeyStore.create()
vault.generateKey("notes")                               // KEY_ALREADY_EXISTS if the alias is taken
val box = vault.encrypt("notes", "secret".toByteArray(), aad)
val text = vault.decrypt("notes", box, aad)
```

Store or send the whole payload. There is no separate IV to keep.

How to use AES safely:

- **Context (`aadBytes`):** it is required and must not be empty. A payload made for one `aadBytes` cannot be opened with another, so a payload cannot be moved to another flow or record. Put things like the flow name, version and record ID in it.
- **One key, one job:** use one key for one purpose. With the Keystore class, use one alias for each purpose.
- **Passwords:** never use a password as a key. Turn it into a key with a slow password-based function and a unique salt first.
- **Nonce limit:** each message gets a random 96-bit nonce. After about 2^32 (4 billion) messages with one key, two nonces can match, and that breaks the security. Count your messages and change the key long before that. The library cannot count for you.
- **Big data:** one message holds at most 16 MiB, and a larger input gives `INVALID_ARGUMENT`. Split big files into chunks. Encrypt each chunk on its own, and put the chunk number and a "this is the last chunk" flag in its `aadBytes`. This stops a chunk from being dropped, repeated or moved.
- **Keep a key you hold yourself:** do not store the 32 key bytes as they are. Encrypt them with a Keystore key and store only the result, for example `vault.encrypt("wrap-key", keyBytes, "com.example/v1/wrapped-key".toByteArray())`.
- **Lost keys:** a Keystore key is deleted when the app is uninstalled or the device is restored, and it can be invalidated (for example when the screen lock is removed). Never keep the encrypted data as the only copy of important data. Plan how to get the data back.
- **Replace a key:** call `deleteKey` first, then `generateKey`. Data made with the old key can then never be opened, so decrypt it and encrypt it with the new key before you delete the old one. Use a new alias for the new key if you need both for a while.
- **Wipe:** when you are done, clear your own key and plain text arrays with `fill(0)`.
- **Same error for every failure:** a wrong key, a wrong `aadBytes`, a changed byte, a payload that is too short and an unknown version all give `INTEGRITY_CHECK_FAILED` with the same message. Do not use any data from a failed call.
- **What AES does not give you:** it does not say who sent a message, it does not stop a message from being sent again (put a message ID in `aadBytes` and reject repeats), and it does not hide the message length.

### RSA

Use RSA when a peer requires it. Prefer [HPKE](#hpke) to encrypt, and [Ed25519](#ed25519) or [ECDSA](#ecdsa-p-256) to sign, when both sides support them. RSA is split by job, and a key has one job only: `CryptoVaultRSAOAEP` and `CryptoVaultRSAOAEPAndroidKeyStore` encrypt and decrypt, `CryptoVaultRSAPSS` and `CryptoVaultRSAPSSAndroidKeyStore` sign and verify. Never use one key for both.

```kotlin
// Encrypt for a recipient, who holds the private key in Android Keystore
val keyStore = CryptoVaultRSAOAEPAndroidKeyStore.create()
val publicKey = keyStore.generateKey("rsa-decrypt")                  // 3072 bits, 2048 if the device cannot
val info = keyStore.getKeyInfo("rsa-decrypt")                        // real size and protection level
val aad = "com.example.login/v1/key-17".toByteArray()                // what the message is for
val payload = CryptoVaultRSAOAEP.create().encrypt(publicKey, "secret".toByteArray(), aad)
val plain = keyStore.decrypt("rsa-decrypt", payload, aad)

// A key held by your app
val rsa = CryptoVaultRSAOAEP.create()
val pair = rsa.generateKey()                                         // 3072 bits; 2048 and 4096 are also allowed
val sealed = rsa.encrypt(pair.publicKeyBytes, "secret".toByteArray(), aad)
val opened = rsa.decrypt(pair.privateKeyBytes, sealed, aad)

// Sign in the Keystore, verify anywhere
val signer = CryptoVaultRSAPSSAndroidKeyStore.create()
val signingKey = signer.generateKey("rsa-signing")                   // register this public key with the other side
val context = "com.example.login/v1/challenge-8f3a".toByteArray()    // key ID, challenge, what it is for
val signature = signer.sign("rsa-signing", context, "data".toByteArray())
val ok = CryptoVaultRSAPSS.create().verify(signingKey, context, "data".toByteArray(), signature)
```

Generating an RSA key takes seconds on a phone. Do it once, off the main thread.

**Encryption.** RSA does not encrypt your data. For every message the library makes a new random AES-256 key, encrypts the data with it (AES-GCM), and wraps that key with RSA-OAEP. The payload is:

```text
| version (1 byte, now 1) | wrapped key (as long as the modulus) | AES payload |
```

The AES payload is `| version (1) | nonce (12) | cipher text | tag (16) |`, the same as [AES](#aes). The wrapped key is 384 bytes for a 3072-bit key and 256 bytes for a 2048-bit key. The other side must use these settings:

| Item | Value |
|---|---|
| Wrap | `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, OAEP hash SHA-256, MGF1 hash **SHA-1**, empty label |
| AES key | 32 random bytes, new for every message |
| AES `aad` | `"crypto_vault/rsa-oaep/v1" \| wrapped key \| aadBytes`, every field with a 4-byte big-endian length in front |

MGF1 uses SHA-1 because every Android Keystore supports it, so software keys and Keystore keys open each other's payloads. In Java the recipient writes it like this:

```java
OAEPParameterSpec oaep = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
cipher.init(Cipher.DECRYPT_MODE, privateKey, oaep);
byte[] aesKey = cipher.doFinal(wrappedKey); // 32 bytes. Then open the AES payload with the aad above.
```

- `aadBytes` is required and must not be empty. Put the key ID, the flow and a message ID in it. It is not secret and it is not stored in the payload, so `decrypt` needs the same bytes.
- `plainTextBytes` is at most 16 MiB.
- Every failure to decrypt gives `INTEGRITY_CHECK_FAILED` with the same message: a wrong key, a wrong `aadBytes`, a changed byte, a wrong length and an unknown version. Do not tell the sender why a payload failed, and rate-limit repeated failures. A key that cannot be used now (`KEY_PERMANENTLY_INVALIDATED`, `USER_NOT_AUTHENTICATED`) is reported as it is, because that does not depend on the payload.
- RSA does not give forward secrecy, does not say who sent a message, does not stop replay and does not hide the length. Rotate keys, and put a message ID in `aadBytes`.

**Signatures.** The scheme is RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt. What is signed is not your data alone. It is this message, where every field has a 4-byte big-endian length in front of it:

```text
"crypto_vault/rsa-pss/v1" | contextBytes | data
```

The signature is as long as the modulus. In Java the other side verifies with `Signature.getInstance("RSASSA-PSS")` and `new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)`.

- `contextBytes` is required and must not be empty. A signature made for one context does not verify for another.
- `verify` returns `false` for every bad signature, including one of the wrong length and a PKCS#1 v1.5 signature. It throws `INVALID_KEY` when the public key is not valid.
- PSS adds a random salt, so two signatures of the same message differ. Do not use signature bytes as an ID.
- `data` is at most 16 MiB. Sign a hash of bigger data.

**Keys.**

- A public key must be 2048 to 4096 bits with the exponent 65537. Anything else gives `INVALID_KEY`, for a key you pass in and for a key from the other side. Get the public key over a channel that you trust. Never take it from the message that you verify.
- `RSAKeyOptions(keySize = 3072, fallbackKeySize = 2048)` is the default. The Keystore tries 3072 bits first. If the device cannot make that key (StrongBox makes 2048-bit RSA keys only), it makes a 2048-bit key. Set `fallbackKeySize = null` to fail instead. The library never goes below 2048 bits. Read the real size and the protection level with `getKeyInfo` and send them with the public key, so the other side can apply its policy.
- A Keystore key made by `CryptoVaultRSAOAEPAndroidKeyStore` can only decrypt. A key made by `CryptoVaultRSAPSSAndroidKeyStore` can only sign. Using an alias with the wrong class gives `KEY_TYPE_MISMATCH`.
- `generateKey` throws `KEY_ALREADY_EXISTS` when the alias is taken. Call `deleteKey` first when you want to replace a key.
- A Keystore key is lost when the app is reinstalled or the device is restored. Never keep data that it protects as the only copy, and plan how to register a new public key.

### ECDSA (P-256)

Use ECDSA when the private key must stay in Android Keystore hardware, or when the other side needs P-256. Use [Ed25519](#ed25519) when both sides support it.

```kotlin
// Sign with a key that never leaves Android Keystore
val keyStore = CryptoVaultECDSAAndroidKeyStore.create()
val publicKey = keyStore.generateKey("signing") // register this public key with the other side
val context = "com.example.login/v1/challenge-8f3a".toByteArray() // key ID, challenge, what it is for
val signature = keyStore.sign("signing", context, "data".toByteArray()) // 64 bytes
val level = keyStore.getKeyInfo("signing").protectionLevel // send it with the public key

// Check the signature (any key, any Android version)
val ecdsa = CryptoVaultECDSA.create()
val ok = ecdsa.verify(publicKey, context, "data".toByteArray(), signature)

// A key held by your app
val pair = ecdsa.generateKey()
val sig = ecdsa.sign(pair.privateKeyBytes, context, "data".toByteArray())
```

What is signed is not your data alone. It is this message, where **every field has a 4-byte big-endian length in front of it**:

```text
"crypto_vault/ecdsa-p256/v1" | contextBytes | data
```

The message is hashed once with SHA-256. The signature is raw `r` then `s`, each 32 bytes big-endian, 64 bytes in all. A server must build the same message, and convert the signature to DER if its library needs DER.

- `contextBytes` is required and must not be empty. Put the key ID, the challenge or message ID, and what the signature is for in it. A signature made for one context does not verify for another.
- `verify` returns `false` for every bad signature and does not say why. It throws `INVALID_KEY` when the public key is not a valid P-256 key.
- A valid signature `(r, s)` has a twin `(r, n - s)` that is also valid. Both are accepted. Do not use signature bytes as an ID.
- `data` is at most 16 MiB. Sign a hash of bigger data.
- The nonce is made for you and cannot be set.
- A key made by `CryptoVaultECDSAAndroidKeyStore` can only sign. Use another alias, and another class, for key agreement.
- `getKeyInfo` says where the private key is kept (`KeyProtectionLevel`). It is what the device says, not a proof. When the other side needs proof, pass `ECKeyOptions(attestationChallenge = ...)` with a challenge from that side, then send `CryptoVaultCertificateManager.getCertificateChain(alias)`.
- Below Android 12 (API 31), the level can only be `SECURE_HARDWARE` or `SOFTWARE`.
- A Keystore key is lost when the app is reinstalled or the device is restored. Plan how to register a new public key.

Test vector, to check another implementation. The key is from [RFC 6979, appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5). The signature is a valid one made with the platform signer over the message above.

| Item | Value |
|---|---|
| Public key (X.509, hex) | `3059301306072a8648ce3d020106082a8648ce3d030107034200` + `0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299` |
| `contextBytes` | `crypto_vault/test/v1/login-42` (UTF-8) |
| `data` | `sample` (UTF-8) |
| Signature (hex) | `17bd97399aca3f843924f47baab043b5e62a971115b3aaa6e785b5241a49d0c5241842f601f9fc7ccc22269f156feaa2043096c3b852ad4af73970da49211df1` |

### ECDH (P-256)

Use ECDH when two sides need the **same key** and the private key must stay in Android Keystore hardware, or when the other side needs P-256. To encrypt one message to a public key, use HPKE instead.

```kotlin
val ecdh = CryptoVaultECDH.create()
val context = "com.example.chat/v1/session-42/initiator-to-responder".toByteArray()

// Initiator: make a new key pair for this exchange and send mine.publicKeyBytes to the peer.
val mine = ecdh.generateKey()
val key = ecdh.deriveAESKey(mine, peerPublicKey, ECDHRole.INITIATOR, context) // 32 bytes

// Responder with a key in Android Keystore (Android 12 and above)
val keyStore = CryptoVaultECDHAndroidKeyStore.create()
val myPublicKey = keyStore.generateKey("session") // send this to the initiator
val sameKey = keyStore.deriveAESKey("session", initiatorPublicKey, ECDHRole.RESPONDER, context)

// Use the key
val payload = CryptoVaultAES.create().encrypt(key, "secret".toByteArray(), "com.example.chat/v1/message".toByteArray())
```

The key is made with HKDF-SHA256 over the ECDH secret. The HKDF `info` is built by the library, where **every field has a 4-byte big-endian length in front of it**:

```text
"crypto_vault/ecdh-p256/v1" | initiator public key | responder public key | contextBytes
```

The public keys in `info` are 65-byte uncompressed points (`04`, `x`, `y`). The salt is `saltBytes`, and an empty salt means 32 zero bytes (RFC 5869). The output is 32 bytes. The two sides must pass different roles.

- `contextBytes` is required and must not be empty. Use a different value for every key you derive, for example one for each direction.
- A software key pair must match: if the public key does not belong to the private key, you get `INVALID_KEY`.
- The peer public key is checked before every agreement. Another curve, a compressed point, extra bytes, or a point that is not on the curve gives `INVALID_KEY`.
- Agreement does not tell you who the other side is. Get the peer's key from a source you trust, or verify a signature on it, and sign the exchange with `CryptoVaultECDSA`. Both public keys and your challenge should be in what you sign.
- The sender should make a new key pair with `generateKey()` for every exchange and drop it afterwards.
- A key made by `CryptoVaultECDHAndroidKeyStore` can only agree on secrets. Use another alias, and another class, for signing.
- Android Keystore does not derive keys. The raw secret is in app memory for a moment and is wiped at once.

Test vector. The keys are from [RFC 5903, section 8.1](https://www.rfc-editor.org/rfc/rfc5903#section-8.1) (the private keys are `i` and `r`). The expected keys were made with Python's HMAC, not with this library. Salt is empty unless it is shown.

| Item | Value |
|---|---|
| Initiator public key (point, hex) | `04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180` + `5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3` |
| Responder public key (point, hex) | `04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63` + `56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab` |
| ECDH secret (RFC 5903 `girx`, hex) | `d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de` |
| `contextBytes` | `crypto_vault/test/v1/initiator-to-responder` (UTF-8) |
| Derived key (hex) | `8596bab74a69ebf0ab5d6cd3d6cfa5e54517432367cd8e7702f1aa6b64765e95` |
| Derived key with salt `crypto_vault/test/salt` (hex) | `8feafe9f64d7e2786d974d54cda43f13d191d4dee598b69849c67f51d183ee63` |

### Ed25519

Use Ed25519 when both sides support it. Many devices keep an Ed25519 Keystore key in software, so use [ECDSA (P-256)](#ecdsa-p-256) when the private key must be in secure hardware.

```kotlin
// A key held by your app (any Android version)
val ed = CryptoVaultED25519.create()
val pair = ed.generateKey()
val context = "com.example.login/v1/challenge-8f3a".toByteArray() // key ID, challenge, what it is for
val signature = ed.sign(pair.privateKeyBytes, context, "data".toByteArray()) // 64 bytes
val ok = ed.verify(pair.publicKeyBytes, context, "data".toByteArray(), signature)

// A key that never leaves Android Keystore, Android 13 and above
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
    val keyStore = CryptoVaultED25519AndroidKeyStore.create()
    val publicKey = keyStore.generateKey("ed-key") // register this public key with the other side
    val sig = keyStore.sign("ed-key", context, "data".toByteArray())
    val level = keyStore.getKeyInfo("ed-key").protectionLevel // send it with the public key
    ed.verify(publicKey, context, "data".toByteArray(), sig)
}
```

What is signed is not your data alone. It is this message, where **every field has a 4-byte big-endian length in front of it**:

```text
"crypto_vault/ed25519/v1" | contextBytes | data
```

The signature is plain Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1)) over that message, 64 bytes. A server must build the same message and then run a standard Ed25519 verify over it.

- `contextBytes` is required and must not be empty. Put the key ID, the challenge or message ID, and what the signature is for in it. A signature made for one context does not verify for another.
- `verify` returns `false` for every bad signature and does not say why. It throws `INVALID_KEY` when the public key is not 32 bytes, is not a canonical point on the curve, or is a small-order point.
- A signature is also refused when its `S` half is not smaller than the group order, or its `R` half is a small-order point. This stops a valid signature from being rewritten into another valid one.
- Signing is deterministic: no random value is used and none can be set. Do not use signature bytes as an ID.
- `data` is at most 16 MiB. Sign a hash of bigger data.
- Keystore signs at most 16 KiB in one call. That counts the whole message, not only `data`: the label, the context and the four length fields use some of it. A bigger message throws `INVALID_ARGUMENT`.
- `CryptoVaultED25519AndroidKeyStore` below Android 13 throws `ALGORITHM_NOT_SUPPORTED`. A device that cannot make Ed25519 keys throws the same code. StrongBox does not support Ed25519 and throws `STRONG_BOX_NOT_SUPPORTED`.
- `getKeyInfo` says where the private key is kept (`KeyProtectionLevel`). It is what the device says, not a proof. When the other side needs proof, pass `Ed25519KeyOptions(attestationChallenge = ...)` with a challenge from that side, then send `CryptoVaultCertificateManager.getCertificateChain(alias)`.
- A Keystore key is lost when the app is reinstalled or the device is restored. Plan how to register a new public key.

Test vector, to check another implementation. The key is the seed and public key of [RFC 8032, section 7.1, test 1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1). The signature was made by the JDK Ed25519 signer, which shares no code with this library, over the message above.

| Item | Value |
|---|---|
| Seed (hex) | `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` |
| Public key (hex) | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| `contextBytes` | `crypto_vault/test/v1/login-42` (UTF-8) |
| `data` | `sample` (UTF-8) |
| Signature (hex) | `8ce6335e0db984fb120a40f66e04078ce51240f0fc3cdc1820611ea69695d25764c2e585ea03a825efd5360f5a23f1417c3787cba4f6d9d461d68c943163a103` |

### Key protection and options

```kotlin
val vault = CryptoVaultAESAndroidKeyStore.create()
val keyManager = CryptoVaultKeyManager.create()

vault.generateKey(
    "secure-notes",
    AESKeyOptions(
        protection = KeyProtection(
            strongBoxBacked = keyManager.isStrongBoxSupported(context), // hardware chip, if the device has one
            userAuthenticationValiditySeconds = 30,                    // user must unlock in the last 30 seconds
            unlockedDeviceRequired = true,                             // key only works while unlocked (Android 9+)
        ),
    ),
)
```

`userAuthenticationValiditySeconds` needs the user to unlock with `BiometricPrompt` or the device credential first. If the user has not, you get `USER_NOT_AUTHENTICATED`.

### Key manager and certificates

```kotlin
val keyManager = CryptoVaultKeyManager.create()
if (keyManager.isKeyExist("notes")) keyManager.deleteKey("notes")

val certificates = CryptoVaultCertificateManager.create()
val certificate: ByteArray = certificates.getCertificate("signing")              // DER bytes
val chain: List<ByteArray> = certificates.getCertificateChain("signing")
val alias: String? = certificates.getCertificateAlias(certificate)               // null if none
```

### Handling errors

```kotlin
try {
    vault.decrypt("notes", payload, aad)
} catch (e: CryptoVaultException) {
    when (e.code) {
        CryptoVaultErrorCode.KEY_NOT_FOUND -> { /* create the key again */ }
        CryptoVaultErrorCode.KEY_PERMANENTLY_INVALIDATED -> { /* deleteKey, then generateKey; old data is lost */ }
        CryptoVaultErrorCode.USER_NOT_AUTHENTICATED -> { /* show BiometricPrompt, then retry */ }
        CryptoVaultErrorCode.INTEGRITY_CHECK_FAILED -> { /* data changed, wrong key or wrong aad */ }
        else -> Log.e("Crypto", "Unexpected: ${e.code}", e)
    }
}
```

## X25519

Use X25519 when two parties need the **same key**, for example for a chat session. It does not prove who a public key belongs to, so get the peer's key from a source you trust, or verify a signature on it.

| Class | Android | Private key | Use it for |
|---|---|---|---|
| `CryptoVaultX25519AndroidKeyStore` | 33+ | Stays inside Keystore | Long-lived device or identity keys |
| `CryptoVaultX25519` | 24+ | Bytes held by your app | Older devices and short-lived keys |

If you keep a software private key, store it encrypted, for example with `CryptoVaultAESAndroidKeyStore`.

```kotlin
val x25519 = CryptoVaultX25519.create()
val mine = x25519.generateKey() // send mine.publicKeyBytes to the peer
val info = "com.example.chat/v1/session-key".toByteArray()
val key = x25519.deriveAESKey(mine.privateKeyBytes, peerPublicKey, infoBytes = info)
```

## HPKE

Use HPKE to **encrypt data to someone's public key**. Only the holder of the private key can read it. This is [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) in base mode, with HKDF-SHA256 and AES-256-GCM, built on Tink. HPKE is new in 4.0.0.

```kotlin
val hpke = CryptoVaultHPKE.create()
val info = "com.example.chat/v1/message/challenge-8f3a".toByteArray()

// Recipient: create a key pair for this exchange and share only the public key.
val recipient = hpke.generateKey()

// Sender: needs only the public key.
val payload = hpke.encrypt(recipient.publicKeyBytes, "secret".toByteArray(), info)

// Recipient: decrypt, then delete the private key.
val plain = hpke.decrypt(recipient, payload, info)
```

Every method has a `suite` argument. The default is `HPKESuite.X25519`.

- A new ephemeral key is made inside every `encrypt` call. You never handle it.
- The recipient's private key is bytes, so store it encrypted. Android Keystore keys cannot be used with HPKE.
- `infoBytes` is required. Sender and recipient must use the same bytes and the same suite. Use a different `infoBytes` for each flow.
- A payload is `enc | cipher text | tag`. `enc` is the sender's ephemeral public key (32 bytes for X25519), the tag is 16 bytes, and the cipher text is as long as the plain text. Any RFC 9180 library in base mode can open it with the same suite and `info`.
- Plain text can be at most 16 MiB.
- `decrypt` gives `INTEGRITY_CHECK_FAILED` with the same message for every payload it cannot open: too short, changed, made for another key, or made with another `info`.

### What HPKE does not give you

| Missing | What to do |
|---|---|
| It does not prove who sent a message | Sign the message, for example with Ed25519, if the recipient must know |
| It does not stop replay | Put a challenge or message ID in `infoBytes`, and accept each challenge only once |
| It is not forward secret if the recipient key is stolen later | Make a new key pair for each challenge and delete the private key after use |
| It does not hide the length | Pad the plain text if the length is sensitive |

### X25519 or X-Wing

| | `HPKESuite.X25519` | `HPKESuite.X_WING` |
|---|---|---|
| Protects against | Today's computers | Today's and future quantum computers |
| Made of | X25519 | X25519 and ML-KEM-768 |
| Standard | RFC 9180 | X-Wing is still an [IETF draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) |
| Android | 24+ | 17, or 12+ with SDK extension 22 |
| Public key | 32 bytes | 1216 bytes |
| Added to each message | 48 bytes | 1136 bytes |

**Use `X25519`** when you support older devices, when the other side only knows X25519, when size matters (QR codes, push messages), or when the data loses its value quickly, such as a one-time code.

**Use `X_WING`** when data must stay secret for many years, such as health, identity or financial records, and both sides support it. An attacker can save encrypted data today and try to break it later.

**Using both:** check `hpke.isSupported(HPKESuite.X_WING)` on the recipient's device and publish a public key for each suite it supports. Send the suite name with each message so the recipient knows which key to use. The library never switches from X-Wing to X25519 by itself. If your data needs X-Wing, fail instead of falling back.

## Errors

The public API throws only `CryptoVaultException`. Its `code` is a `CryptoVaultErrorCode`:

| Code | Meaning | What to do |
|---|---|---|
| `STRONG_BOX_NOT_SUPPORTED` | StrongBox is not available for this device or algorithm | Set `strongBoxBacked = false`, or check `isStrongBoxSupported` first |
| `INVALID_KEY_SIZE` | RSA allows 2048, 3072 or 4096 (`keySize` and `fallbackKeySize`) | Use an allowed size |
| `INVALID_KEY_ALIAS` | The alias is blank | Pass a non-blank alias |
| `INVALID_KEY` | Key bytes could not be parsed. For ECDSA and ECDH: the key is not a P-256 key, is not on the curve, or the public key does not match the private key. For Ed25519: a key is not 32 bytes, a public key is not a canonical point on the curve, or it is a small-order point. For RSA: a key is not an RSA key, is smaller than 2048 or bigger than 4096 bits, or its exponent is not 65537. For HPKE: a key has the wrong size, the two keys of a pair do not belong together, or an X25519 public key is a small-order point | Check the key format table above |
| `INVALID_ARGUMENT` | Another argument is out of range, or the input is malformed | Read the exception message |
| `KEY_PERMANENTLY_INVALIDATED` | The key can never be used again (for example the screen lock was removed) | Call `deleteKey`, then generate the key again. Data made with the old key is lost |
| `USER_NOT_AUTHENTICATED` | The key needs a recent unlock | Authenticate the user, then retry |
| `INTEGRITY_CHECK_FAILED` | AES, RSA-OAEP or HPKE data was changed or is malformed, or the key or `aadBytes` (AES, RSA) or `infoBytes` (HPKE) is wrong. The reason is never said, on purpose | Treat the data as not trusted |
| `KEY_ALREADY_EXISTS` | A key already exists under the alias (`generateKey` of `CryptoVaultAESAndroidKeyStore`, `CryptoVaultRSAOAEPAndroidKeyStore`, `CryptoVaultRSAPSSAndroidKeyStore`, `CryptoVaultECDSAAndroidKeyStore`, `CryptoVaultECDHAndroidKeyStore` and `CryptoVaultED25519AndroidKeyStore`) | Use another alias, or call `deleteKey` first if you accept losing the old key |
| `KEY_TYPE_MISMATCH` | The alias holds another type of key (for example an X25519 key where Ed25519 is expected), an EC key made for the other purpose (signing or key agreement), or an RSA key made for the other purpose (OAEP decryption or PSS signing) | Use another alias, or delete the key first |
| `KEY_NOT_FOUND` | Nothing is stored under the alias | Call `generateKey` first |
| `ALGORITHM_NOT_SUPPORTED` | The Android version is too old, or the device cannot make this key in Keystore (Ed25519) | Check the version, or use the software class |
| `UNKNOWN` | Anything else | Read `cause` |

`verify` returns `false` for a signature that does not match. It still throws `INVALID_KEY` when the public key itself is not valid.

## Upgrading to 4.0.0

This release changes AES, RSA, EC and Ed25519, and it is not source compatible. **Data that 3.x made with AES cannot be read by 4.0.0**, and neither can ECIES data (`CryptoVaultEC.encrypt`) or data that 3.x encrypted with RSA. Read it with 3.x, then encrypt it again with 4.0.0 before you update the library. Keystore RSA keys that 3.x made cannot be used by 4.0.0 (`KEY_TYPE_MISMATCH`). X25519 is unchanged. HPKE is new in this release.

### AES

```kotlin
// 3.1.0
val encrypted = aes.encrypt(key, data)
val plain = aes.decrypt(key, encrypted.encryptedBytes, encrypted.ivBytes)

// 4.0.0: pass the context (aad), and keep one payload
val aad = "com.example.notes/v1/note".toByteArray()
val payload = aes.encrypt(key, data, aad)
val plain = aes.decrypt(key, payload, aad)
```

What changed:

- `encrypt` and `decrypt` need `aadBytes`, and it must not be empty. Both sides must use the same bytes.
- `encrypt` returns one `ByteArray` payload (`version`, `nonce`, `cipher text`, `tag`). `EncryptedData` and the separate `ivBytes` are gone.
- `AESMode` is gone, so CBC is no longer possible. The only mode is AES-256-GCM. `AESKeyOptions` has only `protection`.
- 128-bit keys are gone. `CryptoVaultAES.generateKey()` has no size argument and a key must be 32 bytes (`INVALID_KEY` otherwise).
- `CryptoVaultAESAndroidKeyStore.generateKey` throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you really want to replace one. This also means that after `KEY_PERMANENTLY_INVALIDATED` you call `deleteKey` before `generateKey`.
- One message can hold at most 16 MiB.
- Every failure to open a payload now gives `INTEGRITY_CHECK_FAILED` with the same message. A wrong IV length no longer gives `UNKNOWN`.
- New: `KeyProtection(unlockedDeviceRequired = true)` limits a key to the time when the device is unlocked (Android 9+).
- New error code: `KEY_ALREADY_EXISTS`.

### EC

`CryptoVaultEC` and `CryptoVaultECAndroidKeyStore` are gone. They are replaced by two pairs of classes, one for each job: `CryptoVaultECDSA` and `CryptoVaultECDSAAndroidKeyStore` for signatures, and `CryptoVaultECDH` and `CryptoVaultECDHAndroidKeyStore` for key agreement.

```kotlin
// 3.1.0
val publicKey = keyStore.generateKey("signing")
val signature = keyStore.sign("signing", data)                     // DER
CryptoVaultEC.create().verify(publicKey, data, signature)
val key = ec.deriveAESKey(mine.privateKeyBytes, peerPublicKey, infoBytes = info)

// 4.0.0: pass the context, get a 64-byte signature, pass the role
val publicKey = keyStore.generateKey("signing")
val signature = keyStore.sign("signing", context, data)           // raw r and s, 64 bytes
CryptoVaultECDSA.create().verify(publicKey, context, data, signature)
val key = ecdh.deriveAESKey(mine, peerPublicKey, ECDHRole.INITIATOR, context)
```

What changed:

- `sign` and `verify` need `contextBytes`, and it must not be empty. The signed message is now `label`, `contextBytes` and `data`, each with a length in front. **Signatures from 3.x do not verify, and signatures from 4.0.0 do not verify in 3.x.**
- Signatures are raw `r` then `s`, 64 bytes, not DER. Convert them if your server needs DER.
- `deriveAESKey` takes `contextBytes` and an `ECDHRole` instead of `infoBytes`, and the library puts both public keys into the HKDF info. **Keys derived by 4.0.0 differ from the keys of 3.x.** The software class takes a `CryptoVaultKeyPair`, not a private key.
- `encrypt` and `decrypt` (ECIES) are removed. Use `CryptoVaultHPKE` to encrypt to a public key. If you need P-256, derive a key with `CryptoVaultECDH` and encrypt with `CryptoVaultAES`.
- A Keystore key now has one purpose. A key made by 3.x for both signing and agreement is refused with `KEY_TYPE_MISMATCH`: delete it and generate new keys, one for each job. SHA-512 is no longer allowed.
- `generateKey` of the Keystore classes throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you want to replace one.
- Public keys must be valid P-256 keys. Anything else gives `INVALID_KEY`, including a point that is not on the curve. A private key must be a P-256 PKCS#8 key.
- `CryptoVaultECDSAAndroidKeyStore` works on every supported Android version. `CryptoVaultECDHAndroidKeyStore` needs Android 12 (API 31).
- New: `getKeyInfo` (`KeyProtectionLevel`) and `ECKeyOptions(attestationChallenge = ...)`.

### Ed25519

`CryptoVaultED25519` and `CryptoVaultED25519AndroidKeyStore` keep their names and are rebuilt. They now sign a message that carries a context, like the ECDSA classes.

```kotlin
// 3.1.0
val signature = ed.sign(pair.privateKeyBytes, data)
val ok = ed.verify(pair.publicKeyBytes, data, signature)
val sig = keyStore.sign("ed-key", data)

// 4.0.0: pass the context
val signature = ed.sign(pair.privateKeyBytes, context, data)
val ok = ed.verify(pair.publicKeyBytes, context, data, signature)
val sig = keyStore.sign("ed-key", context, data)
```

What changed:

- `sign` and `verify` need `contextBytes`, and it must not be empty. The signed message is now `label`, `contextBytes` and `data`, each with a length in front. **Signatures from 3.x do not verify, and signatures from 4.0.0 do not verify in 3.x or in a plain Ed25519 verifier that signs only `data`.** A server must build the same message before it verifies.
- `verify` is stricter. It throws `INVALID_KEY` for a public key that is not canonical or is a small-order point, and it returns `false` for a signature with a small-order `R`. A signature whose `S` half is not smaller than the group order was already refused.
- `generateKey` of `CryptoVaultED25519AndroidKeyStore` throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you want to replace one.
- The Keystore message limit of 16 KiB now counts the label, the context and the length fields, not only `data`.
- A new Keystore key can only sign.
- A device that cannot make Ed25519 keys in Keystore now throws `ALGORITHM_NOT_SUPPORTED`.
- New: `getKeyInfo` (`KeyProtectionLevel`) and `Ed25519KeyOptions(attestationChallenge = ...)`. `generateKey` takes `Ed25519KeyOptions` instead of `KeyProtection`: use `Ed25519KeyOptions(KeyProtection(...))`.

### RSA

`CryptoVaultRSA` and `CryptoVaultRSAAndroidKeyStore` are gone. They are replaced by one pair of classes for each job: `CryptoVaultRSAOAEP` and `CryptoVaultRSAOAEPAndroidKeyStore` to encrypt, `CryptoVaultRSAPSS` and `CryptoVaultRSAPSSAndroidKeyStore` to sign.

```kotlin
// 3.1.0
val cipher = rsa.encrypt(pair.publicKeyBytes, data)
val plain = rsa.decrypt(pair.privateKeyBytes, cipher)
val signature = rsa.sign(pair.privateKeyBytes, data)
val ok = rsa.verify(pair.publicKeyBytes, data, signature)

// 4.0.0: two classes, and a context for every call
val payload = CryptoVaultRSAOAEP.create().encrypt(pair.publicKeyBytes, data, aad)
val plain = CryptoVaultRSAOAEP.create().decrypt(pair.privateKeyBytes, payload, aad)
val signature = CryptoVaultRSAPSS.create().sign(signingPair.privateKeyBytes, context, data)
val ok = CryptoVaultRSAPSS.create().verify(signingPair.publicKeyBytes, context, data, signature)
```

What changed:

- **Encryption is hybrid.** RSA no longer encrypts your data. It wraps a new AES-256 key, and the data is encrypted with that key. The payload is `version | wrapped key | AES payload`. **3.x payloads cannot be opened by 4.0.0, and 4.0.0 payloads cannot be opened by a recipient that expects plain RSA-OAEP of the data.** The recipient must follow the contract in [RSA](#rsa). The size limit of RSA-OAEP no longer applies: a message holds up to 16 MiB.
- `encrypt` and `decrypt` need `aadBytes`, and it must not be empty. Both sides must use the same bytes.
- `sign` and `verify` need `contextBytes`, and it must not be empty. The signed message is now `label`, `contextBytes` and `data`, each with a length in front. **Signatures from 3.x do not verify, and signatures from 4.0.0 do not verify in 3.x or in a plain RSA-PSS verifier that signs only `data`.**
- `RSAEncryptionPadding`, `RSASignaturePadding` and PKCS#1 v1.5 are gone, for encryption and for signatures. OAEP (SHA-256, MGF1 with SHA-1) and PSS (SHA-256, MGF1 with SHA-256, 32-byte salt) are the only schemes.
- One key has one job. A 3.x Keystore key could encrypt and sign; 4.0.0 Keystore keys cannot. Make a key for each job with a different alias.
- The default key size is 3072 bits, not 2048. `RSAKeyOptions` is now `RSAKeyOptions(keySize, fallbackKeySize, protection, attestationChallenge)`. With the default, a device that cannot make a 3072-bit key makes a 2048-bit key. Pass `fallbackKeySize = null` to fail instead.
- A public key outside 2048 to 4096 bits or with an exponent other than 65537 gives `INVALID_KEY`.
- `generateKey` of the Keystore classes throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you want to replace one.
- Every failure to decrypt gives `INTEGRITY_CHECK_FAILED` with the same message.
- New: `getKeyInfo` returns `RSAKeyInfo(keySize, protectionLevel)`.

## Upgrading to 3.1.0

**You need to change your code if you call `deriveAESKey`.** It no longer has a default `infoBytes`.

```kotlin
// 3.0.0
vault.deriveAESKey(alias, peerPublicKey)

// 3.1.0, giving the same key as before
vault.deriveAESKey(alias, peerPublicKey, infoBytes = "CryptoVaultX25519-AES-256-GCM".toByteArray())
```

To get the same keys as 3.0.0, pass the old value:

| Class | Old default |
|---|---|
| `CryptoVaultEC`, `CryptoVaultECAndroidKeyStore` | `CryptoVaultEC-AES-256-GCM` |
| `CryptoVaultX25519AndroidKeyStore` | `CryptoVaultX25519-AES-256-GCM` |

`encrypt` and `decrypt` (ECIES) are unchanged.

The Keystore methods that need API 31 or 33 now have `@RequiresApi`. If you call one without a version check, lint reports a `NewApi` error:

```kotlin
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
    x25519KeyStore.generateKey("session")
} else {
    x25519.generateKey()
}
```

## Upgrading to 3.0.0

This release is not source compatible.

- Keystore methods take an alias instead of `SecretKey`, `PrivateKey`, `PublicKey` or `KeyPair`. Software methods take and return bytes.
- `KeyGenParameterSpec` lambdas and `AlgorithmParameterSpec` overloads are replaced by `AESKeyOptions`, `RSAKeyOptions` and `KeyProtection`. A caller-chosen AES IV is no longer possible.
- Mode and padding strings are enums.
- `generateSignature` / `verifySignature` are now `sign` / `verify`, and `verify` takes `(key, data, signature)`.
- Software RSA signatures default to PSS instead of PKCS#1 v1.5.
- Ed25519 and X25519 public keys are 32 raw bytes.
- `CryptoVaultException` extends `Exception` and has an enum `code`.
- Vault classes can no longer be subclassed. The `domain.contracts` package is gone.
- BouncyCastle and SpongyCastle are no longer dependencies. Add them yourself if your app relied on getting them from this library.

---

## ProGuard / R8

No extra rules are needed. The library ships no keep rules because it uses no reflection.

## License

Apache License 2.0
