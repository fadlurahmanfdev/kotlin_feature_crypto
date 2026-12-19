# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Android Kotlin cryptography SDK for AES, RSA, EC, Ed25519, X25519 and HPKE. Keys can be held by your code or kept inside Android Keystore (TEE or StrongBox).

- **Min SDK:** 24
- **Version:** `4.0.0`
- **Dependencies:** `androidx.annotation`, [Tink](https://github.com/tink-crypto/tink-java) (software Ed25519, X25519 and HPKE)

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
| Encrypt to someone's public key | `CryptoVaultHPKE` (best), `CryptoVaultEC` (ECIES) or `CryptoVaultRSA` |
| Sign data on this device | `CryptoVaultECAndroidKeyStore`, `CryptoVaultRSAAndroidKeyStore` or `CryptoVaultED25519AndroidKeyStore` |
| Check a signature from anyone | `CryptoVaultEC`, `CryptoVaultRSA` or `CryptoVaultED25519` |
| Agree on one shared key with a peer | `CryptoVaultX25519` or `CryptoVaultEC` (`deriveAESKey`) |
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
| `api.rsa.CryptoVaultRSA` | yours | `generateKey`, `encrypt`, `decrypt`, `sign`, `verify` |
| `api.rsa.CryptoVaultRSAAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `encrypt`, `decrypt`, `sign`, `verify` |
| `api.ec.CryptoVaultEC` | yours | `generateKey`, `sign`, `verify`, `encrypt`, `decrypt`, `deriveAESKey` |
| `api.ec.CryptoVaultECAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `sign`, `verify`, `deriveAESKey` (API 31) |
| `api.ed25519.CryptoVaultED25519` | yours | `generateKey`, `sign`, `verify` |
| `api.ed25519.CryptoVaultED25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `sign`, `verify` |
| `api.x25519.CryptoVaultX25519` | yours | `generateKey`, `deriveAESKey` |
| `api.x25519.CryptoVaultX25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `deriveAESKey` |
| `api.hpke.CryptoVaultHPKE` | yours | `isSupported`, `generateKey`, `encrypt`, `decrypt` |
| `api.CryptoVaultKeyManager` | Keystore | `isStrongBoxSupported`, `isKeyExist`, `deleteKey` |
| `api.CryptoVaultCertificateManager` | Keystore | `getCertificate`, `getCertificateChain`, `getCertificateAlias` |

Methods that need a newer Android are marked with `@RequiresApi`. Lint reports an error if you call them without checking the version, and on an older device they throw `ALGORITHM_NOT_SUPPORTED`.

| Methods | Android |
|---|---|
| `CryptoVaultX25519AndroidKeyStore`: `generateKey`, `getPublicKey`, `deriveAESKey` | 13 (API 33) |
| `CryptoVaultED25519AndroidKeyStore`: `generateKey`, `getPublicKey`, `sign`, `verify` | 13 (API 33) |
| `CryptoVaultECAndroidKeyStore`: `deriveAESKey` | 12 (API 31) |

Every Keystore vault also has `isKeyExist` and `deleteKey`. For `CryptoVaultAESAndroidKeyStore`, `generateKey` throws `KEY_ALREADY_EXISTS` when the alias is taken. For the other Keystore vaults, `generateKey` replaces any key already stored under the alias.

## Key and data formats

| Algorithm | Public key | Private key (software) | Signature |
|---|---|---|---|
| AES | | 32 raw bytes | |
| RSA | X.509 DER | PKCS#8 DER | PSS (default) or PKCS#1 v1.5, SHA-256 |
| EC P-256 | X.509 DER | PKCS#8 DER | ECDSA SHA-256, DER |
| Ed25519 | 32 raw bytes | 32-byte seed | 64 bytes |
| X25519 | 32 raw bytes | 32 raw bytes | |
| HPKE X25519 | 32 raw bytes | 32 raw bytes | |
| HPKE X-Wing | 1216 raw bytes | 32-byte seed | |

- **AES:** AES-256-GCM only, with a 12-byte nonce and a 16-byte tag. The nonce is made for you. `encrypt` returns one payload: `[1-byte version, now 1][12-byte nonce][cipher text][16-byte tag]`. Keep the whole payload. `decrypt` takes it back with the same `aadBytes`. One message holds at most 16 MiB.
- **RSA encryption:** `OAEP_SHA256` (default, MGF1 with SHA-1) or `PKCS1`.
- **ECIES** (`CryptoVaultEC.encrypt`): `[4-byte big-endian length][ephemeral public key][12-byte IV][ciphertext and tag]`, AES-256-GCM.
- **`deriveAESKey`:** key agreement followed by HKDF-SHA256, returning 32 bytes. `infoBytes` is required and must not be empty: it is your app's own label for what the key is for, such as `com.example.chat/v1/session-key`. Both sides must pass the same `saltBytes` and `infoBytes`. The raw shared secret is never returned.

## Usage

```kotlin
// AES key in Android Keystore
val aes = CryptoVaultAESAndroidKeyStore.create()
aes.generateKey("notes", AESKeyOptions(protection = KeyProtection(userAuthenticationValiditySeconds = 30)))
val aad = "com.example.notes/v1/note".toByteArray() // what the message is for, same on both sides
val payload = aes.encrypt("notes", "secret".toByteArray(), aad)
val plain = aes.decrypt("notes", payload, aad)

// Sign in the Keystore, verify anywhere
val ec = CryptoVaultECAndroidKeyStore.create()
val publicKey = ec.generateKey("signing")
val signature = ec.sign("signing", data)
CryptoVaultEC.create().verify(publicKey, data, signature)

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

```kotlin
// Your own key
val rsa = CryptoVaultRSA.create()
val pair = rsa.generateKey()                      // 2048 bits; 3072 and 4096 are also allowed
val cipher = rsa.encrypt(pair.publicKeyBytes, "secret".toByteArray())
val plain = rsa.decrypt(pair.privateKeyBytes, cipher)

val signature = rsa.sign(pair.privateKeyBytes, "data".toByteArray())
val ok = rsa.verify(pair.publicKeyBytes, "data".toByteArray(), signature)

// Key inside Android Keystore
val vault = CryptoVaultRSAAndroidKeyStore.create()
val publicKey = vault.generateKey("rsa-key")      // share this public key
val sealed = CryptoVaultRSA.create().encrypt(publicKey, "secret".toByteArray())
val opened = vault.decrypt("rsa-key", sealed)
```

Use the same padding on both sides. For a Keystore key, the padding must match what you chose in `RSAKeyOptions`.

### EC (P-256)

```kotlin
// Sign in the Keystore, verify anywhere
val keyStore = CryptoVaultECAndroidKeyStore.create()
val publicKey = keyStore.generateKey("signing")
val signature = keyStore.sign("signing", "data".toByteArray())
val ok = CryptoVaultEC.create().verify(publicKey, "data".toByteArray(), signature)

// Encrypt to a public key (ECIES)
val ec = CryptoVaultEC.create()
val recipient = ec.generateKey()
val cipher = ec.encrypt(recipient.publicKeyBytes, "secret".toByteArray())
val plain = ec.decrypt(recipient.privateKeyBytes, cipher)

// Agree on a key with a peer (both sides pass the same info)
val info = "com.example.chat/v1/session-key".toByteArray()
val sessionKey = ec.deriveAESKey(recipient.privateKeyBytes, peerPublicKey, infoBytes = info)
```

### Ed25519

```kotlin
val ed = CryptoVaultED25519.create()
val pair = ed.generateKey()
val signature = ed.sign(pair.privateKeyBytes, "data".toByteArray())   // 64 bytes
val ok = ed.verify(pair.publicKeyBytes, "data".toByteArray(), signature)

// Keystore key, Android 13 and above
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
    val vault = CryptoVaultED25519AndroidKeyStore.create()
    val publicKey = vault.generateKey("ed-key")
    val sig = vault.sign("ed-key", "data".toByteArray())              // data up to 16 KiB
    ed.verify(publicKey, "data".toByteArray(), sig)
}
```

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

Use HPKE to **encrypt data to someone's public key**. Only the holder of the private key can read it. This is [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) in base mode, with HKDF-SHA256 and AES-256-GCM, built on Tink.

```kotlin
val hpke = CryptoVaultHPKE.create()
val suite = HPKESuite.X25519
val info = "com.example.chat/v1/message".toByteArray()

// Recipient: create a key pair once and share only the public key.
val recipient = hpke.generateKey(suite)

// Sender: needs only the public key.
val payload = hpke.encrypt(recipient.publicKeyBytes, "secret".toByteArray(), info, suite)

// Recipient: decrypt.
val plain = hpke.decrypt(recipient, payload, info, suite)
```

- A new ephemeral key is made inside every `encrypt` call. You never handle it.
- The recipient's private key is bytes, so store it encrypted. Android Keystore keys cannot be used with HPKE.
- `infoBytes` is required. Sender and recipient must use the same bytes and the same suite.
- HPKE does not prove who sent a message. Sign it, for example with Ed25519, if you need that.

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
| `INVALID_KEY_SIZE` | RSA allows 2048, 3072 or 4096 | Use an allowed size |
| `INVALID_KEY_ALIAS` | The alias is blank | Pass a non-blank alias |
| `INVALID_KEY` | Key bytes could not be parsed | Check the key format table above |
| `INVALID_ARGUMENT` | Another argument is out of range, or the input is malformed | Read the exception message |
| `KEY_PERMANENTLY_INVALIDATED` | The key can never be used again (for example the screen lock was removed) | Call `deleteKey`, then generate the key again. Data made with the old key is lost |
| `USER_NOT_AUTHENTICATED` | The key needs a recent unlock | Authenticate the user, then retry |
| `INTEGRITY_CHECK_FAILED` | AES or HPKE data was changed or is malformed, or the key or `aadBytes` (AES) or `infoBytes` (HPKE) is wrong. The reason is never said, on purpose | Treat the data as not trusted |
| `KEY_ALREADY_EXISTS` | A key already exists under the alias (`CryptoVaultAESAndroidKeyStore.generateKey`) | Use another alias, or call `deleteKey` first if you accept losing the old key |
| `KEY_TYPE_MISMATCH` | The alias holds another type of key | Use another alias, or delete the key first |
| `KEY_NOT_FOUND` | Nothing is stored under the alias | Call `generateKey` first |
| `ALGORITHM_NOT_SUPPORTED` | The Android version is too old | Check the version, or use the software class |
| `UNKNOWN` | Anything else | Read `cause` |

`verify` returns `false` for a signature that does not match.

## Upgrading to 4.0.0

This release changes AES only, and it is not source compatible. **Data that 3.x made with AES cannot be read by 4.0.0.** Read it with 3.x, then encrypt it again with 4.0.0 before you update the library. ECIES, HPKE and the other algorithms are unchanged, and `CryptoVaultEC.encrypt` output is the same as before.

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
