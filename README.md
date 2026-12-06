# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Android Kotlin cryptography SDK for AES, RSA, EC, ED25519, and X25519. Keys can be generated in software or inside Android Keystore (TEE / StrongBox when supported). Ed25519 and X25519 Keystore keys require API 33 and are not available in StrongBox.

- **Min SDK:** 24
- **Current version:** `2.0.0`
- **Maven coordinates:** `com.fadlurahmanfdev:crypto_vault:2.0.0`

## Installation

```kotlin
// build.gradle.kts
dependencies {
    implementation("com.fadlurahmanfdev:crypto_vault:2.0.0")
}
```

## Package structure

Library code consumers use lives under `com.fadlurahmanfdev.crypto_vault`:

| Package | Purpose |
|---------|---------|
| `api` | Helpers: `CryptoVaultKeyManager`, `CryptoVaultCertificateManager` |
| `api.aes` | `CryptoVaultAES`, `CryptoVaultAESAndroidKeyStore` |
| `api.rsa` | `CryptoVaultRSA`, `CryptoVaultRSAAndroidKeyStore` |
| `api.ec` | `CryptoVaultEC`, `CryptoVaultECAndroidKeyStore` |
| `api.ed25519` | `CryptoVaultED25519`, `CryptoVaultED25519AndroidKeyStore` |
| `api.x25519` | `CryptoVaultX25519AndroidKeyStore` |
| `exception` | `CryptoVaultException` |
| `model` | `EncryptedData`, `CryptoVaultKeyPair` |

`internal` and `domain.contracts` are for library internals / advanced injection. Prefer the `api` classes.

Recommended imports:

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAES
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException
import com.fadlurahmanfdev.crypto_vault.model.EncryptedData
```

Most vault classes are `open` so you can extend them. Create instances with `ClassName.create()`.

## Exception handling

Public APIs throw `CryptoVaultException` on failure. Use `e.code` to handle known cases.

```kotlin
import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException

try {
    // vault call
} catch (e: CryptoVaultException) {
    when (e.code) {
        "STRONG_BOX_NOT_SUPPORTED" -> { /* retry with strongBoxBacked = false */ }
        "INTEGRITY_CHECK_FAILED" -> { /* data was changed or wrong key/IV */ }
        else -> throw e
    }
}
```

### All exception codes

| Code | Meaning |
|------|---------|
| `STRONG_BOX_NOT_SUPPORTED` | StrongBox was requested but this device does not support it |
| `INVALID_KEY_SIZE` | Key size is not allowed (AES: 128/256; RSA: 2048/3072/4096) |
| `INVALID_KEY_ALIAS` | Keystore alias string is blank |
| `KEY_PERMANENTLY_INVALIDATED` | Keystore key was invalidated (for example biometrics changed); make a new key |
| `USER_NOT_AUTHENTICATED` | Keystore key needs user auth (PIN / biometric) before use |
| `INTEGRITY_CHECK_FAILED` | GCM check failed (ciphertext/IV changed, or wrong key) |
| `INVALID_BLOCK_MODE` | AES call used a block mode this helper cannot map (often not GCM/CBC) |
| `KEY_TYPE_MISMATCH` | Keystore alias exists but is not the expected key type |
| `KEY_NOT_FOUND` | Keystore alias missing, or key material not found |
| `ALGORITHM_NOT_SUPPORTED` | Algorithm needs a newer Android version (Ed25519 / X25519 Keystore need API 33) |
| `UNKNOWN` | Other crypto / Keystore failure |
| `UNSUPPORTED_EC_TRANSFORMATION` | Legacy EC transformation error (kept for compatibility) |

Each algorithm section below lists which codes that API can throw.

---

## AES

| Class | Key type |
|-------|----------|
| `CryptoVaultAES` | Software AES key (exportable, lives in app memory) |
| `CryptoVaultAESAndroidKeyStore` | Android Keystore AES key (not exportable, TEE / StrongBox) |

**Defaults:** AES-256, `blockMode = "GCM"`, `padding = "NoPadding"`, Cipher-made IV.

`blockMode` and `padding` are plain strings for the JCA form `AES/{blockMode}/{padding}`.

### Software key (`CryptoVaultAES`)

Prefer Keystore when the key should never leave the device. With software keys you must store key bytes safely yourself.

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keySize` | AES key size in bits | `256` (default), `128` |
| `keyBytes` (`parseKey`) | Raw AES key | 16 bytes (AES-128) or 32 bytes (AES-256) |
| `plainText` | Text to encrypt (UTF-8 inside vault) | Any string |
| `plainTextBytes` | Bytes to encrypt (custom-IV overload) | Any byte array |
| `blockMode` | JCA mode segment | Prefer `"GCM"`. Also `"CBC"`, `"CTR"`, … |
| `padding` | JCA padding segment | Prefer `"NoPadding"` with GCM. For CBC often `"PKCS7Padding"` |
| `ivSizeBytes` (GCM spec) | IV length | Default `12` |
| `tagLengthBits` (GCM spec) | GCM tag length | Default `128` |
| `ivSizeBytes` (CBC IV) | IV length | Default `16` |
| `algorithmParameterSpec` | Custom IV / GCM params | `GCMParameterSpec` or `IvParameterSpec` |

```kotlin
val aes = CryptoVaultAES.create()
val secretKey = aes.generateKey() // or generateKey(keySize = 128)

val encrypted: EncryptedData = aes.encrypt(
    secretKey = secretKey,
    plainText = "Passw0rd!",
)
val decrypted: ByteArray = aes.decrypt(
    secretKey = secretKey,
    encryptedBytes = encrypted.encryptedBytes,
    ivBytes = encrypted.ivBytes,
)

// Custom IV / GCM tag
val gcmSpec = aes.generateGCMParameterSpec()
val cipherOnly = aes.encrypt(
    secretKey = secretKey,
    plainTextBytes = "Passw0rd!".toByteArray(Charsets.UTF_8),
    algorithmParameterSpec = gcmSpec,
)
val plainAgain = aes.decrypt(
    secretKey = secretKey,
    encryptedBytes = cipherOnly,
    algorithmParameterSpec = gcmSpec,
)
```

Import an existing key with `parseKey(keyBytes)`.

#### Possible exceptions

| Code | When |
|------|------|
| `INVALID_KEY_SIZE` | `keySize` is not 128 or 256 |
| `INTEGRITY_CHECK_FAILED` | GCM ciphertext or IV was changed |
| `INVALID_BLOCK_MODE` | IV-only decrypt used a mode other than GCM/CBC |
| `UNKNOWN` | Other generate / encrypt / decrypt failure |

### Android Keystore key (`CryptoVaultAESAndroidKeyStore`)

Key material never leaves Keystore. Same alias generated again replaces the old key.

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keyStoreAlias` | Unique Keystore name | Non-blank string |
| `keySize` | AES key size in bits | `256` (default), `128` |
| `blockMode` | Must match key + encrypt/decrypt | Prefer `"GCM"` |
| `padding` | Must match key + encrypt/decrypt | Prefer `"NoPadding"` with GCM |
| `strongBoxBacked` | Ask for StrongBox (API 28+) | `false` (default), `true` |
| `keyGenParameterSpecBuilder` | Extra Keystore options | Lambda on `KeyGenParameterSpec.Builder` |
| `plainTextBytes` | Data to encrypt | Any byte array |
| `encryptedBytes` / `ivBytes` | From `EncryptedData` | Keep both together |

```kotlin
val aes = CryptoVaultAESAndroidKeyStore.create()
val secretKey = aes.generateKey(keyStoreAlias = "example_aes")

val strongBoxKey = aes.generateKey(
    keyStoreAlias = "example_aes_strongbox",
    strongBoxBacked = true,
) {
    setUserAuthenticationRequired(true)
}

val loaded = aes.getKey(keyStoreAlias = "example_aes")
    ?: aes.generateKey(keyStoreAlias = "example_aes")

val encrypted = aes.encrypt(
    secretKey = secretKey,
    plainTextBytes = "Passw0rd!".toByteArray(Charsets.UTF_8),
)
val plainTextBytes = aes.decrypt(
    secretKey = secretKey,
    encryptedBytes = encrypted.encryptedBytes,
    ivBytes = encrypted.ivBytes,
)
```

Keystore encrypt always uses a Cipher-made IV (you cannot pass your own IV).

#### Possible exceptions

| Code | When |
|------|------|
| `INVALID_KEY_ALIAS` | `keyStoreAlias` is blank |
| `INVALID_KEY_SIZE` | `keySize` is not 128 or 256 |
| `STRONG_BOX_NOT_SUPPORTED` | `strongBoxBacked = true` but StrongBox is missing |
| `KEY_PERMANENTLY_INVALIDATED` | Key was invalidated |
| `USER_NOT_AUTHENTICATED` | Key needs user auth first |
| `INTEGRITY_CHECK_FAILED` | GCM data was changed or wrong key |
| `INVALID_BLOCK_MODE` | Decrypt mode is not GCM/CBC for this helper |
| `UNKNOWN` | Other Keystore / cipher failure |

---

## RSA

| Class | Use when |
|-------|----------|
| `CryptoVaultRSA` | Software RSA key pair (exportable) |
| `CryptoVaultRSAAndroidKeyStore` | Keystore RSA key pair (private key stays on device) |

**Defaults:** 2048-bit keys; encrypt/decrypt `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`; software sign `SHA256withRSA`; Keystore sign `SHA256withRSA/PSS`.

### Software key (`CryptoVaultRSA`)

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keySize` | RSA key size in bits | `2048` (default), `3072`, `4096` |
| `publicKey` / `privateKey` | Key objects | From `generateKey`, `parsePublicKey`, `parsePrivateKey` |
| `publicKeyBytes` | X.509 public key bytes | From `key.public.encoded` |
| `privateKeyBytes` | PKCS#8 private key bytes | From `key.private.encoded` |
| `plainTextBytes` | Data to encrypt or sign | Must fit RSA size limits for that padding |
| `blockMode` | JCA mode segment | Prefer `"ECB"` |
| `padding` | JCA cipher padding | Prefer `"OAEPWithSHA-256AndMGF1Padding"` |
| `signatureAlgorithm` | JCA signature name | Prefer `"SHA256withRSA"` |
| `algorithmParameterSpec` | Extra cipher params | For example `OAEPParameterSpec` |

```kotlin
val rsa = CryptoVaultRSA.create()
val keyPair = rsa.generateKey()

val encryptedBytes = rsa.encrypt(
    publicKey = keyPair.public,
    plainTextBytes = "Passw0rd!".toByteArray(Charsets.UTF_8),
)
val decrypted = rsa.decrypt(
    privateKey = keyPair.private,
    encryptedBytes = encryptedBytes,
)

val signatureBytes = rsa.sign(
    privateKey = keyPair.private,
    plainTextBytes = "Passw0rd!".toByteArray(Charsets.UTF_8),
)
val isValid = rsa.verify(
    publicKey = keyPair.public,
    signatureBytes = signatureBytes,
    plainTextBytes = "Passw0rd!".toByteArray(Charsets.UTF_8),
)
```

#### Possible exceptions

| Code | When |
|------|------|
| `INVALID_KEY_SIZE` | `keySize` is not 2048, 3072, or 4096 |
| `UNKNOWN` | Other generate / parse / encrypt / decrypt / sign / verify setup failure |

`verify` returns `false` only when the signature does not match. Setup errors throw `UNKNOWN`.

### Android Keystore key (`CryptoVaultRSAAndroidKeyStore`)

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keyStoreAlias` | Unique Keystore name | Non-blank string |
| `keySize` | RSA size in bits | `2048` (default), `3072`, `4096` |
| `encryptionPaddings` | Keystore encryption paddings | Default `OAEPPadding`. Also `"PKCS1Padding"` |
| `signaturePaddings` | Keystore signature paddings | Default `PSS`. Also `"PKCS1"` |
| `digests` | Allowed digests | Default `SHA-256`, `SHA-512` |
| `strongBoxBacked` | Ask for StrongBox | `false` (default), `true` |
| `signatureAlgorithm` | Sign / verify algorithm | Prefer `"SHA256withRSA/PSS"` with default keys |
| `blockMode` / `padding` | Cipher segments | Prefer `"ECB"` + `"OAEPWithSHA-256AndMGF1Padding"` |

```kotlin
val rsa = CryptoVaultRSAAndroidKeyStore.create()
val keyPair = rsa.generateKey(keyStoreAlias = "example_rsa")

val privateKey = rsa.getPrivateKey("example_rsa")
    ?: rsa.generateKey(keyStoreAlias = "example_rsa").private
val publicKey = rsa.getPublicKey("example_rsa")!!

val encryptedBytes = rsa.encrypt(
    publicKey = publicKey,
    plainTextBytes = "Passw0rd!".toByteArray(Charsets.UTF_8),
)
val plainTextBytes = rsa.decrypt(
    privateKey = privateKey,
    encryptedBytes = encryptedBytes,
)
```

#### Possible exceptions

| Code | When |
|------|------|
| `INVALID_KEY_ALIAS` | `keyStoreAlias` is blank |
| `INVALID_KEY_SIZE` | `keySize` is not 2048, 3072, or 4096 |
| `STRONG_BOX_NOT_SUPPORTED` | StrongBox requested but missing |
| `KEY_PERMANENTLY_INVALIDATED` | Key was invalidated |
| `USER_NOT_AUTHENTICATED` | Key needs user auth first |
| `UNKNOWN` | Other Keystore / cipher / signature failure |

---

## EC (Elliptic Curve)

| Class | Use when |
|-------|----------|
| `CryptoVaultEC` | Software P-256: ECDSA, ECIES encrypt/decrypt, ECDH |
| `CryptoVaultECAndroidKeyStore` | Keystore P-256: ECDSA/ECDH only (no ECIES envelope API) |

**Defaults:** NIST P-256 (`secp256r1`); sign `SHA256withECDSA`; ECIES uses ephemeral ECDH → HKDF-SHA256 → AES-256-GCM via `CryptoVaultAES`.

### Software (`CryptoVaultEC`)

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `privateKeyBytes` | PKCS#8 EC private key | `key.private.encoded` |
| `publicKeyBytes` | X.509 EC public key | `key.public.encoded` |
| `plainTextBytes` | Data to sign or encrypt | Any byte array |
| `signatureAlgorithm` | JCA ECDSA name | Prefer `"SHA256withECDSA"` |
| `recipientPublicKeyBytes` | Who can decrypt (ECIES) | Recipient X.509 public key |
| `recipientPrivateKeyBytes` | Who decrypts (ECIES) | Matching PKCS#8 private key |
| `encryptedBytes` | Full ECIES envelope | Output of `encrypt` (not ciphertext alone) |
| `ephemeralPrivateKeyBytes` | Local private key (ECDH) | PKCS#8 |
| `recipientPublicKeyBytes` (ECDH) | Remote public key | X.509 |
| `sharedSecretBytes` | ECDH output | From `generateSharedSecret` |
| `saltBytes` | HKDF salt | Default empty. Same on both sides |
| `infoBytes` | HKDF context | Default `"CryptoVaultEC-AES-256-GCM"` UTF-8 |

ECIES envelope layout:
`[4-byte big-endian ephemeral public key length][ephemeral public key][12-byte IV][ciphertext+tag]`.

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultEC

val ec = CryptoVaultEC.create()
val key = ec.generateKey()
val plainTextBytes = "Passw0rd!".toByteArray()

// Sign
val signatureBytes = ec.generateSignature(
    privateKeyBytes = key.private.encoded,
    plainTextBytes = plainTextBytes,
)
val isValid = ec.verifySignature(
    publicKeyBytes = key.public.encoded,
    signatureBytes = signatureBytes,
    plainTextBytes = plainTextBytes,
)

// ECIES (encrypt to a public key)
val encryptedBytes = ec.encrypt(
    recipientPublicKeyBytes = key.public.encoded,
    plainTextBytes = plainTextBytes,
)
val decryptedBytes = ec.decrypt(
    recipientPrivateKeyBytes = key.private.encoded,
    encryptedBytes = encryptedBytes,
)

// ECDH + HKDF, then AES yourself
val alice = ec.generateKey()
val bob = ec.generateKey()
val shared = ec.generateSharedSecret(
    ephemeralPrivateKeyBytes = alice.private.encoded,
    recipientPublicKeyBytes = bob.public.encoded,
)
val aesKey = ec.deriveAESKey(sharedSecretBytes = shared)
```

#### Possible exceptions

| Code | When |
|------|------|
| `INTEGRITY_CHECK_FAILED` | ECIES decrypt: GCM data was changed |
| `UNKNOWN` | Bad keys, bad envelope, or other crypto failure |

`verifySignature` returns `false` for a bad signature. Setup errors throw `UNKNOWN`.

### Android Keystore (`CryptoVaultECAndroidKeyStore`)

No `encrypt`/`decrypt` here (private key is not exportable). Use ECDH + `deriveAESKey` + `CryptoVaultAES`.

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keyStoreAlias` | Unique Keystore name | Non-blank string |
| `strongBoxBacked` | Ask for StrongBox | `false` (default), `true` |
| `keyGenParameterSpecBuilder` | Extra Keystore options | Lambda on builder |
| `ephemeralPrivateKey` / `recipientPublicKey` | ECDH key objects | From `generateKey` / `getKey` |
| `sharedSecretBytes` / `saltBytes` / `infoBytes` | Same as software HKDF | Same defaults |

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore

val ecKs = CryptoVaultECAndroidKeyStore.create()
val key = ecKs.generateKey(keyStoreAlias = "example_ec")
val loaded = ecKs.getKey("example_ec")
```

#### Possible exceptions

| Code | When |
|------|------|
| `KEY_NOT_FOUND` | Alias missing in `getKey` |
| `KEY_TYPE_MISMATCH` | Alias exists but is not EC |
| `STRONG_BOX_NOT_SUPPORTED` | StrongBox requested but missing |
| `UNKNOWN` | Other Keystore / ECDH / HKDF failure |

---

## ED25519

Software ED25519 signing via BouncyCastle. Keys are raw bytes in `CryptoVaultKeyPair` (not JCA `KeyPair`).

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `privateKeyBytes` | Raw ED25519 private key | From `generateKey().privateKeyBytes` |
| `publicKeyBytes` | Raw ED25519 public key | From `generateKey().publicKeyBytes` |
| `plainTextBytes` | Data to sign / verify | Any byte array |
| `signatureBytes` | Signature from `generateSignature` | Fixed-size ED25519 signature |

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519

val ed = CryptoVaultED25519.create()
val key = ed.generateKey()

val signatureBytes = ed.generateSignature(
    privateKeyBytes = key.privateKeyBytes,
    plainTextBytes = "Passw0rd!".toByteArray(),
)
val isValid = ed.verifySignature(
    publicKeyBytes = key.publicKeyBytes,
    plainTextBytes = "Passw0rd!".toByteArray(),
    signatureBytes = signatureBytes,
)
```

#### Possible exceptions

| Code | When |
|------|------|
| `UNKNOWN` | Generate / sign / verify setup failure |

`verifySignature` returns `false` for a bad signature (or some invalid key formats). Setup errors throw `UNKNOWN`.

### Android Keystore (`CryptoVaultED25519AndroidKeyStore`)

Ed25519 signing key inside Android Keystore. Requires API 33. The private key is not exportable. StrongBox does not support this curve; `strongBoxBacked = true` throws `STRONG_BOX_NOT_SUPPORTED`.

Signing input must be at most 16 KiB. The key purpose is `SIGN | VERIFY` only, with digest `NONE` because Ed25519 hashes internally.

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keyStoreAlias` | Unique Keystore name | Non-blank string |
| `strongBoxBacked` | Ask for StrongBox | Must stay `false` |
| `keyGenParameterSpecBuilder` | Extra Keystore options | Lambda on builder. Do not replace digest `NONE` |
| `privateKey` / `publicKey` | Keystore key objects | From `generateKey` / `getKey` |
| `plainTextBytes` | Data to sign / verify | At most 16384 bytes for `sign` |
| `signatureBytes` | Signature from `sign` | 64-byte Ed25519 signature |

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore

val edKs = CryptoVaultED25519AndroidKeyStore.create()
val key = edKs.generateKey(keyStoreAlias = "example_ed25519")
val signatureBytes = edKs.sign(
    privateKey = key.private,
    plainTextBytes = "Passw0rd!".toByteArray(),
)
val isValid = edKs.verify(
    publicKey = key.public,
    plainTextBytes = "Passw0rd!".toByteArray(),
    signatureBytes = signatureBytes,
)
```

#### Possible exceptions

| Code | When |
|------|------|
| `INVALID_KEY_ALIAS` | Alias is blank |
| `ALGORITHM_NOT_SUPPORTED` | Device is below API 33 |
| `STRONG_BOX_NOT_SUPPORTED` | `strongBoxBacked` is `true` |
| `KEY_NOT_FOUND` | Alias missing in `getKey` |
| `KEY_TYPE_MISMATCH` | Alias exists but is not Ed25519 |
| `KEY_PERMANENTLY_INVALIDATED` | Keystore key was invalidated |
| `USER_NOT_AUTHENTICATED` | Key needs user auth before use |
| `UNKNOWN` | Other Keystore failure, including input longer than 16 KiB |

`verify` returns `false` for a bad signature.

---

## X25519

Android Keystore X25519 key agreement. There is no software X25519 vault in this library. Requires API 33. X25519 keys cannot sign. StrongBox does not support this curve.

Do not use the raw shared secret as an encryption key. Call `deriveAESKey`, then encrypt with `CryptoVaultAES`.

#### Parameters

| Parameter | Meaning | Common / allowed values |
|-----------|---------|-------------------------|
| `keyStoreAlias` | Unique Keystore name | Non-blank string |
| `strongBoxBacked` | Ask for StrongBox | Must stay `false` |
| `keyGenParameterSpecBuilder` | Extra Keystore options | Lambda on builder |
| `privateKey` / `publicKey` | X25519 key objects | From `generateKey` / `getKey` |
| `sharedSecretBytes` | Output of `generateSharedSecret` | Pass to `deriveAESKey` |
| `saltBytes` / `infoBytes` | HKDF inputs | Default info is `"CryptoVaultX25519-AES-256-GCM"` |

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore

val x25519 = CryptoVaultX25519AndroidKeyStore.create()
val alice = x25519.generateKey(keyStoreAlias = "example_x25519_alice")
val bob = x25519.generateKey(keyStoreAlias = "example_x25519_bob")
val sharedSecret = x25519.generateSharedSecret(
    privateKey = alice.private,
    publicKey = bob.public,
)
val aesKey = x25519.deriveAESKey(sharedSecretBytes = sharedSecret)
```

#### Possible exceptions

| Code | When |
|------|------|
| `INVALID_KEY_ALIAS` | Alias is blank |
| `ALGORITHM_NOT_SUPPORTED` | Device is below API 33 |
| `STRONG_BOX_NOT_SUPPORTED` | `strongBoxBacked` is `true` |
| `KEY_NOT_FOUND` | Alias missing in `getKey` |
| `KEY_TYPE_MISMATCH` | Alias exists but is not X25519 |
| `KEY_PERMANENTLY_INVALIDATED` | Keystore key was invalidated |
| `USER_NOT_AUTHENTICATED` | Key needs user auth before use |
| `UNKNOWN` | Other Keystore / XDH / HKDF failure |

---

## Key manager (`CryptoVaultKeyManager`)

Shared helper for Keystore lookups across algorithms.

| Method | Purpose |
|--------|---------|
| `isSupportStrongBox(context)` | Device has StrongBox? (`false` below API 28) |
| `getKey(alias)` | Load a `SecretKey` by alias |
| `getKeyPair(alias)` | Load a `KeyPair` by alias |
| `isKeyExist(alias)` | Alias exists? |
| `deleteKey(alias)` | Delete alias entry |

#### Possible exceptions

| Code | When |
|------|------|
| `KEY_NOT_FOUND` | `getKeyPair` cannot find private/public material |

Other Keystore cast / access errors may still surface as normal JVM exceptions.

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager

val keys = CryptoVaultKeyManager.create()
val hasStrongBox = keys.isSupportStrongBox(context)
```

---

## Certificate manager (`CryptoVaultCertificateManager`)

Read certificates tied to Android Keystore entries.

| Method | Purpose |
|--------|---------|
| `getCertificateAlias(certificate)` | Alias for a given certificate |
| `getCertificate(alias)` | Certificate for an alias |
| `getCertificateChain(alias)` | Certificate chain for an alias |

```kotlin
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultCertificateManager

val certs = CryptoVaultCertificateManager.create()
val certificate = certs.getCertificate("example_rsa")
```

Failures usually come from the platform Keystore API (for example missing alias). Prefer checking `isKeyExist` first when you use `CryptoVaultKeyManager`.

---

## Models

### `EncryptedData`

Returned by AES encrypt paths that include an IV.

| Field | Meaning |
|-------|---------|
| `encryptedBytes` | Ciphertext (GCM includes the auth tag) |
| `ivBytes` | IV used for encrypt; required for decrypt; not secret |

### `CryptoVaultKeyPair`

Used by ED25519.

| Field | Meaning |
|-------|---------|
| `privateKeyBytes` | Raw private key |
| `publicKeyBytes` | Raw public key |

---

## Migration notes (v1.x → v2.0)

- Prefer `api.aes` / `api.rsa` / `api.ec` / `api.ed25519` / `api.x25519` packages and `ClassName.create()`.
- `CryptoVaultException` lives in `com.fadlurahmanfdev.crypto_vault.exception`.
- AES Keystore encrypt always uses a Cipher-made IV (no caller IV).
- EC software encrypt is ECIES-style (ephemeral ECDH + **HKDF-SHA256** + AES-GCM). Old v1 ECIES ciphertext is **not** compatible.
- Custom vault / old enum packages from older docs are removed; use the AES/RSA/EC/ED25519 APIs above.
- Signature verify returns the real boolean from `Signature.verify()` / ED25519 verify.

---

## Sample app

The `app` module shows every public vault feature. Run from Android Studio or:

```bash
./gradlew :app:installDebug
```

## License

Apache License 2.0
