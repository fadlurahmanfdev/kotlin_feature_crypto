# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Android Kotlin cryptography SDK for AES, RSA, EC, Ed25519 and X25519. Keys can be held by your code or kept inside Android Keystore (TEE or StrongBox).

- **Min SDK:** 24
- **Version:** `3.0.0`
- **Dependencies:** `androidx.annotation`, [Tink](https://github.com/tink-crypto/tink-java) (software Ed25519)

## Installation

```kotlin
dependencies {
    implementation("com.fadlurahmanfdev:crypto_vault:3.0.0")
}
```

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
| `api.x25519.CryptoVaultX25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `deriveAESKey` |
| `api.CryptoVaultKeyManager` | Keystore | `isStrongBoxSupported`, `isKeyExist`, `deleteKey` |
| `api.CryptoVaultCertificateManager` | Keystore | `getCertificate`, `getCertificateChain`, `getCertificateAlias` |

Every Keystore vault also has `isKeyExist` and `deleteKey`. `generateKey` replaces any key already stored under the alias.

## Key and data formats

| Algorithm | Public key | Private key (software) | Signature |
|---|---|---|---|
| AES | | 16 or 32 raw bytes | |
| RSA | X.509 DER | PKCS#8 DER | PSS (default) or PKCS#1 v1.5, SHA-256 |
| EC P-256 | X.509 DER | PKCS#8 DER | ECDSA SHA-256, DER |
| Ed25519 | 32 raw bytes | 32-byte seed | 64 bytes |
| X25519 | 32 raw bytes | Keystore only | |

- **AES:** `AESMode.GCM` (default) or `AESMode.CBC` with PKCS7. The IV is always generated for you. CBC is not authenticated.
- **RSA encryption:** `OAEP_SHA256` (default, MGF1 with SHA-1) or `PKCS1`.
- **ECIES** (`CryptoVaultEC.encrypt`): `[4-byte big-endian length][ephemeral public key][12-byte IV][ciphertext and tag]`, AES-256-GCM.
- **`deriveAESKey`:** key agreement followed by HKDF-SHA256, returning 32 bytes. Both sides must pass the same `saltBytes` and `infoBytes`. The raw shared secret is never returned.

## Usage

```kotlin
// AES key in Android Keystore
val aes = CryptoVaultAESAndroidKeyStore.create()
aes.generateKey("notes", AESKeyOptions(protection = KeyProtection(userAuthenticationValiditySeconds = 30)))
val encrypted = aes.encrypt("notes", "secret".toByteArray())
val plain = aes.decrypt("notes", encrypted.encryptedBytes, encrypted.ivBytes)

// Sign in the Keystore, verify anywhere
val ec = CryptoVaultECAndroidKeyStore.create()
val publicKey = ec.generateKey("signing")
val signature = ec.sign("signing", data)
CryptoVaultEC.create().verify(publicKey, data, signature)

// Agree on a key with a peer
val x25519 = CryptoVaultX25519AndroidKeyStore.create()
val myPublicKey = x25519.generateKey("session") // send this to the peer
val sessionKey = x25519.deriveAESKey("session", peerPublicKey)
CryptoVaultAES.create().encrypt(sessionKey, data)
```

The example above with `userAuthenticationValiditySeconds` needs the user to have authenticated, with `BiometricPrompt` or a device unlock, within the last 30 seconds. Keys that require authentication on **every** use are not supported.

## Errors

The public API throws only `CryptoVaultException`. Its `code` is a `CryptoVaultErrorCode`:

| Code | Meaning |
|---|---|
| `STRONG_BOX_NOT_SUPPORTED` | StrongBox is not available for this device or algorithm |
| `INVALID_KEY_SIZE` | AES allows 128 or 256, RSA 2048, 3072 or 4096 |
| `INVALID_KEY_ALIAS` | The alias is blank |
| `INVALID_KEY` | Key bytes could not be parsed |
| `INVALID_ARGUMENT` | Another argument is out of range, or the input is malformed |
| `KEY_PERMANENTLY_INVALIDATED` | Generate the key again |
| `USER_NOT_AUTHENTICATED` | Authenticate the user first |
| `INTEGRITY_CHECK_FAILED` | GCM data was changed, or the key is wrong |
| `KEY_TYPE_MISMATCH` | The alias holds another type of key |
| `KEY_NOT_FOUND` | Nothing is stored under the alias |
| `ALGORITHM_NOT_SUPPORTED` | The Android version is too old |
| `UNKNOWN` | Anything else; see `cause` |

`verify` returns `false` for a signature that does not match.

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

## Sample app

The `app` module shows every public vault feature. Run from Android Studio or:

```bash
./gradlew :app:installDebug
```

## License

Apache License 2.0
