# Crypto Vault

## 🙏 Support Me

If you find my apps, libraries, or plugins helpful and would like to support their development and maintenance, you can consider buying me a coffee:

- 🌍 [Support me on Ko-fi (Global)](https://ko-fi.com/fadlurahmanfdev)
- 🇮🇩 [Dukung saya di Trakteer (Indonesia)](https://trakteer.id/fadlurahmanfdev/tip)

---

Crypto Vault is a Kotlin library for encryption, signing and key agreement on Android. It covers AES, RSA, ECDSA and ECDH (P-256), Ed25519, X25519 and HPKE. You can hold the keys in your own code, or keep them inside Android Keystore (TEE or StrongBox).

- **Min SDK:** 24
- **Version:** `4.1.0`
- **Dependencies:** `androidx.annotation`, [Tink](https://github.com/tink-crypto/tink-java) (software Ed25519, X25519 and HPKE, and the P-256 key checks)

## Installation

```kotlin
dependencies {
    implementation("com.fadlurahmanfdev:crypto_vault:4.1.0")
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
| Encrypt to someone's public key | `CryptoVaultHPKE` (best), or `CryptoVaultRSAOAEP` to encrypt an AES key and `CryptoVaultAES` to encrypt the data |
| Decrypt a message that was encrypted for my RSA key, with a key that never leaves the device | `CryptoVaultRSAOAEPAndroidKeyStore` |
| Sign data on this device | `CryptoVaultECDSAAndroidKeyStore`, `CryptoVaultRSAPSSAndroidKeyStore` or `CryptoVaultED25519AndroidKeyStore` |
| Check a signature from anyone | `CryptoVaultECDSA`, `CryptoVaultRSAPSS` or `CryptoVaultED25519` |
| Agree on one shared key with a peer | `CryptoVaultX25519` (works on every Android version), or `CryptoVaultECDH` when the peer needs P-256, or the private key must live in StrongBox or in Keystore on Android 12. Both have a Keystore class (`deriveAESKey`) |
| Check or delete a Keystore key | `CryptoVaultKeyStoreManager` |
| Read a certificate of a Keystore key | `CryptoVaultCertificateManager` |

## Design

Every public call takes and returns plain values: `ByteArray`, `String`, `Boolean`, enums and small data classes. Keystore keys are referred to by alias. This lets a bridge such as a Flutter plugin with [Pigeon](https://pub.dev/packages/pigeon) expose the library without handling `java.security` objects.

The calls block, and Keystore operations can take noticeable time. Call them off the main thread.

Create each vault with `ClassName.create()`.

| Class | Keys | Operations |
|---|---|---|
| `api.encryption.CryptoVaultAES` | yours | `generateKey`, `encrypt`, `decrypt` |
| `api.encryption.CryptoVaultAESAndroidKeyStore` | Keystore | `generateKey`, `encrypt`, `decrypt`, `initEncrypt`, `initDecrypt` |
| `api.encryption.CryptoVaultRSAOAEP` | yours | `generateKey`, `encrypt`, `decrypt`, `derivePublicKey` |
| `api.encryption.CryptoVaultRSAOAEPAndroidKeyStore` | Keystore (API 35) | `generateKey`, `getPublicKey`, `getKeyInfo`, `encrypt`, `decrypt`, `initDecrypt` |
| `api.signing.CryptoVaultRSAPSS` | yours | `generateKey`, `sign`, `verify`, `derivePublicKey` |
| `api.signing.CryptoVaultRSAPSSAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify`, `initSign` |
| `api.signing.CryptoVaultECDSA` | yours | `generateKey`, `sign`, `verify`, `derivePublicKey` |
| `api.signing.CryptoVaultECDSAAndroidKeyStore` | Keystore | `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify`, `initSign` |
| `api.keyagreement.CryptoVaultECDH` | yours | `generateKey`, `deriveAESKey`, `derivePublicKey` |
| `api.keyagreement.CryptoVaultECDHAndroidKeyStore` | Keystore (API 31) | `generateKey`, `getPublicKey`, `getKeyInfo`, `deriveAESKey` |
| `api.keyagreement.CryptoVaultX25519` | yours | `generateKey`, `derivePublicKey`, `deriveAESKey` |
| `api.keyagreement.CryptoVaultX25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `getKeyInfo`, `deriveAESKey` |
| `api.signing.CryptoVaultED25519` | yours | `generateKey`, `sign`, `verify`, `derivePublicKey` |
| `api.signing.CryptoVaultED25519AndroidKeyStore` | Keystore (API 33) | `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify`, `initSign` |
| `api.hybrid.CryptoVaultHPKE` | yours | `isSupported`, `generateKey`, `encrypt`, `decrypt`, `derivePublicKey` |
| `api.CryptoVaultKeyStoreManager` | Keystore | `isStrongBoxSupported`, `isTeeSupported`, `isHardwareKeySupported`, `getKeyProtectionLevel`, `isKeyExist`, `deleteKey` |
| `api.CryptoVaultCertificateManager` | Keystore | `getCertificate`, `getCertificateChain`, `getCertificateAlias` |

Methods that need a newer Android are marked with `@RequiresApi`. Lint reports an error if you call them without checking the version, and on an older device they throw `ALGORITHM_NOT_SUPPORTED`.

| Methods | Android |
|---|---|
| `CryptoVaultED25519AndroidKeyStore`: `generateKey`, `getPublicKey`, `getKeyInfo`, `sign`, `verify` | 13 (API 33) |
| `CryptoVaultRSAOAEPAndroidKeyStore`: `generateKey`, `getPublicKey`, `getKeyInfo`, `encrypt`, `decrypt` | 15 (API 35) |
| `CryptoVaultECDHAndroidKeyStore`: `generateKey`, `getPublicKey`, `getKeyInfo`, `deriveAESKey` | 12 (API 31) |
| `CryptoVaultX25519AndroidKeyStore`: `generateKey`, `getPublicKey`, `getKeyInfo`, `deriveAESKey` | 13 (API 33) |

Every Keystore vault also has `isKeyExist` and `deleteKey`. In every Keystore vault, `generateKey` throws `KEY_ALREADY_EXISTS` when the alias is taken, so a key is never replaced by mistake, also when several threads call it at once. This does not cover two processes of one app that use the same alias. Call `deleteKey` first when you want to replace one.

## What the library does, and what your app does

If the algorithm needs something, the library handles it. Everything else belongs to your app.

Every app has its own contract, and two apps can have different ones. The library only shows how to run the algorithm in general. Your app chooses the parameters.

- **Flow (the library):** the steps the algorithm needs. It fixes the suite, makes the nonce, checks keys and input, and gives one error for every failure. It signs, encrypts and derives exactly the bytes you give it. It adds no label, version, header or field of its own.
- **Contract (your app):** what the bytes mean. The library works the same for every contract.

| Your app decides | Where you put it |
|---|---|
| What a signature covers: a label for the flow, a key ID, an identifier, a challenge or message ID, a time, the content | The bytes you pass to `sign` and `verify` |
| How a signature travels: raw `r\|s` or DER for ECDSA | Your own code around the signature |
| What a derived key is for: a label, both public keys in a fixed order, the role, the purpose | `infoBytes` and `saltBytes` of `deriveAESKey` |
| What an encrypted message is tied to: a flow label, a record ID, a key ID | `aadBytes` (AES) and `infoBytes` (HPKE) |
| How a payload is packed: a version, a key ID, a wrapped key next to its AES payload | Your own code around the bytes the library returns |
| Replay, expiry, how public keys are registered, who may do what | Your app and your server |

Build the bytes the same way on both sides. Put a length in front of every field that can change in size, because joining bare fields can give two different messages the same bytes. Use a different label for each flow, so that a signature or a payload made for one flow cannot be used in another.

The sample app shows one contract for each algorithm. Each algorithm screen has rows that start with **Flow:** (the raw library call) and rows that start with **Best practice:** (the same call inside a contract). The contract code is in `app/.../domain/contract` and the checks of the other side (a stand-in for your server) are in `domain/recipient`. They are examples. Copy them, change them, or write your own, as long as both sides build the same bytes. In the examples below, `buildSignedMessage` and `buildKdfInfo` stand for your own code of that kind.

### The other side

Any server or app can work with the bytes the library gives, with a standard library and the same settings.

| Algorithm | What the library fixes | The other side, for example in Java |
|---|---|---|
| AES | AES-256-GCM, 12-byte nonce, 16-byte tag, payload `nonce \| cipher text \| tag` | `Cipher.getInstance("AES/GCM/NoPadding")` with `GCMParameterSpec(128, nonce)` and `updateAAD(aad)`. Java reads and writes `cipher text \| tag` |
| HPKE | RFC 9180 base mode, HKDF-SHA256, AES-256-GCM, payload `enc \| cipher text \| tag`, context in `info` only, empty `aad` | Any RFC 9180 library in base mode, with the same suite, the same `info` and an empty `aad` |
| Ed25519 | RFC 8032, raw 32-byte keys, 64-byte signature | `Signature.getInstance("Ed25519")` (Java 15 and newer), or BouncyCastle |
| ECDSA | P-256, SHA-256, X.509 public key, raw `r \| s` signature (64 bytes) | `Signature.getInstance("SHA256withECDSAinP1363Format")` (Java 9 and newer) reads the raw form. `SHA256withECDSA` reads DER: [convert in your app](#ecdsa-p-256) |
| RSA-OAEP | OAEP SHA-256, MGF1 SHA-256, empty label | See [RSA](#rsa) |
| RSA-PSS | PSS SHA-256, MGF1 SHA-256, 32-byte salt | See [RSA](#rsa) |
| X25519 | RFC 7748, raw 32-byte keys, then HKDF-SHA256 with your `saltBytes` and `infoBytes` | `XDH` with `NamedParameterSpec.X25519` (Java 11 and newer), or BouncyCastle, then your own HKDF-SHA256 over the secret. See [X25519](#x25519) |
| ECDH | P-256 agreement, then HKDF-SHA256 with your `saltBytes` and `infoBytes` | `KeyAgreement.getInstance("ECDH")`, then your own HKDF-SHA256 over the secret. See [ECDH](#ecdh-p-256) |

## Key and data formats

| Algorithm | Public key | Private key (software) | Signature |
|---|---|---|---|
| AES | | 32 raw bytes | |
| RSA (OAEP, PSS) | X.509 DER, 2048 to 4096 bits, exponent 65537 | PKCS#8 DER | RSA-PSS, SHA-256, as long as the modulus (384 bytes for 3072 bits) |
| ECDSA P-256 | X.509 DER, 91 bytes | PKCS#8 DER | Raw `r` then `s`, 64 bytes |
| ECDH P-256 | X.509 DER, 91 bytes | PKCS#8 DER | |
| X25519 | 32 raw bytes | 32 raw bytes | |
| Ed25519 | 32 raw bytes | 32-byte seed | 64 bytes (`R` then `S`, RFC 8032) |
| HPKE X25519 | 32 raw bytes | 32 raw bytes | |
| HPKE X-Wing | 1216 raw bytes | 32-byte seed | |

- **AES:** AES-256-GCM only, with a 12-byte nonce and a 16-byte tag. The nonce is made for you. `encrypt` returns one payload: `[12-byte nonce][cipher text][16-byte tag]`, which any AES-256-GCM library can open. Keep the whole payload. `decrypt` takes it back with the same `aadBytes`. One message holds at most 16 MiB. A version or a key ID in front of the payload is your own contract.
- **RSA:** OAEP to encrypt a short message (usually an AES key) and PSS to sign, only. PKCS#1 v1.5 is not supported. See [RSA](#rsa) for the exact settings, so the other side can match them.
- **ECDSA and ECDH (P-256):** only X.509 public keys on the NIST P-256 curve are accepted. A key on another curve, a compressed point, extra bytes or a point that is not on the curve gives `INVALID_KEY`. See [ECDSA (P-256)](#ecdsa-p-256) and [ECDH (P-256)](#ecdh-p-256) for the exact settings, so the other side can match them.
- **`deriveAESKey`:** key agreement followed by HKDF-SHA256, returning 32 bytes. You pass the HKDF `infoBytes` and `saltBytes`, and the library uses them as they are. `infoBytes` is your app's own description of what the key is for, such as a label, both public keys in a fixed order and the purpose. Both sides must pass the same bytes, or they get different keys. The raw shared secret is never returned.

## Examples by algorithm

These examples are short. Run them off the main thread and catch `CryptoVaultException`. For every function of every class, see the [API reference](#api-reference).

### AES

```kotlin
// What the message is for. It is not secret and it is not stored in the payload.
// Use a different label for each kind of message, and pass the same bytes to decrypt.
val aad = "com.example.notes/v1/note/42".toByteArray()

// Your own key (software)
val aes = CryptoVaultAES.create()
val key = aes.generateKey()                              // 32 bytes
val payload = aes.encrypt(key, "secret".toByteArray(), aad)   // nonce + cipher text + tag
val plain = aes.decrypt(key, payload, aad)

// Key inside Android Keystore
val vault = CryptoVaultAESAndroidKeyStore.create()
vault.generateKey("notes")                               // KEY_ALREADY_EXISTS if the alias is taken
val box = vault.encrypt("notes", "secret".toByteArray(), aad)
val text = vault.decrypt("notes", box, aad)
```

Store or send the whole payload. There is no separate IV to keep.

How to use AES safely:

- **Context (`aadBytes`):** it is optional and empty by default, and it is yours to define. A payload made for one `aadBytes` cannot be opened with another, so a payload cannot be moved to another flow or record. Put things like the flow name, version and record ID in it, and use a different one for each flow.
- **Version and key ID:** the payload has none. If you need to change keys or the suite later, put a version or a key ID in front of the payload in your own code.
- **One key, one job:** use one key for one purpose. With the Keystore class, use one alias for each purpose.
- **Passwords:** never use a password as a key. Turn it into a key with a slow password-based function and a unique salt first.
- **Nonce limit:** each message gets a random 96-bit nonce. After about 2^32 (4 billion) messages with one key, two nonces can match, and that breaks the security. Count your messages and change the key long before that. The library cannot count for you.
- **Big data:** one message holds at most 16 MiB, and a larger input gives `INVALID_ARGUMENT`. Split big files into chunks. Encrypt each chunk on its own, and put the chunk number and a "this is the last chunk" flag in its `aadBytes`. This stops a chunk from being dropped, repeated or moved.
- **Keep a key you hold yourself:** do not store the 32 key bytes as they are. Encrypt them with a Keystore key and store only the result, for example `vault.encrypt("wrap-key", keyBytes, "com.example/v1/wrapped-key".toByteArray())`.
- **Lost keys:** a Keystore key is deleted when the app is uninstalled or the device is restored, and it can be invalidated (for example when the screen lock is removed). Never keep the encrypted data as the only copy of important data. Plan how to get the data back.
- **Replace a key:** call `deleteKey` first, then `generateKey`. Data made with the old key can then never be opened, so decrypt it and encrypt it with the new key before you delete the old one. Use a new alias for the new key if you need both for a while.
- **Wipe:** when you are done, clear your own key and plain text arrays with `fill(0)`.
- **Same error for every failure:** a wrong key, a wrong `aadBytes`, a changed byte and a payload that is too short or too long all give `INTEGRITY_CHECK_FAILED` with the same message. Do not use any data from a failed call.
- **What AES does not give you:** it does not say who sent a message, it does not stop a message from being sent again (put a message ID in `aadBytes` and reject repeats), and it does not hide the message length.

### RSA

Use RSA when a peer requires it. Prefer [HPKE](#hpke) to encrypt, and [Ed25519](#ed25519) or [ECDSA](#ecdsa-p-256) to sign, when both sides support them. RSA is split by job, and a key has one job only: `CryptoVaultRSAOAEP` and `CryptoVaultRSAOAEPAndroidKeyStore` encrypt and decrypt, `CryptoVaultRSAPSS` and `CryptoVaultRSAPSSAndroidKeyStore` sign and verify. Never use one key for both.

```kotlin
// Encrypt a key for a recipient, who holds the private key in Android Keystore
val keyStore = CryptoVaultRSAOAEPAndroidKeyStore.create()         // Android 15 (API 35) and above
val publicKey = keyStore.generateKey("rsa-decrypt")                  // 3072 bits, 2048 if the device cannot
val info = keyStore.getKeyInfo("rsa-decrypt")                        // real size and protection level
val aes = CryptoVaultAES.create()
val dataKey = aes.generateKey()                                      // 32 random bytes, new for every message
val wrapped = CryptoVaultRSAOAEP.create().encrypt(publicKey, dataKey) // as long as the modulus
val sealed = aes.encrypt(dataKey, "secret".toByteArray(), aadBytes = "com.example.login/v1/key-17".toByteArray())
// Send wrapped + sealed in a layout that you and the recipient agree on. Then the recipient:
val recoveredKey = keyStore.decrypt("rsa-decrypt", wrapped)
val plain = aes.decrypt(recoveredKey, sealed, aadBytes = "com.example.login/v1/key-17".toByteArray())

// A key held by your app
val rsa = CryptoVaultRSAOAEP.create()
val pair = rsa.generateKey()                                         // 3072 bits; 2048 and 4096 are also allowed
val box = rsa.encrypt(pair.publicKeyBytes, dataKey)
val opened = rsa.decrypt(pair.privateKeyBytes, box)

// Sign in the Keystore, verify anywhere
val signer = CryptoVaultRSAPSSAndroidKeyStore.create()
val signingKey = signer.generateKey("rsa-signing")                   // register this public key with the other side
val signed = buildSignedMessage("data".toByteArray())                // your own contract: label, key ID, challenge, content
val signature = signer.sign("rsa-signing", signed)
val ok = CryptoVaultRSAPSS.create().verify(signingKey, signed, signature)
```

Generating an RSA key takes seconds on a phone. Do it once, off the main thread.

**Encrypting a message.** RSA-OAEP can only encrypt a short message, so the usual use is a new random 32-byte AES key for every message: encrypt the data with `CryptoVaultAES`, and encrypt the key with `encrypt`. How you pack the encrypted key and the AES payload, for example `encrypted key | AES payload`, and what you put in the AES `aadBytes`, is your contract with the other side. The library returns only the encrypted bytes. The other side must use these settings:

| Item | Value |
|---|---|
| Encrypt | `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, OAEP hash SHA-256, MGF1 hash **SHA-256**, empty label |
| Size of the encrypted bytes | Exactly the size of the modulus: 384 bytes for a 3072-bit key, 256 bytes for a 2048-bit key |
| Most that can be encrypted | The size of the modulus minus 66 bytes: 190 bytes for 2048 bits, 318 for 3072 bits. More gives `INVALID_ARGUMENT` |

These are the settings of JWE `RSA-OAEP-256` and of `rsaEncryptionOAEPSHA256` on Apple platforms. `CryptoVaultRSAOAEP` works on every supported Android version. `CryptoVaultRSAOAEPAndroidKeyStore` needs Android 15 (API 35), the first version where a Keystore key can use MGF1 with SHA-256, and throws `ALGORITHM_NOT_SUPPORTED` below it. In Java the recipient writes it like this:

```java
OAEPParameterSpec oaep = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
cipher.init(Cipher.DECRYPT_MODE, privateKey, oaep);
byte[] message = cipher.doFinal(encrypted); // for example the AES key, then open the AES payload with it
```

- OAEP is random: two encryptions of the same input give different bytes.
- Every failure to decrypt gives `INTEGRITY_CHECK_FAILED` with the same message: a wrong key, a changed byte and a wrong length. Do not tell the sender why it failed, and rate-limit repeated failures. A key that cannot be used now (`KEY_PERMANENTLY_INVALIDATED`, `USER_NOT_AUTHENTICATED`) is reported as it is, because that does not depend on the input.
- When the message is an AES key, check its length in your own code before you use it: it must be 32 bytes.
- RSA does not give forward secrecy, does not say who sent a message, does not stop replay and does not hide the length. Rotate keys, and put a message ID in the `aadBytes` of the AES payload.

**Signatures.** The scheme is RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-byte salt, over exactly the bytes you pass. The signature is as long as the modulus. In Java the other side verifies with `Signature.getInstance("RSASSA-PSS")` and `new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)`.

- What `data` holds (a label for the flow, a key ID, an identifier, a challenge, the content) is your contract. A signature made for one set of bytes does not verify for another.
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
val signed = buildSignedMessage("data".toByteArray()) // your own contract: label, key ID, challenge, content
val signature = keyStore.sign("signing", signed) // 64 bytes
val level = keyStore.getKeyInfo("signing").protectionLevel // send it with the public key

// Check the signature (any key, any Android version)
val ecdsa = CryptoVaultECDSA.create()
val ok = ecdsa.verify(publicKey, signed, signature)

// A key held by your app
val pair = ecdsa.generateKey()
val sig = ecdsa.sign(pair.privateKeyBytes, signed)
```

The library signs exactly the bytes you pass. It hashes them once with SHA-256. The signature is raw `r` then `s`, each 32 bytes big-endian, 64 bytes in all. A server verifies the same bytes with any ECDSA P-256 SHA-256 verifier. Both forms are standard, and your protocol picks one: JWS (`ES256`) uses raw `r` then `s`, while X.509, OpenSSL, Java `Signature` and WebAuthn use ASN.1 DER. The library gives and takes the raw form only. If the other side needs DER, convert it in your app, and be strict: accept only the one shortest DER form. The sample app has a converter (`EcdsaDerContract`) and a "Best practice: DER signature for a server" example.

- What `data` holds (a label for the flow, a key ID, an identifier, a challenge or message ID, a time, the content) is your contract. Use a different label for each flow, and put a length in front of each field that can change in size. A signature made for one set of bytes does not verify for another.
- `verify` returns `false` for every bad signature and does not say why. It throws `INVALID_KEY` when the public key is not a valid P-256 key.
- A valid signature `(r, s)` has a twin `(r, n - s)` that is also valid. Both are accepted. Do not use signature bytes as an ID.
- `data` is at most 16 MiB. Sign a hash of bigger data.
- The nonce is made for you and cannot be set.
- A key made by `CryptoVaultECDSAAndroidKeyStore` can only sign. Use another alias, and another class, for key agreement.
- `getKeyInfo` says where the private key is kept (`KeyProtectionLevel`). It is what the device says, not a proof. When the other side needs proof, pass `ECKeyOptions(attestationChallenge = ...)` with a challenge from that side, then send `CryptoVaultCertificateManager.getCertificateChain(alias)`.
- Below Android 12 (API 31), the level can only be `SECURE_HARDWARE` or `SOFTWARE`.
- A Keystore key is lost when the app is reinstalled or the device is restored. Plan how to register a new public key.

Test vector, to check another implementation. The key is from [RFC 6979, appendix A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5). The message is the bytes `sample`.

| Item | Value |
|---|---|
| Public key (X.509, hex) | `3059301306072a8648ce3d020106082a8648ce3d030107034200` + `0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299` |
| `data` | `sample` (UTF-8) |
| Signature (hex, RFC 6979 appendix A.2.5) | `efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8` |

### ECDH (P-256)

ECDH means that two sides agree on one secret with elliptic-curve keys. Crypto Vault runs it on two curves, and both sides must use the same one:

| Curve | Classes | Keystore |
|---|---|---|
| P-256 | `CryptoVaultECDH`, `CryptoVaultECDHAndroidKeyStore` | Android 12 (API 31) and above, StrongBox possible |
| X25519 | `CryptoVaultX25519`, `CryptoVaultX25519AndroidKeyStore` | Android 13 (API 33) and above, no StrongBox |

Use `CryptoVaultECDH` when two sides need the **same key** and the other side needs P-256, or when the private key must live in StrongBox or in Keystore on Android 12. Otherwise [X25519](#x25519) is simpler, and its software class works on every Android version. To encrypt one message to a public key, use HPKE instead.

```kotlin
val p256 = CryptoVaultECDH.create()

// Initiator: make a new key pair for this exchange and send mine.publicKeyBytes to the peer.
val mine = p256.generateKey()
// Your own contract: a label, both public keys (initiator first) and the purpose of the key. Same on both sides.
val info = buildKdfInfo(mine.publicKeyBytes, peerPublicKey, purpose = "initiator-to-responder")
val key = p256.deriveAESKey(mine, peerPublicKey, info) // 32 bytes

// Responder with a key in Android Keystore (Android 12 and above)
val keyStore = CryptoVaultECDHAndroidKeyStore.create()
val myPublicKey = keyStore.generateKey("session") // send this to the initiator
val sameInfo = buildKdfInfo(initiatorPublicKey, myPublicKey, purpose = "initiator-to-responder")
val sameKey = keyStore.deriveAESKey("session", initiatorPublicKey, sameInfo)

// Use the key
val payload = CryptoVaultAES.create().encrypt(key, "secret".toByteArray(), "com.example.chat/v1/message".toByteArray())
```

The key is made with HKDF-SHA256 (RFC 5869) over the ECDH secret, with the `saltBytes` and `infoBytes` you pass. The library adds nothing to them. An empty salt means 32 zero bytes. The output is 32 bytes. The shared secret is the 32-byte x-coordinate of the shared point.

- `infoBytes` is your contract. Use a different value for every key you derive, for example one for each direction. Put both public keys in it in a fixed order, the initiator first and never sorted by value, and put a length in front of each field. If the two sides build different bytes, they get different keys.
- A software key pair must match: if the public key does not belong to the private key, you get `INVALID_KEY`.
- The peer public key is checked before every agreement. Another curve, a compressed point, extra bytes, or a point that is not on the curve gives `INVALID_KEY`.
- Agreement does not tell you who the other side is. Get the peer's key from a source you trust, or verify a signature on it, and sign the exchange with `CryptoVaultECDSA`. Both public keys and your challenge should be in what you sign.
- Any key pair can be used once and dropped, or kept for many exchanges. A new pair with `generateKey()` for every exchange gives forward secrecy.
- A key made by `CryptoVaultECDHAndroidKeyStore` can only agree on secrets. Use another alias, and another class, for signing.
- Android Keystore does not derive keys. The raw secret is in app memory for a moment and is wiped at once.

Test vector. The keys are from [RFC 5903, section 8.1](https://www.rfc-editor.org/rfc/rfc5903#section-8.1) (the private keys are `i` and `r`). The expected keys were made with Python's HMAC, not with this library. Both sides pass the same `infoBytes`, so they derive the same key. Salt is empty unless it is shown.

| Item | Value |
|---|---|
| Initiator public key (point, hex) | `04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180` + `5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3` |
| Responder public key (point, hex) | `04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63` + `56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab` |
| ECDH secret (RFC 5903 `girx`, hex) | `d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de` |
| `infoBytes` | `crypto_vault/test/v1/initiator-to-responder` (UTF-8) |
| Derived key (hex) | `f8265c29353ef58ca37687910690cb8f091d9ebd9903494ad7775138662bf166` |
| Derived key with salt `crypto_vault/test/salt` (hex) | `8dfec8762040bd4748664105a13c51b9a44d094f19199141126b05b6754a4084` |
| Derived key with empty `infoBytes` (hex) | `3bf511eebadf44c1f7b0282a1262fe4ddd9da23bb1555cfda591ac46b088c441` |

### X25519

Use X25519 when two sides need the **same key**, on any Android version, and nothing requires the private key to live in secure hardware. To encrypt one message to a public key, use HPKE instead. When the other side needs P-256, or the key must live in StrongBox or in Keystore on Android 12, use [ECDH (P-256)](#ecdh-p-256). One key belongs to one curve: an X25519 key given to `CryptoVaultECDH` is `INVALID_KEY`, and the other way round.

```kotlin
val x25519 = CryptoVaultX25519.create()

// Any party: make a key pair, and send mine.publicKeyBytes to the peer.
val mine = x25519.generateKey()
// Your own contract: a label, both public keys (initiator first) and the purpose of the key. Same on both sides.
val info = buildKdfInfo(mine.publicKeyBytes, peerPublicKey, purpose = "initiator-to-responder")
val key = x25519.deriveAESKey(mine.privateKeyBytes, peerPublicKey, info) // 32 bytes

// A party with a key in Android Keystore (Android 13 and above)
val keyStore = CryptoVaultX25519AndroidKeyStore.create()
val myPublicKey = keyStore.generateKey("session") // send this to the peer
val sameKey = keyStore.deriveAESKey("session", peerPublicKey, info)
```

The key is made with HKDF-SHA256 (RFC 5869) over the X25519 secret, with the `saltBytes` and `infoBytes` you pass. The library adds nothing to them. An empty salt means 32 zero bytes. The output is 32 bytes.

- `infoBytes` is your contract, as for ECDH. Use a different value for every key you derive, and put both public keys in it in a fixed order, with a length in front of each field.
- Both keys must be 32 bytes, or you get `INVALID_KEY`. A peer key of small order, which forces an all-zero secret, gives `INVALID_KEY` too.
- `derivePublicKey(privateKeyBytes)` gives the public key back, so you can store only the private key.
- Agreement does not tell you who the other side is. Get the peer's key from a source you trust, or verify a signature on it.
- Any key pair can be used once and dropped, or kept for many exchanges. A new pair for every exchange gives forward secrecy.
- A key made by `CryptoVaultX25519AndroidKeyStore` can only agree on secrets. StrongBox does not support X25519, so `strongBoxBacked = true` gives `STRONG_BOX_NOT_SUPPORTED`. Many devices keep X25519 keys in software: read `getKeyInfo`.
- Android Keystore does not derive keys. The raw secret is in app memory for a moment and is wiped at once.

Test vector. The keys are from [RFC 7748, section 6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1). The expected keys were made with Python's HMAC, not with this library. Both sides pass the same `infoBytes`, so they derive the same key. Salt is empty unless it is shown.

| Item | Value |
|---|---|
| Alice private key (hex) | `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a` |
| Alice public key (hex) | `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a` |
| Bob private key (hex) | `5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb` |
| Bob public key (hex) | `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f` |
| X25519 secret (RFC 7748, hex) | `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742` |
| `infoBytes` | `crypto_vault/test/v1/first-to-second` (UTF-8) |
| Derived key (hex) | `7597706f6169aec9f11a38be32e6dd65e2953cf88164b63315029bdf184f1e0c` |
| Derived key with salt `salt` (hex) | `95d462a2681d9439152987f65d7f4b6fc1cb0006c61c0c24e5d73ce428c5e40c` |

### Ed25519

Use Ed25519 when both sides support it. Many devices keep an Ed25519 Keystore key in software, so use [ECDSA (P-256)](#ecdsa-p-256) when the private key must be in secure hardware.

```kotlin
// A key held by your app (any Android version)
val ed = CryptoVaultED25519.create()
val pair = ed.generateKey()
val signed = buildSignedMessage("data".toByteArray()) // your own contract: label, key ID, challenge, content
val signature = ed.sign(pair.privateKeyBytes, signed) // 64 bytes
val ok = ed.verify(pair.publicKeyBytes, signed, signature)

// A key that never leaves Android Keystore, Android 13 and above
if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
    val keyStore = CryptoVaultED25519AndroidKeyStore.create()
    val publicKey = keyStore.generateKey("ed-key") // register this public key with the other side
    val sig = keyStore.sign("ed-key", signed)
    val level = keyStore.getKeyInfo("ed-key").protectionLevel // send it with the public key
    ed.verify(publicKey, signed, sig)
}
```

The signature is plain Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1)) over exactly the bytes you pass, 64 bytes. A server runs a standard Ed25519 verify over the same bytes.

- What `data` holds (a label for the flow, a key ID, an identifier, a challenge or message ID, a time, the content) is your contract. Use a different label for each flow, and put a length in front of each field that can change in size. A signature made for one set of bytes does not verify for another.
- `verify` returns `false` for every bad signature and does not say why. It throws `INVALID_KEY` when the public key is not 32 bytes, is not a canonical point on the curve, or is a small-order point.
- A signature is also refused when its `S` half is not smaller than the group order, or its `R` half is a small-order point. This stops a valid signature from being rewritten into another valid one.
- Signing is deterministic: no random value is used and none can be set. Do not use signature bytes as an ID.
- `data` is at most 16 MiB. Sign a hash of bigger data.
- Keystore signs at most 16 KiB in one call. A bigger `data` throws `INVALID_ARGUMENT`.
- `CryptoVaultED25519AndroidKeyStore` below Android 13 throws `ALGORITHM_NOT_SUPPORTED`. A device that cannot make Ed25519 keys throws the same code. StrongBox does not support Ed25519 and throws `STRONG_BOX_NOT_SUPPORTED`.
- `getKeyInfo` says where the private key is kept (`KeyProtectionLevel`). It is what the device says, not a proof. When the other side needs proof, pass `Ed25519KeyOptions(attestationChallenge = ...)` with a challenge from that side, then send `CryptoVaultCertificateManager.getCertificateChain(alias)`.
- A Keystore key is lost when the app is reinstalled or the device is restored. Plan how to register a new public key.

Test vector, to check another implementation. The key is the seed and public key of [RFC 8032, section 7.1, test 1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1). The message is empty, so `data` is an empty `ByteArray`.

| Item | Value |
|---|---|
| Seed (hex) | `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` |
| Public key (hex) | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| `data` | empty |
| Signature (hex, RFC 8032 test 1) | `e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b` |

### Which keys you can use

The library does not know who is the sender and who is the responder, and it does not know whether a key is a one-time key or a long-lived one. Your app decides both.

- Every `generateKey` makes a key that you can use once and drop, or keep. The same call serves both.
- Every call takes only what it needs. Calls that need only the public key (`verify`, `encrypt`) take public key bytes. Calls that need the private key take private key bytes, or a key pair for HPKE `decrypt` and ECDH `deriveAESKey`.
- Any party can call any method. For ECDH and X25519, both sides call `deriveAESKey` with their own key and the peer's public key, and get the same key.
- A Keystore class works on the key under your alias. To check a peer's signature, or encrypt for a peer, call the software class with the peer's public key bytes.

### Keep only the private key

`derivePublicKey(privateKeyBytes)` gives back the public key that `generateKey` made. It exists on `CryptoVaultECDH`, `CryptoVaultECDSA`, `CryptoVaultED25519`, `CryptoVaultX25519`, `CryptoVaultRSAOAEP`, `CryptoVaultRSAPSS` and `CryptoVaultHPKE`. Use it when you store only the private key and need a pair for `decrypt` or `deriveAESKey`. For `HPKESuite.X_WING` it throws `ALGORITHM_NOT_SUPPORTED`: the private key is a seed, so keep the public key with it.

```kotlin
val hpke = CryptoVaultHPKE.create()
val pair = CryptoVaultKeyPair(privateKeyBytes, hpke.derivePublicKey(privateKeyBytes))
val plain = hpke.decrypt(pair, encrypted, info)
```

### One-time Keystore keys

The library only makes a key (`generateKey`) and removes it (`deleteKey`). When to remove it is your choice. For a key that serves one exchange, delete it when you are done, also when your code throws:

```kotlin
val keyStore = CryptoVaultECDHAndroidKeyStore.create()
val alias = "exchange-${UUID.randomUUID()}"
val publicKey = keyStore.generateKey(alias)
try {
    // send publicKey to the peer, then agree with the peer's public key
    val key = keyStore.deriveAESKey(alias, peerPublicKey, info)
} finally {
    keyStore.deleteKey(alias)
}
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

## User authentication

A Keystore key can ask the user to authenticate. Android fixes this when the key is made. The library passes your choice to Keystore and finishes the operation. **Your app owns the prompt**: its texts, cancel and retry. The library does not depend on `androidx.biometric`.

| `KeyProtection` | Meaning |
|---|---|
| `userAuthenticationValiditySeconds` | `null`: no authentication. `0`: for every use. More than `0`: the key works for that many seconds after the user authenticates |
| `userAuthenticationType` | `BIOMETRIC_STRONG`, `DEVICE_CREDENTIAL`, or `BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL` (default) |
| `invalidatedByBiometricEnrollment` | `true` (Android default): a new biometric makes the key unusable for good |

### Every use, with BiometricPrompt

Call an `init...` method, give its `cipher` or `signature` to `BiometricPrompt`, and call `finish()` after the prompt succeeds. This needs `androidx.biometric` in your app.

```kotlin
val vault = CryptoVaultECDSAAndroidKeyStore.create()
val protection = KeyProtection(
    userAuthenticationValiditySeconds = 0,
    userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG,
)
val publicKey = vault.generateKey("payment", ECKeyOptions(protection))

val operation = vault.initSign("payment", data)
val callback = object : BiometricPrompt.AuthenticationCallback() {
    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
        val signature = operation.finish()   // same format as sign(). It can throw CryptoVaultException
    }
}
val promptInfo = BiometricPrompt.PromptInfo.Builder()
    .setTitle("Confirm payment")
    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    .setNegativeButtonText("Cancel")
    .build()
BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
    .authenticate(promptInfo, BiometricPrompt.CryptoObject(operation.signature))
```

| Class | Methods | Put in `CryptoObject` |
|---|---|---|
| `CryptoVaultAESAndroidKeyStore` | `initEncrypt`, `initDecrypt` | `operation.cipher` |
| `CryptoVaultRSAOAEPAndroidKeyStore` | `initDecrypt` | `operation.cipher` |
| `CryptoVaultECDSAAndroidKeyStore`, `CryptoVaultRSAPSSAndroidKeyStore`, `CryptoVaultED25519AndroidKeyStore` | `initSign` | `operation.signature` |

- Call `finish()` only. Do not call `doFinal()` or `sign()` yourself, or you get another format (for ECDSA, DER and not `r | s`).
- Start a new operation for each prompt.
- On a key for every use, `encrypt`, `decrypt` and `sign` throw `USER_NOT_AUTHENTICATED`. `verify` and RSA-OAEP `encrypt` use the public key and need no authentication.
- Check `BiometricManager.canAuthenticate(...)` before `generateKey`. A key for every use needs an enrolled biometric.
- The prompt must allow what the key allows. With a `CryptoObject`, `DEVICE_CREDENTIAL` works from Android 11 (API 30).
- ECDH and X25519 keys do not support `0` seconds. They support a time window.

### Android versions

| Setting | Android 11 (API 30) and above | Android 7 to 10 (API 24 to 29) |
|---|---|---|
| Every use, `BIOMETRIC_STRONG` | yes | yes |
| Every use, other types | yes | no |
| Time window, `BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL` | yes | yes |
| Time window, other types | yes | no |

"No" throws `ALGORITHM_NOT_SUPPORTED`. The library never makes a weaker key instead. On Android 7 to 10, a key for every use must set `userAuthenticationType = UserAuthenticationType.BIOMETRIC_STRONG`.

Android documents `invalidatedByBiometricEnrollment` for keys for every use with `BIOMETRIC_STRONG`. It ignores it when the device credential can unlock the key, so do not count on it there.

### Which key for what

For a high-risk action, use a strong biometric for every use. Use a time window when several operations follow one unlock. Settings cannot change on an existing key. To move to new settings, make a key under a new alias, encrypt your data again or register the new public key, then delete the old key.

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
- `infoBytes` is your contract. It may be empty, but sender and recipient must use the same bytes and the same suite, and a different `infoBytes` for each flow is the safe use.
- `infoBytes` is the one place for context. There is no separate `aad`, because [RFC 9180, section 8.1](https://www.rfc-editor.org/rfc/rfc9180#section-8.1) says that an API with only single-shot calls should use `info` for it. The payload is sealed with an empty `aad`.
- [RFC 9180, section 7.2.1](https://www.rfc-editor.org/rfc/rfc9180#section-7.2.1) recommends 64 bytes or less for `info`, so that every implementation accepts it. If your context is longer (a label, an identifier and a challenge can be), put a hash of it in `info`, as the sample app does.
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

## API reference

One block per class, with every public function. In these blocks, `data` is the `ByteArray` you want to protect or sign, `aad` and `info` are bytes that your app chooses, `peerPublicKey` comes from the other side, and `context` is an Android `Context`.

Classes: [AES](#cryptovaultaes), [AES Keystore](#cryptovaultaesandroidkeystore), [RSA-OAEP](#cryptovaultrsaoaep), [RSA-OAEP Keystore](#cryptovaultrsaoaepandroidkeystore), [RSA-PSS](#cryptovaultrsapss), [RSA-PSS Keystore](#cryptovaultrsapssandroidkeystore), [ECDSA](#cryptovaultecdsa), [ECDSA Keystore](#cryptovaultecdsaandroidkeystore), [ECDH](#cryptovaultecdh), [ECDH Keystore](#cryptovaultecdhandroidkeystore), [X25519](#cryptovaultx25519), [X25519 Keystore](#cryptovaultx25519androidkeystore), [Ed25519](#cryptovaulted25519), [Ed25519 Keystore](#cryptovaulted25519androidkeystore), [HPKE](#cryptovaulthpke), [Key manager](#cryptovaultkeystoremanager), [Certificates](#cryptovaultcertificatemanager), [Options and results](#options-and-results)

### CryptoVaultAES

AES-256-GCM with a key that you hold.

```kotlin
val aes = CryptoVaultAES.create()
val key = aes.generateKey()                      // 32 random bytes
val payload = aes.encrypt(key, data, aad)        // nonce + cipher text + tag
val plain = aes.decrypt(key, payload, aad)
```

### CryptoVaultAESAndroidKeyStore

AES-256-GCM with a key that stays in Android Keystore.

```kotlin
val vault = CryptoVaultAESAndroidKeyStore.create()
if (!vault.isKeyExist("notes")) vault.generateKey("notes")
val payload = vault.encrypt("notes", data, aad)
val plain = vault.decrypt("notes", payload, aad)
val encryptOperation = vault.initEncrypt("notes", data, aad)        // see User authentication
val decryptOperation = vault.initDecrypt("notes", payload, aad)
vault.deleteKey("notes")                         // the payload can never be opened again
```

### CryptoVaultRSAOAEP

Encrypts a short message, such as an AES key, to an RSA public key.

```kotlin
val rsa = CryptoVaultRSAOAEP.create()
val pair = rsa.generateKey()                     // 3072 bits, or generateKey(2048)
val dataKey = CryptoVaultAES.create().generateKey()
val wrapped = rsa.encrypt(pair.publicKeyBytes, dataKey)
val unwrapped = rsa.decrypt(pair.privateKeyBytes, wrapped)
val publicKey = rsa.derivePublicKey(pair.privateKeyBytes)
```

### CryptoVaultRSAOAEPAndroidKeyStore

The same, with a private key in Android Keystore. Android 15 (API 35) and above.

```kotlin
val keyStore = CryptoVaultRSAOAEPAndroidKeyStore.create()
val publicKey = keyStore.generateKey("rsa-decrypt")
val samePublicKey = keyStore.getPublicKey("rsa-decrypt")
val keyInfo = keyStore.getKeyInfo("rsa-decrypt")        // keySize, protectionLevel
val wrapped = keyStore.encrypt("rsa-decrypt", data)     // data is short, such as an AES key
val unwrapped = keyStore.decrypt("rsa-decrypt", wrapped)
val operation = keyStore.initDecrypt("rsa-decrypt", wrapped)  // see User authentication
```

### CryptoVaultRSAPSS

Signs and verifies with RSA-PSS.

```kotlin
val pss = CryptoVaultRSAPSS.create()
val pair = pss.generateKey()
val signature = pss.sign(pair.privateKeyBytes, data)
val ok = pss.verify(pair.publicKeyBytes, data, signature)
val publicKey = pss.derivePublicKey(pair.privateKeyBytes)
```

### CryptoVaultRSAPSSAndroidKeyStore

RSA-PSS with a private key in Android Keystore.

```kotlin
val keyStore = CryptoVaultRSAPSSAndroidKeyStore.create()
val publicKey = keyStore.generateKey("rsa-signing")
val samePublicKey = keyStore.getPublicKey("rsa-signing")
val keyInfo = keyStore.getKeyInfo("rsa-signing")
val signature = keyStore.sign("rsa-signing", data)
val operation = keyStore.initSign("rsa-signing", data)   // see User authentication
val ok = keyStore.verify("rsa-signing", data, signature)
```

### CryptoVaultECDSA

Signs and verifies with ECDSA on P-256.

```kotlin
val ecdsa = CryptoVaultECDSA.create()
val pair = ecdsa.generateKey()
val signature = ecdsa.sign(pair.privateKeyBytes, data)   // 64 bytes
val ok = ecdsa.verify(pair.publicKeyBytes, data, signature)
val publicKey = ecdsa.derivePublicKey(pair.privateKeyBytes)
```

### CryptoVaultECDSAAndroidKeyStore

ECDSA with a private key in Android Keystore.

```kotlin
val keyStore = CryptoVaultECDSAAndroidKeyStore.create()
val publicKey = keyStore.generateKey("signing")
val samePublicKey = keyStore.getPublicKey("signing")
val level = keyStore.getKeyInfo("signing").protectionLevel
val signature = keyStore.sign("signing", data)
val operation = keyStore.initSign("signing", data)       // see User authentication
val ok = keyStore.verify("signing", data, signature)
```

### CryptoVaultECDH

Agrees on an AES key with a peer on P-256.

```kotlin
val ecdh = CryptoVaultECDH.create()
val pair = ecdh.generateKey()
val key = ecdh.deriveAESKey(pair, peerPublicKey, info)   // optional fourth argument: saltBytes
val publicKey = ecdh.derivePublicKey(pair.privateKeyBytes)
```

### CryptoVaultECDHAndroidKeyStore

ECDH with a private key in Android Keystore. Android 12 (API 31) and above.

```kotlin
val keyStore = CryptoVaultECDHAndroidKeyStore.create()
val publicKey = keyStore.generateKey("session")
val samePublicKey = keyStore.getPublicKey("session")
val level = keyStore.getKeyInfo("session").protectionLevel
val key = keyStore.deriveAESKey("session", peerPublicKey, info)
```

### CryptoVaultX25519

Agrees on an AES key with a peer on X25519, on every supported Android version.

```kotlin
val x25519 = CryptoVaultX25519.create()
val pair = x25519.generateKey()
val key = x25519.deriveAESKey(pair.privateKeyBytes, peerPublicKey, info)
val publicKey = x25519.derivePublicKey(pair.privateKeyBytes)
```

### CryptoVaultX25519AndroidKeyStore

X25519 with a private key in Android Keystore. Android 13 (API 33) and above.

```kotlin
val keyStore = CryptoVaultX25519AndroidKeyStore.create()
val publicKey = keyStore.generateKey("session")
val samePublicKey = keyStore.getPublicKey("session")
val level = keyStore.getKeyInfo("session").protectionLevel
val key = keyStore.deriveAESKey("session", peerPublicKey, info)
```

### CryptoVaultED25519

Signs and verifies with Ed25519.

```kotlin
val ed = CryptoVaultED25519.create()
val pair = ed.generateKey()
val signature = ed.sign(pair.privateKeyBytes, data)
val ok = ed.verify(pair.publicKeyBytes, data, signature)
val publicKey = ed.derivePublicKey(pair.privateKeyBytes)
```

### CryptoVaultED25519AndroidKeyStore

Ed25519 with a private key in Android Keystore. Android 13 (API 33) and above.

```kotlin
val keyStore = CryptoVaultED25519AndroidKeyStore.create()
val publicKey = keyStore.generateKey("ed-key")
val samePublicKey = keyStore.getPublicKey("ed-key")
val level = keyStore.getKeyInfo("ed-key").protectionLevel
val signature = keyStore.sign("ed-key", data)
val operation = keyStore.initSign("ed-key", data)        // see User authentication
val ok = keyStore.verify("ed-key", data, signature)
```

### CryptoVaultHPKE

Encrypts to a public key. More detail in [HPKE](#hpke).

```kotlin
val hpke = CryptoVaultHPKE.create()
val suite = if (hpke.isSupported(HPKESuite.X_WING)) HPKESuite.X_WING else HPKESuite.X25519
val recipient = hpke.generateKey(suite)
val payload = hpke.encrypt(recipient.publicKeyBytes, data, info, suite)
val plain = hpke.decrypt(recipient, payload, info, suite)

// X25519 only: rebuild the public key from the private key
val x25519Pair = hpke.generateKey()
val publicKey = hpke.derivePublicKey(x25519Pair.privateKeyBytes)
```

This picks the suite on one device to keep the example short. In a real app, the sender follows the suite of the recipient's public key.

### CryptoVaultKeyStoreManager

Asks the device what it supports, and looks up or deletes Keystore entries. Every Keystore class has these functions too.

```kotlin
val keyManager = CryptoVaultKeyStoreManager.create()
val hasStrongBox = keyManager.isStrongBoxSupported(context)
val hasTee = keyManager.isTeeSupported()                 // off the main thread: it makes a temporary key
val hasHardware = keyManager.isHardwareKeySupported(context)  // StrongBox or TEE, also off the main thread
if (keyManager.isKeyExist("notes")) {
    val level = keyManager.getKeyProtectionLevel("notes")  // a key of any algorithm
    keyManager.deleteKey("notes")
}
```

### CryptoVaultCertificateManager

Reads the certificate of a Keystore key pair, for example to send an attestation chain.

```kotlin
val certificates = CryptoVaultCertificateManager.create()
val certificate = certificates.getCertificate("signing")          // DER bytes
val chain = certificates.getCertificateChain("signing")
val alias = certificates.getCertificateAlias(certificate)         // null if none
```

### Options and results

Every Keystore `generateKey` takes an optional options object.

```kotlin
val protection = KeyProtection(
    strongBoxBacked = keyManager.isStrongBoxSupported(context),
    userAuthenticationValiditySeconds = 30,  // the user must have authenticated in the last 30 seconds
    unlockedDeviceRequired = true,           // Android 9 and above
)

val aesOptions = AESKeyOptions(protection)
val rsaOptions = RSAKeyOptions(keySize = 3072, fallbackKeySize = 2048, protection = protection)
val ecOptions = ECKeyOptions(protection, attestationChallenge = challengeFromServer)
val ed25519Options = Ed25519KeyOptions(KeyProtection())  // StrongBox does not support Ed25519
val x25519Options = X25519KeyOptions(KeyProtection())    // or X25519

CryptoVaultECDSAAndroidKeyStore.create().generateKey("attested-signing", ecOptions)
```

| Type | What it holds |
|---|---|
| `CryptoVaultKeyPair` | `privateKeyBytes` and `publicKeyBytes` of a software key pair |
| `ECKeyInfo`, `Ed25519KeyInfo`, `X25519KeyInfo` | `protectionLevel` |
| `RSAKeyInfo` | `keySize` and `protectionLevel` |
| `KeyProtectionLevel` | `STRONG_BOX`, `TRUSTED_ENVIRONMENT`, `SECURE_HARDWARE` (hardware, kind unknown), `SOFTWARE` or `UNKNOWN` |
| `HPKESuite` | `X25519` or `X_WING` |
| `CryptoVaultException` | `code` (see [Errors](#errors)), `message` and `cause` |

With a time window, the user authenticates with `BiometricPrompt` or the device credential before the call. If they have not, the call throws `USER_NOT_AUTHENTICATED`. See [User authentication](#user-authentication).

## Errors

The public API throws only `CryptoVaultException`. Its `code` is a `CryptoVaultErrorCode`:

| Code | Meaning | What to do |
|---|---|---|
| `STRONG_BOX_NOT_SUPPORTED` | StrongBox is not available for this device or algorithm | Set `strongBoxBacked = false`, or check `isStrongBoxSupported` first |
| `INVALID_KEY_SIZE` | RSA allows 2048, 3072 or 4096 (`keySize` and `fallbackKeySize`) | Use an allowed size |
| `INVALID_KEY_ALIAS` | The alias is blank | Pass a non-blank alias |
| `INVALID_KEY` | Key bytes could not be parsed. For ECDSA and ECDH: the key is not a P-256 key, is not on the curve, or the public key does not match the private key. For Ed25519: a key is not 32 bytes, a public key is not a canonical point on the curve, or it is a small-order point. For RSA: a key is not an RSA key, is smaller than 2048 or bigger than 4096 bits, or its exponent is not 65537. For X25519: a key is not 32 bytes, or the peer key is a small-order point. For HPKE: a key has the wrong size, the two keys of a pair do not belong together, or an X25519 public key is a small-order point | Check the key format table above |
| `INVALID_ARGUMENT` | Another argument is out of range, or the input is malformed | Read the exception message |
| `KEY_PERMANENTLY_INVALIDATED` | The key can never be used again (for example the screen lock was removed) | Call `deleteKey`, then generate the key again. Data made with the old key is lost |
| `USER_NOT_AUTHENTICATED` | The key needs the user to authenticate | Time window: authenticate, then retry. Every use: call an `init...` method and `finish()` after the prompt |
| `INTEGRITY_CHECK_FAILED` | AES, RSA-OAEP or HPKE data was changed or is malformed, or the key or `aadBytes` (AES) or `infoBytes` (HPKE) is wrong. The reason is never said, on purpose | Treat the data as not trusted |
| `KEY_ALREADY_EXISTS` | A key already exists under the alias (`generateKey` of `CryptoVaultAESAndroidKeyStore`, `CryptoVaultRSAOAEPAndroidKeyStore`, `CryptoVaultRSAPSSAndroidKeyStore`, `CryptoVaultECDSAAndroidKeyStore`, `CryptoVaultECDHAndroidKeyStore`, `CryptoVaultX25519AndroidKeyStore` and `CryptoVaultED25519AndroidKeyStore`) | Use another alias, or call `deleteKey` first if you accept losing the old key |
| `KEY_TYPE_MISMATCH` | The alias holds another type of key (for example an EC key where Ed25519 is expected), an EC key made for the other purpose (signing or key agreement), or an RSA key made for the other purpose (OAEP decryption or PSS signing) | Use another alias, or delete the key first |
| `KEY_NOT_FOUND` | Nothing is stored under the alias | Call `generateKey` first |
| `ALGORITHM_NOT_SUPPORTED` | The Android version is too old, or the device cannot make this key in Keystore (Ed25519) | Check the version, or use the software class |
| `UNKNOWN` | Anything else | Read `cause` |

`verify` returns `false` for a signature that does not match. It still throws `INVALID_KEY` when the public key itself is not valid.

## Upgrading to 4.1.0

No breaking change. Code and compiled libraries made for 4.0.0 keep working, and existing keys keep their protection.

- New: [user authentication](#user-authentication) for every use, `KeyProtection.userAuthenticationType` and `invalidatedByBiometricEnrollment`, and the `init...` methods.
- `userAuthenticationValiditySeconds = 0` now means every use. In 4.0.0 it threw `INVALID_ARGUMENT`.

## Upgrading to 4.0.0

This release changes AES, RSA, EC, Ed25519 and X25519, and it is not source compatible. **Data that 3.x made with AES cannot be read by 4.0.0**, and neither can ECIES data (`CryptoVaultEC.encrypt`) or data that 3.x encrypted with RSA. Read it with 3.x, then encrypt it again with 4.0.0 before you update the library. Keystore RSA keys that 3.x made cannot be used by 4.0.0 (`KEY_TYPE_MISMATCH`). `CryptoVaultX25519` changes: see [X25519](#x25519-1). HPKE is new in this release.

### Packages

Public classes moved into new packages, so change your imports.

| Classes | New package |
|---|---|
| `CryptoVaultAES*`, `CryptoVaultRSAOAEP*` | `com.fadlurahmanfdev.crypto_vault.api.encryption` |
| `CryptoVaultED25519*`, `CryptoVaultRSAPSS*` | `com.fadlurahmanfdev.crypto_vault.api.signing` |
| `CryptoVaultHPKE` | `com.fadlurahmanfdev.crypto_vault.api.hybrid` |
| `CryptoVaultECDH*`, `CryptoVaultX25519*` | `com.fadlurahmanfdev.crypto_vault.api.keyagreement` |
| `CryptoVaultECDSA*` | `com.fadlurahmanfdev.crypto_vault.api.signing` |

`CryptoVaultKeyManager` is now `CryptoVaultKeyStoreManager`. It stays in `com.fadlurahmanfdev.crypto_vault.api`, like `CryptoVaultCertificateManager`. Change the class name and your imports; the functions are the same.

### AES

```kotlin
// 3.1.0
val encrypted = aes.encrypt(key, data)
val plain = aes.decrypt(key, encrypted.encryptedBytes, encrypted.ivBytes)

// 4.0.0: keep one payload, and pass your own aad if you want one
val aad = "com.example.notes/v1/note".toByteArray()
val payload = aes.encrypt(key, data, aad)
val plain = aes.decrypt(key, payload, aad)
```

What changed:

- `encrypt` and `decrypt` take `aadBytes`. It is optional and empty by default. When you pass one, both sides must use the same bytes.
- `encrypt` returns one `ByteArray` payload (`nonce`, `cipher text`, `tag`), which any AES-256-GCM library can open. There is no version byte: add your own in front if you need one. `EncryptedData` and the separate `ivBytes` are gone.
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

// 4.0.0: a 64-byte signature, and a key pair for the software class
val publicKey = keyStore.generateKey("signing")
val signature = keyStore.sign("signing", data)                    // raw r and s, 64 bytes
CryptoVaultECDSA.create().verify(publicKey, data, signature)
val key = p256.deriveAESKey(mine, peerPublicKey, infoBytes = info)
```

What changed:

- `sign` and `verify` still work on exactly the bytes you pass. The library adds no label or context. What the bytes hold is your contract with the verifier.
- Signatures are raw `r` then `s`, 64 bytes, not DER. Convert them if your server needs DER.
- `deriveAESKey` still takes `infoBytes` and uses it as it is. The library adds no label and no public keys to it, so what the key is tied to is your contract. The software class takes a `CryptoVaultKeyPair`, not a private key.
- `encrypt` and `decrypt` (ECIES) are removed. Use `CryptoVaultHPKE` to encrypt to a public key. If you need P-256, derive a key with `CryptoVaultECDH` and encrypt with `CryptoVaultAES`.
- A Keystore key now has one purpose. A key made by 3.x for both signing and agreement is refused with `KEY_TYPE_MISMATCH`: delete it and generate new keys, one for each job. SHA-512 is no longer allowed.
- `generateKey` of the Keystore classes throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you want to replace one.
- Public keys must be valid P-256 keys. Anything else gives `INVALID_KEY`, including a point that is not on the curve. A private key must be a P-256 PKCS#8 key.
- `CryptoVaultECDSAAndroidKeyStore` works on every supported Android version. `CryptoVaultECDHAndroidKeyStore` needs Android 12 (API 31).
- New: `getKeyInfo` (`KeyProtectionLevel`) and `ECKeyOptions(attestationChallenge = ...)`.

### Ed25519

`CryptoVaultED25519` and `CryptoVaultED25519AndroidKeyStore` keep their names and are rebuilt. `sign` and `verify` still work on exactly the bytes you pass, so **signatures from 3.x still verify**.

```kotlin
// 3.1.0
val signature = ed.sign(pair.privateKeyBytes, data)
val ok = ed.verify(pair.publicKeyBytes, data, signature)
val sig = keyStore.sign("ed-key", data)

// 4.0.0: the same calls
val signature = ed.sign(pair.privateKeyBytes, data)
val ok = ed.verify(pair.publicKeyBytes, data, signature)
val sig = keyStore.sign("ed-key", data)
```

What changed:

- `verify` is stricter. It throws `INVALID_KEY` for a public key that is not canonical or is a small-order point, and it returns `false` for a signature with a small-order `R`. A signature whose `S` half is not smaller than the group order was already refused.
- `generateKey` of `CryptoVaultED25519AndroidKeyStore` throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you want to replace one.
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

// 4.0.0: two classes. RSA encrypts a key, and AES encrypts the data
val dataKey = aes.generateKey()
val wrapped = CryptoVaultRSAOAEP.create().encrypt(pair.publicKeyBytes, dataKey)
val sealed = aes.encrypt(dataKey, data)
val recovered = CryptoVaultRSAOAEP.create().decrypt(pair.privateKeyBytes, wrapped)
val plain = aes.decrypt(recovered, sealed)
val signature = CryptoVaultRSAPSS.create().sign(signingPair.privateKeyBytes, data)
val ok = CryptoVaultRSAPSS.create().verify(signingPair.publicKeyBytes, data, signature)
```

What changed:

- **`encrypt` and `decrypt` keep their names but take a short message only.** RSA no longer encrypts your data. It encrypts at most the size of the modulus minus 66 bytes (190 bytes for 2048 bits), such as a new AES-256 key. Longer input gives `INVALID_ARGUMENT`. Encrypt the data with `CryptoVaultAES`, and pack the encrypted key and the AES payload in a layout that you and the other side agree on. **3.x ciphertext cannot be opened by 4.0.0.** The settings the other side must use are in [RSA](#rsa).
- `sign` and `verify` sign exactly the bytes you pass. The library adds no label or context. What the bytes hold is your contract with the verifier.
- `RSAEncryptionPadding`, `RSASignaturePadding` and PKCS#1 v1.5 are gone, for encryption and for signatures. OAEP (SHA-256, MGF1 with SHA-256) and PSS (SHA-256, MGF1 with SHA-256, 32-byte salt) are the only schemes.
- `CryptoVaultRSAOAEPAndroidKeyStore` needs Android 15 (API 35).
- If you used an earlier 4.0.0 build, its OAEP used MGF1 with SHA-1. Decrypt that data before you update. Then delete each Keystore OAEP key, generate a new one and register its public key again.
- One key has one job. A 3.x Keystore key could encrypt and sign; 4.0.0 Keystore keys cannot. Make a key for each job with a different alias.
- The default key size is 3072 bits, not 2048. `RSAKeyOptions` is now `RSAKeyOptions(keySize, fallbackKeySize, protection, attestationChallenge)`. With the default, a device that cannot make a 3072-bit key makes a 2048-bit key. Pass `fallbackKeySize = null` to fail instead.
- A public key outside 2048 to 4096 bits or with an exponent other than 65537 gives `INVALID_KEY`.
- `generateKey` of the Keystore classes throws `KEY_ALREADY_EXISTS` instead of replacing a key. Call `deleteKey` first when you want to replace one.
- Every failure to decrypt gives `INTEGRITY_CHECK_FAILED` with the same message.
- New: `getKeyInfo` returns `RSAKeyInfo(keySize, protectionLevel)`.

### X25519

`CryptoVaultX25519` and `CryptoVaultX25519AndroidKeyStore` stay, with these changes:

- `deriveAESKey` takes `privateKeyBytes`, `peerPublicKeyBytes`, `infoBytes`, then `saltBytes`. The salt moved to the end and is optional. `infoBytes` may be empty. The Keystore class takes the alias first, in the same order.
- `CryptoVaultX25519AndroidKeyStore.generateKey` takes `X25519KeyOptions` instead of `KeyProtection`, and throws `KEY_ALREADY_EXISTS` when the alias is taken. It no longer replaces a key. Call `deleteKey` first.
- The package changed from `api.x25519` to `api.keyagreement`. Change your imports. The class names are the same.
- New: `derivePublicKey` and `getKeyInfo`.
- A peer key that is not 32 bytes, or that is of small order, gives `INVALID_KEY`.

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

No rules are needed in your app. The library ships one rule file (`consumer-rules.pro`) that your build picks up by itself. It only silences a warning: Tink refers to the HPKE classes of Android 17, and an app built with an older `compileSdk` does not have them, so R8 would stop with "Missing classes". The library uses no reflection and needs no keep rules.

## License

Apache License 2.0
