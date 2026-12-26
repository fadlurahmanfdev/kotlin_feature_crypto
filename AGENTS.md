# AGENTS.md

Guidance for any AI coding agent (Claude Code, Codex, Cursor, Copilot, Gemini CLI, Windsurf, Aider, or a chat
model). It is the single source of truth for this repository. `CLAUDE.md` only points here.

Using a tool that does not read `AGENTS.md` by itself?
- Claude Code: reads `CLAUDE.md`, which imports this file.
- Gemini CLI: set `context.fileName` to `["AGENTS.md"]` in its `settings.json`.
- ChatGPT or another chat without repository access: paste this file into the project or custom instructions.

## Project

Android Kotlin library for cryptography: AES, RSA, EC, Ed25519, X25519 and HPKE. Keys can be held by the caller or
kept in Android Keystore (TEE or StrongBox).

| Item | Value |
|---|---|
| Library module | `crypto_vault` (package `com.fadlurahmanfdev.crypto_vault`) |
| Sample module | `app` (package `com.fadlurahmanfdev.example`) |
| Min SDK | 24 |
| Language / JDK | Kotlin 1.9, JDK 17 |
| Main dependency | Tink (software Ed25519, X25519, HPKE) |
| Versions | `gradle/libs.versions.toml` |
| Published as | `com.fadlurahmanfdev:crypto_vault` on Maven Central |

## Commands

```bash
./gradlew :crypto_vault:testDebugUnitTest      # unit tests (JVM, Robolectric)
./gradlew :crypto_vault:connectedAndroidTest   # Keystore tests, needs an emulator or device
./gradlew :crypto_vault:ktlintCheck            # style
./gradlew :crypto_vault:detekt                 # static analysis
./gradlew :crypto_vault:dependencyCheckAnalyze  # dependency CVE scan, key NVD_API_KEY in secure.properties (CI: secret NVD_API_KEY)
./gradlew :app:installDebug                    # sample app
```

Before you finish a change, `ktlintCheck`, `detekt` and the unit tests must pass.

## Architecture

- Use clean architecture where it fits and follow SOLID.
- Keep the library easy to unit test. Put logic in `internal` so it can be tested without a device.
- Directories under `crypto_vault/src/main/java/com/fadlurahmanfdev/crypto_vault`:

| Directory | Purpose |
|---|---|
| `api` | User-facing classes (`CryptoVaultAES`, `CryptoVaultRSAOAEPAndroidKeyStore`, ...) |
| `model` | Data classes and enums used by consumers |
| `exception` | `CryptoVaultException` and `CryptoVaultErrorCode` |
| `internal` | Internal contracts and default implementations, one folder for each algorithm (`aes`, `rsa`, `ecdh`, `ecdsa`, `ed25519`, `hpke`). Code that two or more algorithms use goes in `internal/shared`. |

- Dependency direction: `api -> internal -> model / exception`.
  - `api` may import `internal`, `model`, `exception`.
  - `internal` must never import `api`. It may import `model`, `exception` and other `internal` classes.
- Keep files small and focused. No god classes. Do not duplicate logic.

## Code rules

- The library must work on SDK >= 24. If a method needs a newer Android, mark it with `@RequiresApi` and throw
  `ALGORITHM_NOT_SUPPORTED` on older devices.
- The public API takes and returns plain values (`ByteArray`, `String`, `Boolean`, enums, small data classes).
  Keystore keys are referred to by alias. Do not expose `java.security` key objects.
- One exception: `CryptoVaultCipherOperation` and `CryptoVaultSignatureOperation` expose the initialised `Cipher` / `Signature`, because
  `BiometricPrompt.CryptoObject` needs it. They are operations, not keys. Add no other exception without approval.
- The public API throws only `CryptoVaultException`. Wrap calls with `vaultCall(...)` from `internal/VaultCall.kt`.
- Never turn a thrown error into `null` or a default value in a public function.
- `CryptoVaultException` keeps a minimal shape: `code`, `message`, `cause`.
- Keep functions open to change: put tunable settings in option classes (`AESKeyOptions`, `RSAKeyOptions`,
  `KeyProtection`) with defaults, so a new parameter can be added without breaking callers.
- Prefer `val` and immutable models. Use meaningful names.
- Keep keys inside the TEE or hardware-backed Keystore when applicable.
- Style: ktlint (120 columns, see `.editorconfig`) and detekt (`config/detekt/detekt.yml`).
- Do not change the library version (`crypto_vault/build.gradle.kts`, README) unless the user asks.

## Versioning

For version `x.y.z`:

| Change | Raise |
|---|---|
| A fix only, no new feature | `z` |
| A new feature without breaking changes, also a "v2" of an existing feature | `y` |
| A total breaking change | `x` |

Avoid a breaking change. Make one only when it is necessary or the user asks. Apps already use this library, so keep
source and binary compatibility: a new parameter on a `data class` also keeps the old constructor and `copy` as
`@Deprecated(level = HIDDEN)` overloads.

## Platform first, client requests are input

- The library owns its API. A request from a client team is input, not the spec. Clients follow the library.
- Check every request against the platform and the crypto dependencies: what they offer, their names, their limits.
  Use their names. Offer what the platform offers, not only what one team asked for.
- Separate three things: what the platform or algorithm needs (fixed), the flow (library), and best practice (the
  app's choice, shown in the sample app and README).

## Role-neutral library

The library does not know whether the caller is a sender or a responder. It does not know whether a key is an
ephemeral key or a recipient key. The app decides both. Every class must follow these rules:

- Name things after the operation (`encrypt`, `decrypt`, `sign`, `verify`, `deriveAESKey`), never after a role
  (sender, responder, initiator). Do not add a role parameter or enum.
- A key is bytes or an alias. Whether it lives for one exchange or for years is the app's choice. The library
  never stores, caches or blocks the reuse of a key, and never marks a key as ephemeral or long-lived.
- Every algorithm that makes keys has `generateKey`. The same call serves a one-time key and a kept key. A
  Keystore class has `deleteKey`. The library has no helper that deletes a key after a block or a timer: when a
  key is deleted is the app's choice, and the sample app shows one way (`try`/`finally`).
- Every call takes only what the operation needs. Public-only calls (`verify`, `encrypt`) take
  public key bytes. Private calls take private key bytes, or a pair when the algorithm needs both (HPKE
  `decrypt`, ECDH `deriveAESKey`). Each software class has `derivePublicKey` where the public key can be derived.
- Any party can call any method. A symmetric call (`deriveAESKey`) gives the same key from either side, whatever
  the order. A Keystore class works on the key under its alias, so a peer's key goes through the software class.
- KDoc says "each party", "the peer", or "the holder of the private key". It names a role only where the
  algorithm defines one (HPKE, RSA-OAEP), and then it describes the operation.
- Test every algorithm from both ends with the roles swapped.

## Flow or best practice?

The library owns the flow. Each app owns its contract. Any app, in any language, must be able to use the library.

**Statement for agents (the rule behind every decision below):**

- If the algorithm needs it, the library owns it.
- If the algorithm does not need it, the app owns it.
- Each app has its own contract, and two apps can have different ones. The library only shows how to run the algorithm
  in general. Every parameter that is not needed by the algorithm is chosen and passed in by the app. The library never
  picks it, never defaults it to a value with meaning, and never adds one of its own.
- When you are unsure which side owns something, do not guess. Ask the user.

| | Flow (library) | Contract and best practice (app) |
|---|---|---|
| What | The steps the algorithm needs: fixed suite, parameters, nonce, key and input checks, one error for every failure | What the bytes mean: labels, versions, key IDs, field layouts, `aad`, `info`, salt, signed message, wire encoding |
| Where | `crypto_vault`, and the KDoc part "What this class does" | `app/.../domain/contract` and `domain/recipient`, and the KDoc part "Your app decides" |

Sort a new rule with these questions, in order:

1. Could a server that knows only the standard open or verify these bytes, with a standard library? If not, it is
   contract. Keep it out of the library.
2. Does the algorithm need it to be safe or correct (a key check, a fresh nonce, a length check)? Then it is flow.
3. Is it a choice between standard forms that a protocol makes (raw or DER signature, which context bytes to bind)?
   Then it is contract. The library keeps one fixed form and documents it. The sample app shows the other form.
4. Is it a limit of the platform (Keystore signs at most 16 KiB)? Then it is flow. Document it.

The library never adds a label, a version, a header or a field of its own, and never builds `aad`, `info`, salt or
signed bytes. The sample app shows one contract per algorithm. Labels in the sample app say "Flow:" for a raw library
call and "Best practice:" for a call wrapped in the sample contract.

## Documentation

- Every public class, function and model needs KDoc. Split a class doc into "What this class does" (flow) and
  "Your app decides" (contract).
- `DEVELOPMENT.md` is for the maintainer: build and test commands, `secure.properties` setup, the dependency scan,
  code scanning, CI troubleshooting and the sample app. Keep this kind of content out of `README.md`.
- `README.md` is the documentation for users of the library only.
  - Keep the Ko-fi and Trakteer links at the top.
  - Include a minimal example for each algorithm.
  - Explain every `CryptoVaultErrorCode` value.
  - Add a migration note for every breaking change.
  - Use basic English words.
- Every code block in the README must match the real API. Check the signature in the source first.

## CI/CD

Workflows are in `.github/workflows`. Use the existing variables and secrets only.

| Workflow | When | What |
|---|---|---|
| `test.yml` | PR to `master`, push to `master` | Instrumented tests on an emulator |
| `lint.yml` | PR to `main` or `master` | ktlint and detekt |
| `owasp-dependency-check.yml` | Weekly (Monday 02:00 UTC), manual run, called by `mc-release.yml` | OWASP dependency CVE scan, fails on CVSS >= 7.0, uploads SARIF to code scanning |
| `mc-release.yml` | Tag `v*` | Dependency scan, test, publish to Maven Central, create GitHub release |

Every workflow that runs Gradle must first run `.github/actions/setup-secure-properties`: the build fails if
`secure.properties` is missing. Only the scan passes the `NVD_API_KEY` secret to it. Accepted or false-positive CVEs go
in `config/dependency-check/suppressions.xml`, each with a reason and an expiry date.

The scan job needs `security-events: write` to upload the SARIF. A workflow that calls it (`mc-release.yml`) must grant
the same permission to that job, because a called workflow cannot get more than its caller gives. A failed upload fails
the job and blocks the release. Setup and fixes are in `DEVELOPMENT.md`.

Release order is dependency scan, then test, then deploy, then create the release. Release notes list the commits from
the previous tag to the current tag. If there is no previous tag, list the last 10 commits.

## Sample app (`app` module)

- Each algorithm has its own example activity, opened from the feature list.
- Inside it, a list of example scenarios for that algorithm.
- Show results in the UI (the result bottom sheet), not only in Logcat.

## How to work in this repository

- Plan first. For design or API changes, show a plan and wait for approval before editing code.
- Research current best practice and check the facts. Do not guess.
- Ask the user when a decision is open instead of assuming.
- Do not commit, push or tag unless asked.
