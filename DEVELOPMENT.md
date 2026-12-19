# Development

Notes for the maintainer of this repository. For how to use the library, see [README.md](README.md). For the coding
rules, see [AGENTS.md](AGENTS.md).

## Build and test

```bash
./gradlew :crypto_vault:testDebugUnitTest      # unit tests
./gradlew :crypto_vault:connectedAndroidTest   # Keystore tests, needs an emulator or device
./gradlew :crypto_vault:ktlintCheck :crypto_vault:detekt
./gradlew :crypto_vault:dependencyCheckAnalyze # dependency security scan
```

## Local setup: `secure.properties`

The build needs a file named `secure.properties` in the project root. It is not in git. If it is missing, the build
stops with an error. Create it once:

```properties
NVD_API_KEY=your-nvd-api-key
```

The key is only used by the dependency scan. For other tasks you can leave the value empty (`NVD_API_KEY=`). You can get
a free key from the [NVD](https://nvd.nist.gov/developers/request-an-api-key).

## Dependency security scan

The scan uses [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/). It looks for known
vulnerabilities (CVEs) in the libraries this project uses.

- It fails the build for any finding with a CVSS score of **7.0 or higher** (High and Critical).
- It writes an HTML and a SARIF report to `crypto_vault/build/reports/dependency-check/`.
- The first run is slow because it downloads the vulnerability database. Later runs are faster.

In GitHub Actions (`.github/workflows/owasp-dependency-check.yml`) the scan runs:

| When | How |
|---|---|
| Every Monday at 02:00 UTC | Automatic, on `master` |
| Any time | Manual: Actions tab, **OWASP Dependency Check**, **Run workflow** |
| On a release tag (`v*`) | Automatic, before publishing. A failed scan stops the release. |

The workflow reads the key from the repository secret `NVD_API_KEY`.

### Suppressions

To accept a finding, or to hide a false positive, add a rule to `config/dependency-check/suppressions.xml`. The file has
templates. Always write the reason, and set an `until` date for an accepted risk so it is reviewed again. A rule that is
no longer used fails the build, so delete it when you update the library.

## Code scanning (SARIF)

After every scan, the workflow uploads the SARIF report to GitHub code scanning. You see the findings in the
**Security** tab, under **Code scanning**, in the category `owasp-dependency-check`. The HTML and SARIF files are also
saved as the workflow artifact `dependency-check-reports`.

- The upload also runs when the scan fails on CVSS 7.0 or higher, so the findings are always shown.
- Alerts from the weekly and manual runs on `master` show in the Security tab. Alerts from a tag run may not show
  there, because GitHub shows alerts per branch. This is not confirmed. The tag run still scans and still blocks the
  release.
- The upload step is not optional. If it fails, the job fails, and a release tag does not publish. Fix the setup, do not
  skip the step.

Setup you must do once:

1. Turn on code scanning for the repository. It is free for public repositories. A private repository needs GitHub
   Advanced Security.
2. Add the repository secret `NVD_API_KEY`.
3. Run the workflow manually once, before your first release tag, so a setup problem shows up early.

### Troubleshooting: the upload fails

| Cause | Fix |
|---|---|
| Code scanning is not turned on | Settings, Advanced Security (or Code security), turn on code scanning |
| Private repository without GitHub Advanced Security | Turn on Advanced Security, or make the repository public |
| The workflow cannot write security events | The job needs `security-events: write`. When `mc-release.yml` calls the workflow, its `dependency-check` job must grant the same permission, because a called workflow cannot get more than its caller gives. |
| The SARIF file is not found | The scan stopped before it wrote reports. Read the "Run OWASP dependency check" step first. |
| GitHub had a temporary problem | Re-run the failed job from the Actions tab |

## Sample app

The `app` module has one example screen for each algorithm. Open an algorithm, pick a scenario, and the result shows in
a bottom sheet. Run from Android Studio or:

```bash
./gradlew :app:installDebug
```
