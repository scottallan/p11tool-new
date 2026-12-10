# Spec 001: SoftHSM2 classical regression harness + CI

## 1. Summary and motivation

p11tool-new is a Go/cgo PKCS#11 command-line tool built on `github.com/miekg/pkcs11` (`go.mod:7`). It has no automated safety net. This feature is the foundation for later modernization work. It adds a Go test suite that runs every current tool action end to end against a SoftHSM2 token provisioned by the test environment. It also adds a GitHub Actions workflow that runs that suite. Later changes can then show they did not break existing behaviour.

**This feature must not change tool behaviour.** Only the minimal non-behavioural refactoring needed to make the code testable in-process is allowed (see section 4).

### Decisions taken from the clarifications

- Tests drive the tool **in-process**, not as a built binary run through `os/exec`.
- Minimal non-behavioural refactoring is allowed. Examples are moving logic out of `main` and replacing `os.Exit` / `log.Fatal` paths with returned errors.
- An action that SoftHSM2 cannot run, because the mechanism is unsupported or specific to Luna/Gemalto, is **skipped with a documented reason**. It is neither asserted as a baseline failure nor treated as an incomplete feature.

## 2. Current state (what the tree does today)

All facts below were read from the files cited.

- **Single entrypoint with process exits.** All action dispatch is inside `main()` (`main.go:121`). Failures go through `exitWhenError`, which calls `os.Exit(1)` (`main.go:38-43`). The non-HSM actions call `os.Exit(0)` directly after printing (`main.go:187-212`). Calling this code in-process from a test would terminate the test binary, so the refactoring clarification matters.
- **Flags are bound inside `main()`.** They are local variables created with `flag.String` and similar calls (`main.go:124-146`). They are not reachable from tests.
- **PIN handling.** An empty `-pin` (the code default, `main.go:126`) makes the tool prompt on the terminal (`main.go:229-231`). Tests must therefore always supply a PIN explicitly. The README documents a different default, `98765432` (`README.md:55-56`). The README and the code disagree.
- **Library lookup.** `-lib` is resolved by `searchForLib`, which accepts a comma-separated list of paths. If `-lib` is empty, it falls back to several default SoftHSM2 paths (`main.go:23-29`, `main.go:51-66`, `main.go:222-228`).
- **Slot selection by label.** The slot is chosen by `-slot` (default `ForFabric`, `main.go:125`). Session setup is `InitContext`, `InitSession` and `Login` on `pkcs11wrapper.Pkcs11Wrapper` (`main.go:238-253`; type at `pkcs11wrapper/pkcs11.go:36-48`).
- **Action switch.**
  - Actions that need no HSM: `getSKI`, `getSkiFromCert`, `getSkiFromB64Cert` (`main.go:179-214`).
  - Actions that need an HSM (switch at `main.go:262`):

| Action | Line |
|---|---|
| `import` | `main.go:264` |
| `importCert` | `main.go:279` |
| `generate` | `main.go:290` |
| `deleteObj` | `main.go:303` |
| `generateCSR` | `main.go:310` |
| `generateAndImport` | `main.go:345` |
| `SignHMAC384` | `main.go:357` |
| `unwrapASYMWithDES3` | `main.go:375` |
| `wrapKeyWithDES3` | `main.go:401` |
| `wrapKeyWithAES` | `main.go:439` |
| `TestAESGCM` | `main.go:477` |
| `generateSecret` | `main.go:498` |
| `generateAES` | `main.go:514` |
| `generateDES` | `main.go:526` |
| `testEc` | `main.go:533` |
| `testRsa` | `main.go:594` |
| default (`list`) | `main.go:631` |

- **Naming mismatch for unwrap.** The README help text lists `unwrapECWithDES3` (`README.md:28`). The code implements `unwrapASYMWithDES3` (`main.go:127`, `main.go:375`). The suite follows the code. The "unwrap" part of "wrap/unwrap" in the feature description maps to `unwrapASYMWithDES3`.
- **Limited coverage of some actions.**
  - `generateCSR` implements EC only. The RSA branch is empty (`main.go:312-316`).
  - `wrapKeyWithDES3` and `wrapKeyWithAES` implement RSA only for key type. The EC branch prints "Need to Implement EC Key Wrapping" (`main.go:434-436`, `main.go:472-474`).
  - `generate` handles only `RSA` and `EC` (`main.go:290-301`).
  - `generateAndImport` generates in software and then imports (`main.go:345-355`).
- **CSR input.** `generateCSR` reads a JSON file via `-csrInfo`. A sample is at `contrib/consolidated.json:1-12`.
- **`testEc` / `testRsa`** are developer scaffolds. They hard-code key files under `contrib/testfiles/` and specific object IDs and labels (`main.go:539`, `main.go:548-553`, `main.go:599`, `main.go:613-618`).

## 3. Prior art search

- No Go test files, CI workflow files, `Makefile` or `CHANGELOG` were found at the paths probed:
  - `main_test.go`
  - `pkcs11wrapper/pkcs11wrapper_test.go`
  - `.github/workflows/ci.yml`
  - `.github/workflows/test.yml`
  - `.travis.yml`
  - `Makefile`
  - `CHANGELOG.md`
- Only `README.md`, `go.mod`, `main.go`, `contrib/consolidated.json` and the head of `pkcs11wrapper/pkcs11.go` were read. The directory could not be listed with the tools available. Absence of other test or CI files is therefore not fully proven (see `unverified_claims`).
- SoftHSM2 is already referenced as a *default library location* (`main.go:23-29`). There is no harness, token provisioning or CI.
- **Conclusion:** the intent is not implemented. The whole feature is the gap.

## 4. Scope

### In scope

1. **Refactor for testability, behaviour-preserving.** Action dispatch and flag handling are exposed so a test can invoke an action in-process with explicit arguments and capture its output and error. The following must not change:
   - flag names and defaults;
   - action names;
   - printed output text;
   - the exit status of the real CLI (non-zero on error, zero on success).
2. **A SoftHSM2 test fixture** that creates an isolated token for the test run. It must provide:
   - a temporary token directory and config;
   - a token with a known slot label and PIN, passed explicitly to every action;
   - cleanup after the run;
   - no dependence on a developer's existing SoftHSM2 state.
3. **End-to-end tests for each current action**, running against that token and verifying resulting HSM state where applicable (see section 5).
4. **Skip with reason** for any action or sub-case SoftHSM2 cannot execute (section 5.4).
5. **A GitHub Actions workflow** that installs SoftHSM2 and the cgo prerequisites, provisions the token and runs the suite on push and pull request.
6. **Update the project `test_command`** to invoke the new suite once it is green.

### Out of scope

- Any change to tool behaviour, flags, defaults, output format or supported mechanisms.
- Fixing existing bugs or gaps found while testing. Examples are the RSA branch of `generateCSR`, the EC branch of wrap, the README/code mismatches, and the `go.mod` state. These may be recorded as skips or follow-up notes only.
- New actions, new algorithms and post-quantum or other modernization work.
- Real Luna, Gemalto, nCipher or other hardware testing.
- Black-box testing through a built binary (the clarification chose in-process).
- Regression coverage for `testEc` and `testRsa`. They are hard-coded developer scaffolds that depend on pre-existing labels and IDs.
- Performance, fuzz or load testing.
- Release, packaging or Docker work.
- Dependency upgrades, except what the workflow needs to build and run the tests.

## 5. Acceptance criteria

### 5.1 Harness

- **AC-1.** `go test` over the repository, run with SoftHSM2 installed, executes the new suite without any manual token setup. The fixture creates the token and sets `SOFTHSM2_CONF` to a temporary config. It does not touch the user's default token store.
- **AC-2.** Tests pass the PIN and slot label explicitly. No test depends on the terminal PIN prompt (`main.go:229-231`) or on the `ForFabric` default (`main.go:125`).
- **AC-3.** The library path is discovered from the environment, with a documented override such as an environment variable. It may also use the same default locations as `main.go:23-29`. If SoftHSM2 is not found, the suite fails or skips with a clear message. It must not silently pass.
- **AC-4.** After the in-process refactor, no code path an action uses calls `os.Exit` or `log.Fatal` in a way that kills the test process. The real `main` still exits non-zero on error.
- **AC-5.** Each test starts from a known token state, either a clean token or a deterministic precondition. Tests can run in any order and individually via `-run`.

### 5.2 Per-action coverage

Each action below has at least one test that runs it in-process against the SoftHSM2 token. Each test asserts a success result (no error) **and** checks resulting state through an independent PKCS#11 query or through output, as applicable.

| # | Action(s) | Required assertions |
|---|---|---|
| a | `list` (and default) | Lists objects on an empty token with no error. After other objects exist, lists them and respects `-maxObjectsToList`. |
| b | `generate` (EC and RSA) | The token gains a public/private key pair of the expected type. For EC, the pair shares a CKA_ID. |
| c | `generateAndImport` (EC and RSA) | A key generated in software ends up on the token as an object. |
| d | `import` | Import from a key file (EC and RSA). Import of a symmetric key (AES or GENERIC_SECRET) from `-key` hex. |
| e | `generateSecret` | Creates a GENERIC_SECRET with the given label and length. The label is findable afterwards. |
| f | `generateAES` | Creates an AES key with the given label. The label is findable afterwards. |
| g | `generateDES` | Creates a DES3 key. |
| h | `getSKI` (EC and RSA) | Prints a deterministic `SKI(sha256): <hex>` for a fixture key file, with no HSM needed. Also covers `getSkiFromCert` and `getSkiFromB64Cert` against fixture material. |
| i | `SignHMAC384` | Signs with a secret key found by label and prints an HMAC. |
| j | `TestAESGCM` | Encrypts and decrypts the test message using an AES key found by label. |
| k | `generateCSR` (EC) | Writes a PEM CSR to `-outFile`. The CSR parses, and its subject and SANs match the `-csrInfo` JSON (as in `contrib/consolidated.json`). Its public key matches the on-token key. |
| l | `importCert` | After a CSR is signed by a test CA, importing the chain leaves a CKO_CERTIFICATE object with the expected label and ID. |
| m | `deleteObj` | Deleting by class and label removes only the matching objects. `-objClass ALL` removes all objects. |
| n | `wrapKeyWithDES3`, `wrapKeyWithAES` (RSA), `unwrapASYMWithDES3` | Where SoftHSM2 supports the mechanism, a wrap/unwrap round trip. The wrapped private key is written to `-outFile`, and the unwrapped or decrypted material matches the original key. `unwrapASYMWithDES3` imports the key onto the token and its presence is verified. |

- **AC-6.** Every action name in the table above, except the ones listed as skipped in section 5.4, has a passing test. The `getSkiFromCert` / `getSkiFromB64Cert` actions are covered with `getSKI`. `testEc` and `testRsa` are explicitly out of scope.
- **AC-7.** At least one negative test per class covers a failing path that currently returns an error. Examples are a wrong PIN, a missing key label for `SignHMAC384`, or a nonexistent `-slot`. The test asserts that an error is returned. It does not assert the full message text, so the tests do not become brittle.

### 5.3 No behaviour change

- **AC-8.** No flag name, flag default or action name is added, removed or renamed. A reviewer can confirm this by diffing the flag definitions (`main.go:124-146`).
- **AC-9.** The production diff consists only of mechanical extraction for testability. Every message and every action's HSM call sequence stay the same.

### 5.4 Skip policy (SoftHSM2 limitations)

- **AC-10.** If an action, or a mechanism within it, fails on SoftHSM2 because the mechanism is unsupported (for example DES3 wrap or unwrap, `CKM_SHA384_HMAC`, or `CKM_AES_GCM` depending on version), the test calls `t.Skip` with a message naming the action, the unsupported mechanism and the reason.
- **AC-11.** A skip must be **conditional on the observed unsupported-mechanism condition** (for example `CKR_MECHANISM_INVALID`), not unconditional. If SoftHSM2 does support the mechanism, the test runs and must pass.
- **AC-12.** The final CI run lists every skipped test with its reason in the verbose output. No skip may hide a failure unrelated to mechanism support.
- **AC-13.** The suite does not assert current failure output as a baseline. Skip is the chosen policy.

### 5.5 CI workflow

- **AC-14.** A workflow file under `.github/workflows/` triggers on `push` and `pull_request`.
- **AC-15.** The workflow installs the SoftHSM2 package, plus the build dependencies for cgo (a C compiler and the PKCS#11 headers if needed). It sets up Go at a version compatible with `go.mod` (`go 1.21.0`, `go.mod:3`) and runs the suite with the same command that `test_command` points to.
- **AC-16.** The workflow does not require secrets or network access beyond package and module download.
- **AC-17.** The workflow fails the build if any test fails. It does not use `continue-on-error` to mask failures.

### 5.6 test_command

- **AC-18.** Once the suite is green locally and in CI, the project `test_command` is updated to run the new suite. It is the same invocation CI uses.

## 6. Risks and notes

- The repository currently has an uncommitted modification to `go.mod` (see git status). The harness must build with whatever dependency set is committed at the end of this feature. Resolving dependency problems beyond making the build and tests run is out of scope.
- `pkcs11wrapper/pkcs11.go` imports `github.com/hyperledger/fabric-lib-go/bccsp/utils` (line 19), which `go.mod` lists as an indirect dependency (`go.mod:16`). A dependency-resolution problem in a clean CI environment would be a build blocker. It should be handled with the minimal change needed and called out.
- SoftHSM2 behaviour differs between versions, which is why AC-11 requires the skips to be condition-based.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": false,
    "refs": ["main.go:23", "main.go:38", "main.go:121", "main.go:262", "README.md:28", "contrib/consolidated.json:1"],
    "assessment": "No test suite, CI workflow or SoftHSM2 provisioning was found. SoftHSM2 appears only as a default library search path in main.go:23-29, and all logic sits in main() with os.Exit calls, so the whole harness and the CI are the gap."
  },
  "unverified_claims": [
    { "claim": "No other test files, CI configuration (.github/workflows/*, .travis.yml), Makefile or CHANGELOG exist in the repository.", "why": "could not be checked by reading; directories cannot be listed with the available tools, and only guessed paths returned 'does not exist'." },
    { "claim": "The project's current test_command value and where it is configured.", "why": "could not be checked by reading; no config file defining it was located." },
    { "claim": "The pkcs11wrapper package contents beyond the first 80 lines of pkcs11.go (for example slot lookup by label, error paths, and whether it calls os.Exit or log.Fatal).", "why": "could not be checked by reading; only the head of one file in the package was read." },
    { "claim": "SoftHSM2 support for DES3 wrap/unwrap, CKM_SHA384_HMAC, CKM_AES_GCM and ECDSA P-256 on the CI runner's SoftHSM2 version.", "why": "could not be checked by reading; this depends on the installed SoftHSM2 version and requires running it." },
    { "claim": "The repository builds and its dependencies resolve in a clean environment with the current go.mod.", "why": "could not be checked by reading; no command may be run in this pass, and go.mod has uncommitted modifications." }
  ]
}
```
