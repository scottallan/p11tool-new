# Spec 002: Go toolchain + dependency modernization

## Summary

Modernize the build of `p11tool-new` without removing any capability. Raise the Go language version in `go.mod` to 1.23 or later. Update the named dependencies to current releases. Replace deprecated or removed APIs. Bring `go vet` and `staticcheck` to a clean state. The SoftHSM2 classical regression harness (feature 001) must stay green. This feature is ordered after 001.

Per the submitter's clarifications:
- Functionality may be improved but never removed. Every action and flag must keep working.
- Minimal behavioral changes are acceptable, such as text output formats. Examples are table rendering and help text layout.
- Migrating to Go modules is in scope "as required".
- Staticcheck findings that are not fixed here are logged as follow-up feature requests.

## Current state (read from the tree)

- A `go.mod` already exists, so this is not a GOPATH-to-modules migration. The module is `github.com/scottallan/p11tool-new`, declared at `go.mod:1`, and it declares `go 1.21.0` (`go.mod:3`).
- Direct dependencies at `go.mod:6-12`:
  - `cloudflare/cfssl v1.6.5`
  - `hyperledger/fabric-lib-go v1.1.2`
  - `miekg/pkcs11 v1.1.1`
  - `olekukonko/tablewriter v0.0.5`
  - `scottallan/crypto v0.0.0-20180502...` (a fork used for `pkcs12`)
  - `youmark/pkcs8 v0.0.0-20240726...`
  - `golang.org/x/crypto v0.26.0`
- `certificate-transparency-go v1.2.1` is an indirect dependency (`go.mod:16`).
- Deprecated API usage seen in the files I read:
  - `main.go:6` imports `io/ioutil`.
  - `main.go:14` imports `golang.org/x/crypto/ssh/terminal`. The package is deprecated in favor of `golang.org/x/term`, which is already an indirect dependency (`go.mod:20`).
  - `pkcs11wrapper/pkcs11.go:23` and `pkcs11wrapper/ecdsa.go:21` import `io/ioutil`.
- `pkcs11wrapper/ecdsa.go:19` imports the `scottallan/crypto/pkcs12` fork. `pkcs11wrapper/ecdsa.go:20` imports `youmark/pkcs8`.
- The CLI flags are defined at `main.go:124-146`. The `-action` flag is defined at `main.go:127` with the values `list,import,generate,generateAndImport,generateSecret,generateAES,generateDES,wrapKeyWithDES3,unwrapASYMWithDES3,getSKI,getSkiFromCert,getSkiFromB64Cert,SignHMAC384,TestAESGCM,generateCSR,importCert,deleteObj`. This is the set of actions that must be preserved.
- `README.md:8` says "p11tool requires go 1.13" and uses GOPATH-style build instructions (`README.md:10-19`).
- `README.md:29` documents the `-allow_verification_with_non_compliant_keys` flag. It is not defined in `main.go:124-146`, so it most likely comes from a transitive package's flag registration.
- The README help text at `README.md:28` lists a different action set than `main.go:127`. This drift is pre-existing.

### Prior art

Modules and the dependency pins already exist. Git history shows the SoftHSM2 harness merged as PR #15 and a dependency-update PR #13 merged earlier. I could not open the harness spec, CI files or tests, so their location and contents are unverified. No evidence was found of a Go 1.23+ bump, removal of deprecated imports, or a vet/staticcheck gate. This feature covers that remaining gap.

## Acceptance criteria

1. **Go version.** `go.mod` declares `go 1.23` or later. A `toolchain` directive is acceptable. `go build ./...` succeeds on that toolchain.
2. **Dependency currency.** Each of the following is at its latest stable release at implementation time, or has a documented, justified exception under criterion 4:
   - `golang.org/x/crypto`
   - `github.com/miekg/pkcs11`
   - `github.com/cloudflare/cfssl`
   - `github.com/youmark/pkcs8`
   - `github.com/olekukonko/tablewriter`

   Transitive dependencies update as needed. `go.mod` and `go.sum` are consistent, and `go mod tidy` produces no diff.
3. **Deprecated and removed APIs replaced.**
   - No import of `io/ioutil` remains.
   - No import of `golang.org/x/crypto/ssh/terminal` remains. Terminal handling uses `golang.org/x/term` or an equivalent.
   - Any API removed or changed by the dependency upgrades is migrated.
   - Replacements preserve behavior. For example, PIN entry still disables echo and restores terminal state on SIGINT/SIGTERM.
4. **No capability removal.**
   - Every `-action` value listed at `main.go:127` remains accepted and functional.
   - Every flag defined at `main.go:124-146` remains accepted with the same name, type and default.
   - `-allow_verification_with_non_compliant_keys` remains accepted if it is accepted today. This holds even if the transitive dependency that registers it changes.
   - If a latest release cannot support a capability, the priority is to keep the capability. Acceptable ways to do that are pinning an older version, vendoring, or replacing the dependency. Each exception is recorded in the PR description with the reason.
5. **Tolerated output changes.** Differences in human-readable text are allowed:
   - table borders and whitespace
   - help text layout
   - the order of flags in help output

   Output that is not human-readable text must be unchanged:
   - exit codes
   - generated PEM/CSR content structure
   - key attributes, SKI values and labels
   - the data written by `wrapKeyWithDES3`
   - imported object attributes in the HSM
6. **go vet.** `go vet ./...` exits 0.
7. **staticcheck.**
   - `staticcheck ./...` runs with default checks and no `staticcheck.conf` that disables checks.
   - It reports no findings that this feature introduced or left in touched code, or each remaining finding is logged as a follow-up feature request. The request is referenced in the PR description and gives the check ID, location and reason it was deferred.
   - No `//lint:ignore` or `//nolint` suppressions are added to hide findings. If staticcheck must run under the current Go toolchain, its version is recorded.
8. **Regression harness.** The SoftHSM2 regression harness from feature 001 passes in full on the modernized build. This covers the classical actions it exercises, and it runs in CI. No harness test is deleted or weakened to make it pass.
9. **Build docs.** `README.md` states the new minimum Go version and a module-based build command (`go build`). The obsolete GOPATH/`go get` guidance and the "go 1.13" claim are removed or corrected.
10. **CI.** If a CI workflow exists for the harness, it uses a Go version that satisfies criterion 1. It also runs `go vet` and `staticcheck`, or the PR describes why not.
11. **cgo.** The build still works with cgo enabled against `miekg/pkcs11`. Any new system prerequisite is documented in the README.

## Out of scope

- New features, new actions, new flags or new HSM vendor support.
- Post-quantum or non-classical algorithm support.
- Refactoring beyond what API migration requires. This includes restructuring `pkcs11wrapper`, renaming symbols, and fixing code style unrelated to vet/staticcheck.
- Fixing the README/help drift noted above. It is only in scope where criterion 9 touches the same lines.
- Fixing deferred staticcheck findings. These become separate feature requests.
- Changing PKCS#11 semantics, default values, or HSM-side behavior.
- Replacing the `scottallan/crypto` pkcs12 fork, unless the upgrade forces it. If it does, criterion 4 applies.
- Release packaging, container images and other distribution changes.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": true,
    "refs": ["go.mod:3", "go.mod:6", "main.go:6", "main.go:14", "main.go:127", "pkcs11wrapper/pkcs11.go:23", "pkcs11wrapper/ecdsa.go:21", "README.md:8", "README.md:29"],
    "assessment": "Go modules and pinned dependencies already exist (go 1.21.0), so this is not a GOPATH migration. Deprecated imports (io/ioutil, x/crypto/ssh/terminal) and the stale README Go 1.13 text remain. This feature adds the Go 1.23+ bump, the dependency updates, the deprecated-API replacement, vet/staticcheck cleanliness and updated build docs."
  },
  "unverified_claims": [
    { "claim": "The feature 001 harness spec, tests and CI workflow exist and pass today (git log shows PR #15 merged)", "why": "could not be checked by reading; the guessed paths specs/001-softhsm2-classical-regression-harness/spec.md and .github/workflows/ci.yml do not exist, no directory listing is available, and no command may be run in this pass" },
    { "claim": "-allow_verification_with_non_compliant_keys is registered by a transitive dependency (certificate-transparency-go via cfssl) rather than main.go", "why": "it is not defined in main.go:124-146, but the dependency sources were not read" },
    { "claim": "Whether go vet or staticcheck currently report findings", "why": "no command may be run in this pass" },
    { "claim": "The listed dependencies have newer releases and whether those releases build against the current code", "why": "no network access, and no command may be run" },
    { "claim": "Other files in the tree (rsa.go and the rest of pkcs11wrapper) may use further deprecated APIs", "why": "I read only main.go lines 1-200 and the import blocks of pkcs11.go and ecdsa.go" }
  ]
}
```
