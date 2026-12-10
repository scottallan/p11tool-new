# Spec 004: Crypto hygiene and legacy-mechanism deprecation (non-breaking)

## 1. What and why

`p11tool-new` (Go, cgo, miekg/pkcs11) still exposes mechanisms that are legacy by current practice: DES3 key generation, wrapping and unwrapping (`CKM_DES3_CBC_PAD`), and SHA-1 digests. This feature hardens how crypto is handled without removing any capability:

1. **Randomness.** Every place the tool itself needs randomness uses `crypto/rand`, never `math/rand` or a time-seeded source.
2. **Constant-time comparison.** Any comparison of secret-derived values (MACs, PINs, key bytes, digests used as authenticators) uses a constant-time primitive.
3. **Legacy deprecation.** Genuinely legacy mechanisms stay fully working but print a deprecation warning at runtime. A single opt-in flag acknowledges the legacy use.
4. **Create/check consistency.** Where a capability depends on time or on generated randomness (IV, nonce, salt), the value used to create must be recoverable or reproducible by the corresponding check or decrypt path. This is a consistency requirement, not a licence to change on-wire formats.

Submitter clarifications adopted as decisions:

- Legacy actions **run by default and emit a deprecation warning**. They are never refused. This is option (a): the flag does not gate execution.
- "Green against 001 and 002 and features in flight" means the existing behaviour contracts and tests from those features must keep passing.
- Constant-time handling is a **generic hygiene rule**, not a fixed list of call sites.

## 2. Prior art in this repository (read before writing this spec)

This feature is **partly implemented already** and **partly new**.

Already in place:

- `crypto/rand` is the randomness source wherever the Go code generates keys or signatures:
  - ECDSA key generation: `pkcs11wrapper/ecdsa.go:182-190`
  - ECDSA signing: `pkcs11wrapper/ecdsa.go:425`
  - RSA key generation: `pkcs11wrapper/rsa.go:53`
  - RSA PKCS#1 v1.5 signing: `pkcs11wrapper/rsa.go:129`
  - CSR creation: `pkcs11wrapper/pkcs11.go:1796`
- None of the import blocks I read (`pkcs11.go:3-29`, `ecdsa.go:3-23`, `rsa.go:3-15`, `symmetric.go:3-11`, `main.go:3-14`) import `math/rand`.
- No `bytes.Equal`, `==`, or `subtle` comparison on secret-derived data appears in the files read. `symmetric.go` imports `bytes` but only uses `bytes.Join` (`symmetric.go:353`). `pkcs11.go:329` compares a slot label, which is not secret. HMAC code only signs (`symmetric.go:306-327`), and ECDSA verification delegates to `ecdsa.Verify` or the token (`ecdsa.go:483`, `pkcs11.go:2071`).

Legacy surface that exists today with **no deprecation warning and no flag**:

- DES3 actions:
  - Definitions: `generateDES` / `generate-des` (`actions.go:86-87`), `wrapKeyWithDES3` / `wrap-des3` (`actions.go:94-95`), `unwrapASYMWithDES3` / `unwrap-des3` (`actions.go:98-99`).
  - Handlers: `runWrapDES3` and `runWrap("DES3", ...)` (`actions.go:261-295`), `runUnwrapDES3` (`actions.go:240-259`), `runGenerateDES` (`actions.go:347-353`).
- DES3 mechanism use:
  - Key generation: `CKM_DES3_KEY_GEN` (`symmetric.go:48-49`).
  - `CKM_DES3_CBC_PAD` default: `pkcs11.go:564-566`.
  - Wrap/encrypt paths: `pkcs11.go:929-936`, `1112-1118`, `1282-1292`, `symmetric.go:108-114`.
  - Unwrap/decrypt paths: `pkcs11.go:1001-1004`, `1188-1191`, `1328-1337`, `symmetric.go:153-157`.
- SHA-1: `GenSKI` computes and stores `Sha1`/`Sha1Bytes` for EC and RSA keys (`ecdsa.go:158-160`, `rsa.go:43-45`; fields at `ecdsa.go:54-59`). The SKI actions print only SHA-256 (`actions.go:462`, `470`, `480`, `490`), so SHA-1 is computed but not user-visible in the files read.
- Option and flag surface: all flags are declared in `newFlagSet` (`cli.go:18-42`), and `options` is at `actions.go:14-35`. Neither has any legacy or deprecation flag. Errors go to stderr (`cli.go:104-112`).
- README documents the DES3 wrap/unwrap flow (`README.md:44`, `46`, `237-267`) with no deprecation note.

Remaining gap this feature owns:

- A runtime deprecation warning on legacy DES3 and SHA-1 paths.
- One opt-in/acknowledge flag, wired into both the legacy flat-flag form and the cobra subcommands.
- A documented hygiene audit with tests that keep the rules enforced.
- README and help text updates.

It does **not** add `crypto/rand`, which already exists.

## 3. Requirements

### 3.1 Randomness

- R1. Any Go-side code path that needs random bytes uses `crypto/rand`. No `math/rand` or time-seeded source exists in non-test code.
- R2. The audit covers **all** non-test `.go` files in the module, including files not read while writing this spec. The result is recorded in the PR description.

### 3.2 Constant-time comparison

- R3. Every comparison of secret-derived data (MAC or HMAC output, PIN, key bytes, digest used for authentication) uses `crypto/subtle.ConstantTimeCompare` or `hmac.Equal`.
- R4. Comparisons of non-secret data are left unchanged. This covers labels, public SKI and CKA_ID lookups, file paths, and action names.
- R5. If the audit finds no secret comparison, R3 is satisfied vacuously, but a test or lint-style check (see AC6) must make the rule enforceable. Do not invent comparisons.

### 3.3 Legacy deprecation (non-breaking)

- R6. Legacy mechanisms are: DES3 key generation, DES3 wrap and unwrap (`CKM_DES3_CBC_PAD`), and any user-reachable SHA-1 use. Each emits a deprecation warning when the path actually executes.
- R7. The warning goes to **stderr**, never stdout. It names the mechanism, says it is deprecated, and points to the modern alternative (AES wrap / SHA-256).
- R8. Default behaviour is unchanged. Exit codes, stdout content, files written and HSM effects are identical to before. Only a stderr line is added.
- R9. One opt-in flag, `-allowLegacy` (single global boolean, not per-mechanism), is accepted by the legacy flat-flag form and by the legacy subcommands. When set, the warning is replaced by a one-line acknowledgement or suppressed. Execution never depends on the flag. This semantics is an assumption (see Open questions).
- R10. The warning is emitted at most once per mechanism per process, so loops and multi-step actions such as wrap followed by decrypt do not spam.
- R11. The flag does not alter the existing flag names, defaults or usage text (the legacy contract, `cli.go:18`). It is additive.
- R12. DES3 and SHA-1 code is **not deleted or reduced**.

### 3.4 Create/check consistency

- R13. Wrap and unwrap, and encrypt and decrypt, must continue to use the same mechanism and IV derivation. The zero-IV `CKM_DES3_CBC_PAD` and AES parameters (`pkcs11.go:209-211`, `565-569`) and the AES-GCM IV handling (`symmetric.go:333`, `352`, `375`) are existing on-wire behaviour. This feature **must not change them**, because that would make previously wrapped blobs undecryptable.
- R14. If any capability is time-dependent or derives randomness from time, creation and check must share one source of truth for that value. No time-dependent capability was found in the files read; the only `time` use read is cosmetic `time.Sleep` in `main.go:66`, `93`. If the audit finds none, record "none found".

## 4. Acceptance criteria

- AC1. With default flags, `wrap-des3`, `unwrap-des3` and `generate-des` (and the legacy `-action wrapKeyWithDES3`, `unwrapASYMWithDES3`, `generateDES`) print a deprecation warning to stderr and otherwise behave exactly as before, including stdout and exit code.
- AC2. With `-allowLegacy`, the same actions still succeed with the same stdout and exit code. The deprecation warning no longer appears (or is reduced to an acknowledgement line). Without the flag, no action is refused.
- AC3. Non-legacy actions (`list`, `generate`, `wrap-aes`, SHA-256 SKI actions and so on) emit no deprecation text.
- AC4. A unit test using the existing `dispatch` seam (`cli.go:16`, `main_test.go`, `cli_test.go:25-53`) verifies the flag parses in both legacy and subcommand forms, and that unknown actions are still rejected.
- AC5. A test verifies warning content (mechanism name, "deprecated") and that it goes to the stderr writer, not stdout.
- AC6. A repository test or documented audit step fails if non-test code imports `math/rand`, or if `bytes.Equal` or `==` is used on values marked secret. The audit result is stated in the PR.
- AC7. `go build`, `go vet` and `go test ./...` pass. The existing CLI tests (`main_test.go:9-26`, `cli_test.go`) pass unmodified except for additive assertions.
- AC8. 001 and 002 (and in-flight features) remain green. The test suites or harnesses they define pass without modification.
- AC9. The README (around `README.md:237-267` and the action table at `README.md:32-53`) documents the deprecation, the flag, and the modern alternatives. `-help` lists the new flag.
- AC10. A diff review shows no deletion of DES3 or SHA-1 code paths, and no change to the mechanism parameters listed in R13.

## 5. Out of scope

- Removing or disabling DES3 or SHA-1 by default, or refusing them without a flag.
- Changing IVs, nonces or mechanism parameters, including replacing the zero IV or the AES-GCM IV scheme. These are on-wire compatibility concerns, listed as follow-ups only.
- Adding new algorithms or mechanisms, or migrating SKI from SHA-1 to something else. SHA-256 SKI output is unchanged.
- Vendor token behaviour, including what an HSM does internally for randomness.
- Fixing unrelated defects noticed during the audit, such as `ExitWithMessage` calls, ignored errors, `namedCurveFromOID` always returning P-256 (`ecdsa.go:372-387`), or the nil dereference risk at `pkcs11.go:1836`. Record them, but do not fix them here.
- Per-mechanism flags, config files, environment-variable switches, or log framework changes.
- Changes to 001 or 002 deliverables beyond keeping them green.

## 6. Open questions

- Q1. Should `-allowLegacy` suppress the warning entirely or downgrade it to a one-line acknowledgement? The answer given ("run and emit deprecation warning") settles only that execution is never refused.
- Q2. Is `generate-des` itself deprecated, or only wrap and unwrap? This spec assumes yes, because the key exists only for the legacy wrap flow.
- Q3. SHA-1 is computed in `GenSKI` as a side effect that no read action prints. Should the warning fire there, or only when a SHA-1 value is consumed or displayed? This spec assumes it fires only when a user-reachable path consumes it.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": true,
    "refs": [
      "pkcs11wrapper/ecdsa.go:182",
      "pkcs11wrapper/ecdsa.go:425",
      "pkcs11wrapper/rsa.go:53",
      "pkcs11wrapper/rsa.go:129",
      "pkcs11wrapper/pkcs11.go:1796",
      "pkcs11wrapper/pkcs11.go:565",
      "pkcs11wrapper/symmetric.go:49",
      "pkcs11wrapper/ecdsa.go:158",
      "pkcs11wrapper/rsa.go:43",
      "cli.go:18",
      "actions.go:94",
      "README.md:237"
    ],
    "assessment": "crypto/rand is already used for all Go-side key, signature and CSR randomness in the files read, and no secret-data comparisons were seen. DES3 wrap/unwrap/generate and the SHA-1 SKI fields exist with no deprecation warning or opt-in flag. This feature adds the warning, one acknowledge flag, docs, an audit and enforcement tests."
  },
  "unverified_claims": [
    { "claim": "No math/rand import or time-seeded randomness exists anywhere in the module", "why": "only pkcs11.go, ecdsa.go, rsa.go, symmetric.go, main.go, cli.go and actions.go were read; the directory could not be listed and no search tool was available, so other files may exist" },
    { "claim": "No secret-derived comparison (bytes.Equal, ==) exists in the unread files", "why": "could not search the module by reading alone; only the files above were opened" },
    { "claim": "Specs 001 and 002 and the in-flight features exist and define the 'green' test suites", "why": "no 001 or 002 spec file was found at the paths tried and the specs directory could not be listed; recent git log lines in the session context mention a SoftHSM2 regression harness and CLI modernization, but I did not read their content" },
    { "claim": "go build, go vet and go test currently pass on the base branch", "why": "no command may be run in this pass" },
    { "claim": "No other user-reachable SHA-1 usage exists besides GenSKI", "why": "unread files and vendored/dependency code were not searched" },
    { "claim": "The attached .fa-artifacts/agent-trace.json lists files such as pkcs11wrapper/legacy.go and legacy_test.go, but those files do not exist in this tree", "why": "the trace is submitter-supplied data describing another revision; I only confirmed by Read that those paths are absent here, not what any other revision contains" }
  ]
}
```
