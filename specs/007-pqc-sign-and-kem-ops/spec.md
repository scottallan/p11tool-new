# Spec 007: PQC signing (ML-DSA) and KEM (ML-KEM encapsulate/decapsulate) actions

## 1. Summary

p11tool-new can already generate and list ML-KEM and ML-DSA key pairs. It has no way to use them. This feature adds four token-backed actions that put those keys to work:

| Operation | Mechanism family | Key used |
| --- | --- | --- |
| ML-DSA sign | `CKM_ML_DSA` | private ML-DSA key |
| ML-DSA verify | `CKM_ML_DSA` | public ML-DSA key |
| ML-KEM encapsulate | `CKM_ML_KEM` | public ML-KEM key |
| ML-KEM decapsulate | `CKM_ML_KEM` | private ML-KEM key |

The actions follow the conventions of the existing `SignHMAC384` action and the wrap/unwrap actions. These are label-based key lookup, shared connection flags, file output through `-outFile`, and the `Error: <action> failed: <cause>` error contract. Classical signing, wrapping and every existing action are unchanged.

Dependencies: the PQC mechanism and constant bindings (005) and the PQC key generation and listing (006). This feature does not generate keys. Integration testing happens on the PQC-capable token (008).

## 2. Prior art (what exists today)

Read in this tree:

- PQC key generation and listing exists and is documented (`README.md:93-102`). `generate -keyType ML-KEM-768|ML-DSA-65|...` creates public and private keys that share `CKA_LABEL` and `CKA_ID` and are persistent token objects. The dispatch is at `actions.go:175-176`.
- PQC constants exist in `pkcs11wrapper/pqc.go`: `CKM_ML_KEM` (`:14`), `CKM_ML_DSA` (`:18`), `CKK_ML_KEM` (`:21`), `CKK_ML_DSA` (`:23`), `CKA_PARAMETER_SET` (`:26`), the six parameter sets (`:29-35`), and helpers such as `PQCFamilyFromKeyType` (`:68`) and `ValidatePQCMechanism` (`:190`).
- The action registry `actionDefs` (`actions.go:78-122`) has no entry for ML-DSA sign or verify, or for ML-KEM encapsulate or decapsulate. The README action table (`README.md:32-53`) lists none either. The only PQC action is `generate`.
- `pqc.go` defines only the identifiers `CKM_ML_KEM` and `CKM_ML_DSA`. It defines no encapsulate or decapsulate call, and no sign or verify call for PQC.
- Patterns to mirror:
  - `SignHMAC384` (`actions.go:116-117`, `runSignHMAC384` at `actions.go:226-238`) finds a key by label through `findOne` (`actions.go:240-249`).
  - Wrap actions (`actions.go:102-105`, `runWrap` at `actions.go:275-306`) use `-outFile`, `-byCKAID`, `-wrapKey` and `-noDec`.
- CLI plumbing:
  - Every action is registered once in `actionDefs`. That registry drives both the subcommand form and the legacy `-action` form (`cli.go:130-139`, `cli.go:181-183`).
  - Flags are declared centrally in `newFlagSet` (`cli.go:19-42`).
  - Errors are reported as `Error: <action> failed: <cause>`, with exit code 1 for operation failures and 2 for usage errors (`cli.go:106-114`, `cli.go:155-157`).
  - The `dispatch` variable (`cli.go:15-16`) is a test seam for observing routing without an HSM.
- Existing help test: `main_test.go:17` asserts that listed action names appear in `-help` output.

Conclusion: the intent is not implemented. The remaining gap is the four actions, the minimal new flags they need, the token calls behind them, tests, and docs.

## 3. Goals

1. A user can sign a message with an ML-DSA private key on the token and write the signature to a file.
2. A user can verify a message and signature against an ML-DSA public key on the token and get an unambiguous pass or fail, including in exit status.
3. A user can encapsulate to an ML-KEM public key on the token and obtain a ciphertext and a shared secret.
4. A user can decapsulate a ciphertext with an ML-KEM private key on the token and obtain the same shared secret.
5. All four are available in both the subcommand form and the legacy `-action` form, and are documented.

## 4. Interface

### 4.1 Action names

Each action has a legacy `-action` value and a subcommand, matching the existing pairing style (`SignHMAC384` / `sign-hmac384`).

| Legacy `-action` | Subcommand |
| --- | --- |
| `SignMLDSA` | `sign-mldsa` |
| `VerifyMLDSA` | `verify-mldsa` |
| `EncapsMLKEM` | `encaps-mlkem` |
| `DecapsMLKEM` | `decaps-mlkem` |

All four are HSM actions. They take the shared connection flags `--lib`, `--slot`, `--pin` and `--less` with the same defaults as today. They appear in `--help`, in the legacy `-help` listing, and in the legacy-to-subcommand mapping table.

### 4.2 Flags

Existing flags are reused with their current names and defaults: `-keyLabel`, `-byCKAID`, `-outFile`, `-lib`, `-slot`, `-pin`, `-less`.

New flags are the minimum needed. They are declared with the same legacy contract (single or double dash accepted):

| Flag | Used by | Meaning |
| --- | --- | --- |
| `-inFile <path>` | sign, verify | File whose bytes are the message |
| `-data <string>` | sign, verify | Message given inline. Mutually exclusive with `-inFile` |
| `-sigFile <path>` | verify | File containing the signature to check |
| `-ctFile <path>` | decaps | File containing the ML-KEM ciphertext |
| `-secretFile <path>` | encaps, decaps | Destination for the shared secret |

Per action:

| Action | Required input | Output |
| --- | --- | --- |
| `SignMLDSA` | `-keyLabel` (or `-byCKAID`) and one of `-inFile` or `-data` | Raw signature bytes written to `-outFile` |
| `VerifyMLDSA` | `-keyLabel` (or `-byCKAID`), one of `-inFile` or `-data`, and `-sigFile` | A pass or fail result. No file is written |
| `EncapsMLKEM` | `-keyLabel` (or `-byCKAID`) | Raw ciphertext bytes to `-outFile`, and the shared secret to `-secretFile` |
| `DecapsMLKEM` | `-keyLabel` (or `-byCKAID`) and `-ctFile` | Shared secret to `-secretFile` |

`-keyType` is not needed. The parameter set is taken from the key on the token (`CKA_PARAMETER_SET`), not from a flag.

### 4.3 Key selection

- The key is looked up by `CKA_LABEL`, or by `CKA_ID` with `-byCKAID`, as the wrap actions do.
- The object class is constrained, because the public and private keys from keygen share a label (`README.md:101`):

| Action | Required key |
| --- | --- |
| sign | `CKO_PRIVATE_KEY` of type `CKK_ML_DSA` |
| verify | `CKO_PUBLIC_KEY` of type `CKK_ML_DSA` |
| encaps | `CKO_PUBLIC_KEY` of type `CKK_ML_KEM` |
| decaps | `CKO_PRIVATE_KEY` of type `CKK_ML_KEM` |

### 4.4 Mechanisms and cryptographic scope

- Standard PKCS#11 v3.2 only: `CKM_ML_DSA` for sign and verify, and `CKM_ML_KEM` with the v3.2 encapsulate and decapsulate operations for KEM. The submitter calls these `C_Encapsulate` and `C_Decapsulate`.
- No vendor-specific mechanisms.
- ML-DSA is the pure variant, with no context string supplied by the tool.
- HashML-DSA and user-supplied context strings are out of scope (section 7).

## 5. Acceptance criteria

Criteria marked **[token]** need a PQC-capable token (008) and are exercised there. All others must be verifiable without an HSM, using the `dispatch` seam, the action registry, and pure-Go logic.

### 5.1 Registration and CLI surface

- AC-1. `SignMLDSA`, `VerifyMLDSA`, `EncapsMLKEM` and `DecapsMLKEM` are valid legacy `-action` values, and the unknown-action error text lists them.
- AC-2. `sign-mldsa`, `verify-mldsa`, `encaps-mlkem` and `decaps-mlkem` exist as subcommands. `<cmd> --help` shows only the flags relevant to that command, plus the connection flags.
- AC-3. Both the legacy and subcommand forms route to the same handler, as established for the existing actions (`README.md:19-20`).
- AC-4. Root `--help`, legacy `-help`, and the mapping table (`cli.go:54-65`) list all four actions. Each is placed in a group that is rendered in those outputs.
- AC-5. The README action table (`README.md:32-53`) gains four rows. The README gains a PQC sign/verify and encaps/decaps usage section with one example per action.
- AC-6. `main_test.go`'s help assertion list (`main_test.go:17`) is extended to include the four new action names.

### 5.2 Input validation (no HSM needed, fails before any token call)

- AC-7. `-inFile` and `-data` given together is a usage error (exit 2). Neither given to sign or verify is a usage error.
- AC-8. `VerifyMLDSA` without `-sigFile`, `DecapsMLKEM` without `-ctFile`, and `EncapsMLKEM` or `DecapsMLKEM` without `-secretFile` are usage errors (exit 2) naming the missing flag.
- AC-9. An unreadable `-inFile`, `-sigFile` or `-ctFile` produces an operation error (exit 1) that names the path. An empty `-sigFile` or `-ctFile` is rejected the same way.
- AC-10. An empty message is handled deterministically. Either it is accepted and signed, or it is rejected with a clear error. The spec requires that behavior to be documented and tested, not left to the token.

### 5.3 Key resolution

- AC-11. A label that matches no object of the required class and key type yields `Error: <action> failed: ... not found on token` with exit 1. The wording follows the existing `findOne` message (`actions.go:246`).
- AC-12. **[token]** Pointing sign at an ML-KEM key, or encaps at an ML-DSA key, fails with an error that names the expected and actual key family. The key family check uses the `CKA_KEY_TYPE` value.
- AC-13. **[token]** When the public and private keys share a label, sign and decaps use the private key, and verify and encaps use the public key. Each action works without a disambiguating flag beyond `-keyLabel`.
- AC-14. **[token]** `-byCKAID` selects the key by `CKA_ID` for all four actions.

### 5.4 ML-DSA behavior

- AC-15. **[token]** `SignMLDSA` writes the raw signature to `-outFile` and exits 0. The signature length matches the key's parameter set. Per FIPS 204 that is 2420 bytes for ML-DSA-44, 3309 for ML-DSA-65 and 4627 for ML-DSA-87.
- AC-16. **[token]** `VerifyMLDSA` on the unmodified message, the signature from AC-15 and the matching public key prints an explicit success line and exits 0.
- AC-17. **[token]** `VerifyMLDSA` exits 1 with `Error: VerifyMLDSA failed: ...` that states the signature is invalid, when any of these holds:
  - the message differs by one bit
  - the signature differs by one bit
  - the public key belongs to a different key pair
- AC-18. **[token]** An invalid signature (AC-17) is distinguishable from an operational failure such as a missing key, a bad PIN or a token error. The message text differs, and an invalid signature is not reported as success in any case.
- AC-19. **[token]** Sign then verify round-trips for all three ML-DSA parameter sets (44, 65, 87) when the token supports them. Unsupported sets surface the token's error and do not crash.

### 5.5 ML-KEM behavior

- AC-20. **[token]** `EncapsMLKEM` writes the raw ciphertext to `-outFile` and the shared secret to `-secretFile`, and exits 0. Per FIPS 203 the ciphertext is 768 bytes for ML-KEM-512, 1088 for ML-KEM-768 and 1568 for ML-KEM-1024, and the shared secret is 32 bytes.
- AC-21. **[token]** `DecapsMLKEM` with the matching private key and the ciphertext from AC-20 writes a shared secret byte-identical to the one `EncapsMLKEM` produced.
- AC-22. **[token]** Two `EncapsMLKEM` runs against the same public key produce different ciphertexts and different shared secrets.
- AC-23. **[token]** `DecapsMLKEM` with a modified ciphertext, or with a private key from a different pair, does not reproduce the original shared secret. ML-KEM implicit rejection means the token may return success with a different secret. The tool must not claim the secrets match, and must not write a secret file that implies success when the token returned an error.
- AC-24. **[token]** Encaps then decaps round-trips for all three ML-KEM parameter sets (512, 768, 1024) when the token supports them.

### 5.6 Secret handling and side effects

- AC-25. The shared secret is never printed to stdout or stderr, including by wrapper-level diagnostic printing. This is stricter than `SignHMAC384`, which prints its MAC (`actions.go:236`). A shared secret is key material.
- AC-26. The `-secretFile` is created with permissions no broader than `0600`. The existing wrap actions write with `0644` (`actions.go:298`) and must not be copied for the secret.
- AC-27. `-secretFile` and `-outFile` resolving to the same path is rejected before any token call.
- AC-28. **[token]** After encaps or decaps, the token holds no extra objects from the operation. A `list` before and after shows the same object count. Any temporary session key created to carry the shared secret is destroyed on both success and failure paths.
- AC-29. The session is logged out and closed on every path, as `withHSM` already does (`main.go:110-151`).
- AC-30. A panic inside an action is reported as `<action> failed: internal error: ...`, as `executeAction` does today (`cli.go:145-149`).

### 5.7 Error and exit contract

- AC-31. Operation failures print `Error: <action> failed: <cause>` to stderr and exit 1. Usage errors exit 2. Both are as in `cli.go:106-114`.
- AC-32. Token errors (`CKR_*`) are propagated in the cause text, not swallowed.

### 5.8 No regressions

- AC-33. Every pre-existing action keeps its name, flags, defaults, output text and exit codes. This explicitly includes `SignHMAC384`, `wrapKeyWithAES`, `wrapKeyWithDES3`, `unwrapASYMWithDES3`, `testEc`, `testRsa`, and `generate` for EC, RSA and PQC key types.
- AC-34. The existing flag defaults are unchanged. In particular `-outFile` stays `out.pem` and `-keyLabel` stays `tmpkey`. New flags have no side effect on the classical actions.
- AC-35. The legacy deprecation behavior for DES3 and SHA-1 (`README.md:248-250`) is untouched. The new actions use no deprecated mechanism and need no `-allowLegacy`.
- AC-36. `go build` and `go test ./...` pass on a host with no token present. Tests that need a token skip with an explicit message and do not fail.

## 6. Test expectations

- Unit tests with no HSM, using the `dispatch` seam and the action registry, covering AC-1 through AC-11 and AC-25 through AC-27. This includes flag parsing, routing and mutual-exclusion errors.
- Pure-Go tests for any new helper logic, for example class and key-type selection, parameter-set to expected-size mapping, and file permission handling.
- A token test suite for the **[token]** criteria, run against the 008 PQC token and gated on an environment-driven token configuration. It skips cleanly when no token is configured.

## 7. Out of scope

- ML-KEM or ML-DSA key generation, import, deletion, or new `-keyType` values. That is 006, which already provides `generate` and `list`.
- HashML-DSA mechanisms (`CKM_HASH_ML_DSA*`), pre-hash signing, user-supplied or non-empty ML-DSA context strings, and deterministic or hedged signing options.
- Using the shared secret downstream, such as KDF, key wrapping, or deriving AES keys from it. The tool only writes the secret out.
- Keeping the shared secret on the token as a persistent object. Printing the secret as hex to stdout is also out.
- Hybrid or composite schemes (for example ML-KEM combined with ECDH), PQC certificates or CSRs, and X.509 or SPKI export of PQC keys.
- Any change to the classical sign, verify, derive, wrap or unwrap actions, or to how they are invoked.
- Vendor-specific mechanisms or token-specific workarounds.
- Building or provisioning the PQC test token (008), or changing the PQC constants or parameter-set tables from 005, beyond additions strictly needed for these operations.
- Batch or multi-message signing, streaming of very large inputs, and a multi-part (`C_SignUpdate`) interface.

## 8. Decisions made where the input was silent

These choices are made so the spec is checkable. A reviewer may challenge them, but each criterion above assumes them.

- Action and flag names (section 4) were chosen by this spec. The input only said to mirror existing patterns.
- The shared secret goes to a file with `0600` permissions. The submitter's clarification did not say whether it goes to a file, to hex on stdout, or stays on the token. A file is chosen because it avoids leaking key material through logs and shell history, and because it matches the file-based `-outFile` convention.
- ML-DSA is pure with no context. The clarification answer covered the PKCS#11 interface but not HashML-DSA or context strings.
- `-data` and `-inFile` are both offered because the clarification said "input data/file".

## Prior art and evidence

```json
{
  "prior_art": {
    "found": true,
    "refs": [
      "README.md:32-53",
      "README.md:93-102",
      "pkcs11wrapper/pqc.go:14",
      "pkcs11wrapper/pqc.go:18",
      "actions.go:78-122",
      "actions.go:175-176",
      "actions.go:226-249",
      "actions.go:275-306",
      "cli.go:15-42",
      "cli.go:54-65",
      "cli.go:106-159",
      "main_test.go:17",
      "go.mod:8"
    ],
    "assessment": "PQC key generation/listing (006) and the CKM_ML_KEM/CKM_ML_DSA constants (005) already exist, but the action registry has no ML-DSA sign/verify or ML-KEM encaps/decaps action and the README documents none. This feature adds those four actions, their minimal new flags, the token calls behind them, tests and docs."
  },
  "unverified_claims": [
    {
      "claim": "No other file in the tree already implements ML-DSA sign/verify or ML-KEM encaps/decaps wrapper functions.",
      "why": "could not be checked by reading; no command may be run in this pass. Only the files named in refs were read, and the file defining GeneratePQC/LooksLikePQCKeyType and SignHmacSha384 inside pkcs11wrapper was not located without Grep or LS. The absence claim rests on the action registry (actions.go:78-122), the README table, and pqc.go."
    },
    {
      "claim": "github.com/miekg/pkcs11 v1.1.2 (go.mod:8) does or does not expose the PKCS#11 v3.2 encapsulate/decapsulate calls and ML-DSA mechanism parameters.",
      "why": "could not be checked by reading; the vendored or module-cache source was not opened. If it lacks them, the feature must add them through cgo, which affects effort and risk but not the acceptance criteria."
    },
    {
      "claim": "The exact PKCS#11 v3.2 function names (submitter wrote C_Encapsulate/C_Decapsulate; the standard may name them C_EncapsulateKey/C_DecapsulateKey), and the numeric values of CKM_ML_KEM/CKM_ML_DSA/CKK_*/CKA_PARAMETER_SET in pqc.go, match the published standard.",
      "why": "could not be checked by reading; the PKCS#11 v3.2 specification text is not in the repository and the network is unavailable."
    },
    {
      "claim": "Per FIPS 203/204, ML-DSA-44/65/87 signatures are 2420/3309/4627 bytes, ML-KEM-512/768/1024 ciphertexts are 768/1088/1568 bytes, and the ML-KEM shared secret is 32 bytes.",
      "why": "external standards facts used as acceptance thresholds; not verifiable from the repository by reading."
    },
    {
      "claim": "In PKCS#11 v3.2, encapsulation returns the shared secret as a token key object that must be made extractable and read via CKA_VALUE, rather than as raw bytes.",
      "why": "could not be checked by reading; depends on the v3.2 specification and the 008 token's behavior. AC-28 is written to hold regardless of which form the token uses."
    },
    {
      "claim": "Keys produced by the existing generate action carry the usage attributes (CKA_SIGN, CKA_VERIFY, CKA_ENCAPSULATE, CKA_DECAPSULATE) needed by these operations.",
      "why": "the GeneratePQC implementation was not read, so its key templates are unknown."
    },
    {
      "claim": "The spec numbers 005, 006 and 008 correspond to the PQC bindings, key generation, and PQC token test features referenced in the description.",
      "why": "no specs/ directory contents could be listed or read. The commit log shows bindings and keygen merged (PRs #19 and #20), but spec numbering and the existence of 008 could not be confirmed by reading."
    },
    {
      "claim": "The attached .fa-artifacts/agent-trace.json accurately describes the current tree.",
      "why": "it lists main.go ranges up to line 420 and an existing specs/007-pqc-sign-and-kem-ops/spec.md, but main.go has only 168 lines and no spec existed at that path when read, so the trace does not match this working tree and was not relied on."
    }
  ]
}
```
