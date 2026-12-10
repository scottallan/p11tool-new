# Spec 006: PQC key generation + listing (ML-KEM-768, ML-DSA-65, parameter sets)

## 1. What and why

`p11tool-new` can generate and list classical keys on a PKCS#11 token, but it cannot generate post-quantum keys. This feature extends the `generate` and `list` actions so an operator can:

1. Create an ML-KEM or ML-DSA key pair on the token, choosing the parameter set through the existing `-keyType` flag. Examples are `-keyType ML-KEM-768` and `-keyType ML-DSA-65`. All six standard parameter sets are covered: ML-KEM-512/768/1024 and ML-DSA-44/65/87.
2. See those keys when listing the token, with their key type and parameter set visible.

The feature follows the existing key-generation UX (same flags, same legacy and subcommand forms, same error and exit-code conventions). Classical behaviour is unchanged.

Interface decision, from the submitter's clarification and treated here as a requirement:

- The feature uses standard PKCS#11 v3.2 only: `CKK_ML_KEM` / `CKK_ML_DSA`, `CKM_ML_KEM_KEY_PAIR_GEN` / `CKM_ML_DSA_KEY_PAIR_GEN`, and `CKA_PARAMETER_SET`.
- It uses the constants and types delivered by feature 005.
- It uses no vendor-proprietary mechanisms.

Dependencies:

- **005** supplies the PQC constants and parameter-set model.
- **008** supplies the PQC-capable token used for end-to-end testing.

## 2. Prior art in this repository (what exists today)

- **Feature 005 is in the tree.**
  - `pkcs11wrapper/pqc.go:10-36` defines `CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKK_ML_KEM`, `CKK_ML_DSA`, `CKA_PARAMETER_SET` and the `CKP_*` values.
  - `pkcs11wrapper/pqc.go:92-161` defines `PQCParameterSet` for the six sets, with canonical names such as `"ML-KEM-768"`, `PQCParameterSets()`, `Family()`, `CKP()` and `ParsePQCParameterSet`.
  - `pkcs11wrapper/pqc.go:223-286` defines `PQCKey`, `NewPQCKey`, `PQCKey.Attributes` and `PQCKeyTemplate`, which build the class, key-type and parameter-set attributes. They are used for template construction only.
  - `pkcs11wrapper/pqc.go:189-203` defines `ValidatePQCMechanism`, which checks mechanism/parameter-set family agreement.
  - `pkcs11wrapper/pqc_test.go` unit-tests these helpers. Exact-case parsing is asserted at `pkcs11wrapper/pqc_test.go:93-95`.
- **Listing already has partial PQC awareness.**
  - `CKA_KEY_TYPE_MAP` maps `CKK_ML_KEM` and `CKK_ML_DSA` to display names (`pkcs11wrapper/pkcs11.go:180-181`). This is tested at `pkcs11wrapper/pqc_test.go:249-260`.
  - `ListObjects` renders a fixed 8-column table (`pkcs11wrapper/pkcs11.go:411`) and never reads `CKA_PARAMETER_SET`.
  - `runList` lists all objects with an empty template (`actions.go:136-139`).
- **There is no PQC key generation.**
  - `runGenerate` accepts only `RSA` and `EC` and otherwise returns `generate supports keyType EC or RSA, got %q` (`actions.go:164-175`).
  - The `generate` command's short text says "Generate an EC or RSA key pair" (`actions.go:83`).
  - The `-keyType` flag usage lists `EC,RSA,GENERIC_SECRET,AES,SHA256_HMAC,SHA384_HMAC,DES3` and no PQC names (`cli.go:26`).
  - No code path in the files read invokes `CKM_ML_*_KEY_PAIR_GEN`. Nothing was found that calls `GenerateKeyPair` with the PQC mechanisms, but this was checked by reading the files named here, not by a repository-wide search.
- **Existing UX to mirror.**
  - EC generation creates a public and private key that share one `CKA_ID` (`README.md:81`).
  - Failures print `Error: <action> failed: <cause>` to stderr, with exit code 1 for operation failures and 2 for usage errors (`README.md:55-56`, `cli.go:106-114`, `cli.go:155-157`).
  - Both the legacy `-action generate` form and the `generate` subcommand run the same handler (`README.md:19-20`, `actions.go:83-84`).

Conclusion: the intent is not already implemented. The remaining gap is wiring generation (`generate`), parameter-set display (`list`), CLI help and docs, and tests, on top of the 005 helpers.

## 3. Acceptance criteria

Each criterion is checkable by a unit test, a CLI invocation, or an integration run on the 008 token.

### Generation

- **AC-1.** `generate -keyType ML-KEM-768` (subcommand form) and `-action generate -keyType ML-KEM-768` (legacy form) each create exactly one public and one private key object on the token. Both have `CKA_KEY_TYPE=CKK_ML_KEM` and `CKA_PARAMETER_SET=CKP_ML_KEM_768`, and the operation reports success with exit code 0.
- **AC-2.** The same holds for `ML-DSA-65` with `CKK_ML_DSA` and `CKP_ML_DSA_65`.
- **AC-3.** All six names (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) are accepted and produce the matching `CKA_PARAMETER_SET`. Names are matched exactly and case-sensitively, consistent with `ParsePQCParameterSet`.
- **AC-4.** The mechanism passed to key-pair generation is `CKM_ML_KEM_KEY_PAIR_GEN` for ML-KEM names and `CKM_ML_DSA_KEY_PAIR_GEN` for ML-DSA names. A unit test with no HSM verifies the name-to-mechanism, key-type and parameter-set selection, including the family-mismatch rejections in `ValidatePQCMechanism` and `ValidatePQCKeyType`.
- **AC-5.** The public and private key of a generated pair share the same `CKA_ID` and `CKA_LABEL`, mirroring EC (`README.md:81`). The label comes from `-keyLabel`, whose existing default is `tmpkey` (`cli.go:28`). The pair is a persistent token object, as EC and RSA keys are. Intended usage for each key:
  - ML-KEM public key: encapsulate. ML-KEM private key: decapsulate.
  - ML-DSA public key: verify. ML-DSA private key: sign.
- **AC-6.** Invalid input fails without creating any object on the token. The error goes to stderr as `Error: generate failed: ...`, with exit code 1 or 2 per the existing convention. Invalid input includes:
  - an unknown or misspelled name, e.g. `ML-KEM-256` or `ml-kem-768`;
  - a bare family name such as `ML-KEM` or `ML-DSA` with no parameter set (no default parameter set is inferred).
  The message for an unknown name lists the valid PQC names.
- **AC-7.** If the token does not support the required mechanism or parameter set (for example, the library returns a mechanism-invalid or parameter-set error), the tool exits non-zero with an error naming the parameter set and the underlying PKCS#11 error. It does not panic and does not leave a half-created pair (a public key without its private key, or the reverse).
- **AC-8.** The existing "supports keyType EC or RSA" error text (`actions.go:174`), the `generate` short description (`actions.go:83`) and the `-keyType` usage text (`cli.go:26`) are updated to mention the PQC names. The legacy flag set (names and defaults) is otherwise unchanged.

### Listing

- **AC-9.** After AC-1 and AC-2, `list` shows the PQC public and private keys with `CKO_PUBLIC_KEY` / `CKO_PRIVATE_KEY`, the label, the shared `CKA_ID`, and `CKK_ML_KEM` / `CKK_ML_DSA` as the key type. It also shows the parameter set by canonical name (e.g. `ML-KEM-768`) for each PQC row.
- **AC-10.** If a token returns no `CKA_PARAMETER_SET` for an object, or returns a value outside the six defined sets, `list` still completes. It marks that row's parameter set as unknown and does not panic. (The current `ListObjects` panics on attribute-read errors at `pkcs11wrapper/pkcs11.go:429-431` and `pkcs11wrapper/pkcs11.go:480-482`. The new parameter-set read must not add another such path.)
- **AC-11.** `list` output for classical objects (RSA, EC, secret keys, certificates) is byte-for-byte unchanged when no PQC objects are present. The existing key-length, subject and issuer behaviour is preserved, and the `-maxObjectsToList` flag still applies.

### Non-regression and quality

- **AC-12.** Classical generation (`EC`, `RSA`) behaves exactly as before for the same inputs. The other generate-style actions (`generate-aes`, `generate-des`, `generate-secret`, `generate-import`) and their errors are untouched.
- **AC-13.** `README.md` gains a PQC generate-and-list example, with its command forms and flags, in the style of the existing EC and RSA sections.
- **AC-14.** `go build` and `go vet` succeed with cgo enabled. Unit tests that need no HSM cover AC-3, AC-4, AC-6 and the parameter-set rendering rules of AC-9 and AC-10. Existing tests, including `pkcs11wrapper/pqc_test.go`, still pass.
- **AC-15.** An integration run on the PQC-capable token from feature 008 demonstrates, for at least `ML-KEM-768` and `ML-DSA-65`, that generate then list produces the expected objects (AC-1, AC-2, AC-5, AC-9). Evidence of that run (commands and output) is recorded in the PR.

## 4. Out of scope

- Any use of the generated keys: encapsulate/decapsulate, sign/verify, derive, or `CKM_ML_KEM` / `CKM_ML_DSA` operations.
- Import, export, wrap, unwrap, delete-specific handling, CSR or certificate generation, SKI computation, and `generate-import` (software generation) for PQC keys.
- Vendor-specific or proprietary PQC mechanisms and constants (Luna or other).
- Hybrid or composite algorithms (e.g. ML-KEM combined with X25519, or composite signatures) and pre-hash ML-DSA variants (HashML-DSA).
- Seed-based key generation or key extraction, and non-default PQC key attributes beyond parameter set, label and ID. Per-key attribute flags (such as extractable or sensitive) beyond what the existing keygen sets are also out of scope.
- Other PQC families (SLH-DSA, XMSS and so on) and other parameter sets.
- Changing the existing classical generation behaviour or output, other than the help and error text that must mention PQC (AC-8).
- Adding or modifying the PQC test token itself (that is feature 008), or any change to the PKCS#11 binding or constants (feature 005), unless a gap is found. Such a gap must be reported rather than silently worked around.
- Moving the default `-keyType` away from `EC`.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": true,
    "refs": [
      "pkcs11wrapper/pqc.go:10",
      "pkcs11wrapper/pqc.go:92",
      "pkcs11wrapper/pqc.go:223",
      "pkcs11wrapper/pqc_test.go:93",
      "pkcs11wrapper/pqc_test.go:249",
      "pkcs11wrapper/pkcs11.go:180",
      "pkcs11wrapper/pkcs11.go:411",
      "pkcs11wrapper/pkcs11.go:429",
      "actions.go:83",
      "actions.go:136",
      "actions.go:164",
      "cli.go:26",
      "README.md:81"
    ],
    "assessment": "Feature 005 already provides the PQC constants, parameter-set parsing, template building and key-type display names, but nothing calls CKM_ML_*_KEY_PAIR_GEN: runGenerate only accepts EC and RSA, and list never reads CKA_PARAMETER_SET. This feature adds the generate wiring, parameter-set display in list, help and docs text, and tests."
  },
  "unverified_claims": [
    { "claim": "Spec files for features 005 and 008 exist and describe the constants and the PQC token as assumed here", "why": "could not be checked by reading; no spec files other than the code were opened, and their names are unknown. No command may be run in this pass." },
    { "claim": "A PQC-capable PKCS#11 v3.2 token (feature 008) is available in this repository or test environment", "why": "no file describing or configuring such a token was found among the files read; its presence cannot be settled by reading alone." },
    { "claim": "github.com/miekg/pkcs11 v1.1.2 (go.mod:8) can pass the PQC mechanism and CKA_PARAMETER_SET values through to a v3.2 library, including generating a key pair with these mechanisms", "why": "the vendored or module-cache library source was not read and no build or run was possible." },
    { "claim": "No other code path in the repository already generates PQC keys", "why": "only cli.go, actions.go, main.go, pkcs11wrapper/pqc.go, pqc_test.go and parts of pkcs11wrapper/pkcs11.go and ecdsa.go were read; no repository-wide search was available (the Read tool cannot list directories or grep)." },
    { "claim": "Whether the token returns CKA_PARAMETER_SET for PQC objects, and what it returns on failure", "why": "depends on the token's behaviour, which cannot be observed without running commands." },
    { "claim": "Existing tests in the main package and any golden output for list or generate", "why": "no test files for the main package were found by the file names guessed; their existence and contents were not verified." }
  ]
}
```
