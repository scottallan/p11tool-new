# Spec 005: PQC PKCS#11 v3.2 mechanism bindings (ML-KEM / ML-DSA)

## 1. Summary

Add post-quantum identifiers and Go types to the `pkcs11wrapper` package. They cover ML-KEM (FIPS 203) and ML-DSA (FIPS 204) as defined in PKCS#11 v3.2: mechanism constants, key-type constants, parameter-set enums, and Go abstractions for PQC key objects.

This is foundation work only.
- It adds no CLI subcommand, flag or user-visible action.
- It adds no HSM round-trip.
- Later features (006 and 007, per the submitter's clarification) build key generation, signing and KEM on top of it.

Sequencing: the submitter says this feature comes "After 002". I could not verify what 002 contains. See `unverified_claims`.

## 2. Why

The wrapper cannot name, label or describe PQC keys today.
- The key-type display map has no PQC entries (`pkcs11wrapper/pkcs11.go:171-181`).
- The mechanism maps hold only three AES entries (`pkcs11wrapper/pkcs11.go:201-212`).

Without shared, tested constants and types, each later feature would invent its own.

## 3. Prior art (checked by reading)

- No `pqc.go`, `pqc_test.go` or earlier spec exists under `/work/pkcs11wrapper` or `/work/specs/005-pqc-pkcs11-mechanism-bindings/`. Each Read returned "File does not exist". I could not list directories, so other files may exist that I did not open.
- `README.md` mentions no ML-KEM, ML-DSA, PQC or post-quantum capability. The nearest content is the subcommand table at `README.md:32-53` and the deprecated-mechanism note at `README.md:237-239`.
- There is no `CHANGELOG.md` (Read failed).
- `go.mod:8` pins `github.com/miekg/pkcs11 v1.1.2`, and `go.mod:3` sets `go 1.24.0`. Whether v1.1.2 defines any ML-KEM or ML-DSA constants is unverified.
- Conclusion: the intent is not implemented. The whole feature is the gap.

## 4. Scope

### In scope
1. **Mechanism constants** with the PKCS#11 v3.2 numeric values:
   - `CKM_ML_KEM_KEY_PAIR_GEN`
   - `CKM_ML_KEM`
   - `CKM_ML_DSA_KEY_PAIR_GEN`
   - `CKM_ML_DSA`
2. **Key-type constants** with the v3.2 values: `CKK_ML_KEM` and `CKK_ML_DSA`.
3. **Parameter-set enums**:
   - ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
   - ML-DSA-44, ML-DSA-65 and ML-DSA-87.
   - Each enum value carries its v3.2 `CKP_*` numeric value.
4. **The parameter-set attribute identifier** (`CKA_PARAMETER_SET`). This is needed so later features can put a parameter set into a key template.
5. **Go types and abstractions for PQC key objects**: a type that identifies the algorithm family and parameter set, and can describe a public or private PQC key object.
6. **Helpers** that map between the enums and their canonical names (for example "ML-KEM-768"), and that validate a parameter set against its algorithm family.
7. **Display-map integration**: the PQC key types are added to the human-readable key-type map so object listings do not show them as unknown. See `pkcs11wrapper/pkcs11.go:162` and `:171-181`. The map is keyed by `byte`, so the key-type values must fit that key type, or the map type must change.
8. **Unit tests** that need no HSM and no shared library.

### Explicitly out of scope
- Any CLI subcommand, flag, legacy `-action` value or README command change. No user-facing action is added.
- PQC key generation, signing, verification, encapsulation or decapsulation. These belong to features 006 and 007, per the submitter.
- New cgo functions for v3.2 entry points such as `C_EncapsulateKey`, `C_DecapsulateKey` and the message-based sign and verify calls. Forking, vendoring or extending `miekg/pkcs11` is also out. This feature uses only the existing generic mechanism and attribute APIs.
- `CKM_HASH_ML_DSA*` pre-hash variants.
- SLH-DSA, stateful hash-based signatures (LMS, XMSS) and hybrid or composite schemes.
- Vendor-specific numeric values (for example Luna). Only the standard v3.2 values are used.
- Changes to existing mechanism behaviour, such as the AES, DES3, RSA and EC paths.
- Any change to the `miekg/pkcs11` version in `go.mod`, unless a reviewer shows it is unavoidable. If it is changed, that is a deviation to be recorded.

## 5. Acceptance criteria

Each criterion is checkable by reading the code or running `go test ./pkcs11wrapper/...`.

**AC-1. Mechanism constants.**
- `pkcs11wrapper` exports the four mechanism constants listed in section 4.
- Each equals the value in the OASIS PKCS#11 v3.2 text.
- The constants are distinct from each other and from every mechanism constant already used in the package.
- A unit test asserts each numeric value. The test cites the v3.2 section the value came from.

**AC-2. Key-type constants.**
- `CKK_ML_KEM` and `CKK_ML_DSA` are exported with the v3.2 values.
- They are distinct from each other and from the existing `CKK_*` values.
- A unit test asserts both values.

**AC-3. Parameter sets.**
- There are exactly six parameter-set values: three for ML-KEM and three for ML-DSA.
- Each has a standard v3.2 numeric value and a canonical string name: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`.
- A test round-trips value to name to value for all six.
- The zero value of the enum, and any value outside the defined set, is rejected as invalid. It must not silently map to a real parameter set.

**AC-4. Family validation.**
- A helper reports which family (ML-KEM or ML-DSA) a parameter set belongs to.
- Pairing an ML-KEM parameter set with an ML-DSA key type, or the reverse, returns an error. A table test covers every cross pairing and every valid pairing.
- The mechanisms are mapped to families in the same way: the ML-KEM mechanisms to ML-KEM, and the ML-DSA mechanisms to ML-DSA.

**AC-5. Key-object abstraction.**
- A Go type represents a PQC key object, holding at least family, parameter set and public or private role.
- Constructing one with an invalid combination returns an error.
- The type does not hold or require a live HSM session or context, so it is testable without a token.
- The abstraction does not expose any key-generation, signing or KEM method.

**AC-6. Attribute template support.**
- A helper builds the PKCS#11 attribute entries for a PQC key template. It uses the existing `pkcs11.NewAttribute` machinery and is built from the key type and parameter set.
- A unit test checks the attribute types and encoded values for one parameter set per family.
- The helper makes no call into the HSM.

**AC-7. Listing display.**
- Looking up `CKK_ML_KEM` or `CKK_ML_DSA` in the key-type display map yields `"CKK_ML_KEM"` or `"CKK_ML_DSA"`.
- Existing entries (`pkcs11wrapper/pkcs11.go:171-181`) are unchanged in value.
- Adding the PQC entries does not change the output for existing key types.

**AC-8. No user-facing change.**
- No file in the CLI layer changes behaviour. That covers `main.go`, the cobra commands, the legacy flag set and the `-action` dispatch.
- `README.md` has no new command documentation.
- The existing subcommand and legacy-action table (`README.md:32-53`) is unchanged.

**AC-9. Tests and build.**
- New tests are in `pkcs11wrapper/` and need no HSM, no SoftHSM and no network.
- `go build ./...` and `go vet ./pkcs11wrapper/...` pass with `CGO_ENABLED=1`.
- All pre-existing tests still pass.

**AC-10. Dependencies.**
- No new third-party module is added.
- The `go` directive stays at 1.24.0 (`go.mod:3`).

**AC-11. Hygiene.**
- New identifiers follow the naming already used in `pkcs11wrapper`.
- Each numeric constant has a short comment naming its source in the v3.2 specification.
- No dead code, and no stubs for the 006 and 007 operations.

## 6. Risks and notes

- The numeric values must be copied from the published OASIS PKCS#11 v3.2 text, not from memory or from a vendor header. A wrong value would fail only against a real v3.2 token.
- The `byte`-keyed key-type map (`pkcs11wrapper/pkcs11.go:162`) is a constraint to check when choosing how to hold the new key types.
- Draft or vendor builds of v3.2 may use different values. The submitter has chosen the final standard values, so tests should pin those.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": false,
    "refs": [
      "pkcs11wrapper/pkcs11.go:162",
      "pkcs11wrapper/pkcs11.go:171",
      "pkcs11wrapper/pkcs11.go:201",
      "go.mod:8",
      "README.md:32",
      "README.md:237"
    ],
    "assessment": "No PQC (ML-KEM / ML-DSA) constants, types or docs were found in the files I could read. Nothing relevant exists in the README, and there is no CHANGELOG. The key-type and mechanism maps hold only classical entries, so the whole feature is the remaining gap."
  },
  "unverified_claims": [
    {
      "claim": "No other file in the repository (beyond those I opened) defines ML-KEM, ML-DSA or PQC identifiers.",
      "why": "could not be checked by reading; no command may be run in this pass. I had no directory-listing or search tool, so I opened only likely files. pqc.go, pqc_test.go and the spec path all returned 'File does not exist'."
    },
    {
      "claim": "miekg/pkcs11 v1.1.2 does not already export CKM_ML_KEM*, CKM_ML_DSA*, CKK_ML_* or CKA_PARAMETER_SET.",
      "why": "could not be checked by reading; the dependency source is not in the workspace tree I could reach, and I could not search for it."
    },
    {
      "claim": "The exact PKCS#11 v3.2 numeric values for the mechanisms, key types, CKA_PARAMETER_SET and CKP_* parameter sets, and whether the key-type values fit in a byte.",
      "why": "could not be checked by reading; the OASIS v3.2 text is not in the workspace and the network is unavailable. The spec requires values from the published standard and deliberately does not hard-code them."
    },
    {
      "claim": "Feature 002 exists and is already merged or in a state this feature can build on.",
      "why": "could not be checked by reading; the submitter wrote 'After 002', but I found no 002 spec, and git history cannot be inspected without running commands."
    },
    {
      "claim": "Features 006 and 007 will provide keygen, sign and KEM.",
      "why": "taken from the submitter's clarification text only; no 006 or 007 spec was found."
    },
    {
      "claim": "Existing tests pass and the package builds today.",
      "why": "could not be checked by reading; no command may be run in this pass."
    }
  ]
}
```
