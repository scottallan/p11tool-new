# Spec 008: PQC test harness (openCryptoki/SoftHSMv3), CI matrix, and docs/migration guide

## Summary

The tool already has PQC actions: key generation and listing, ML-DSA sign/verify, and ML-KEM encapsulate/decapsulate (README.md:97-121). Nothing in the tree shows these actions being run against a real PQC-capable token in CI. This feature closes that gap in three parts:

1. A PQC-capable PKCS#11 token provisioned in CI.
2. A second CI lane that runs the ML-KEM/ML-DSA suite end to end, matrixed with the classical SoftHSM2 lane from feature 001.
3. A rewritten README/usage doc covering current capability, the PQC actions, and a classical-to-PQC migration guide.

SoftHSM2 cannot do PQC, so it stays the classical lane only.

## Prior art (what exists today, what is missing)

- PQC actions exist and are documented: the subcommand table lists `sign-mldsa`, `verify-mldsa`, `encaps-mlkem` and `decaps-mlkem` (README.md:50-53). PQC key generation and valid parameter-set names are at README.md:97-106. Sign/verify and encaps/decaps usage and behaviour are at README.md:108-121. This feature does not re-implement them.
- Not found in the tree: a `.github/workflows/ci.yml` (read attempt: file does not exist), a `CHANGELOG.md` (does not exist), and `scripts/setup-opencryptoki.sh`, `scripts/setup-softhsm2.sh`, `e2e/harness.go` and `specs/008-pqc-test-harness-and-docs/spec.md` (none exist). A directory listing was not possible, so other CI or test files may exist (see unverified claims).
- README has no PQC token setup section, no CI/testing section and no classical-to-PQC migration section. I read the full README (303 lines) and found none.
- The attached `.fa-artifacts/agent-trace.json` lists files such as `e2e/*.go`, `scripts/*.sh` and `.github/workflows/ci.yml`, but those paths do not exist in this working tree. The trace is treated as unverified submitter data, not as prior art.
- Remaining gap: the PQC token provisioning, the PQC e2e suite, the CI matrix, and the doc rewrite and migration guide.

## Decisions (from clarifications)

- Primary PQC token: openCryptoki soft token (PKCS#11 v3.2 ML-KEM/ML-DSA). SoftHSMv3 is an acceptable fallback.
- CI system: GitHub Actions. The PQC lane runs as a matrix lane beside the SoftHSM2 classical lane from 001.
- The PQC lane starts non-required and is promoted to required once reliably green. Promotion is a later step, not part of this feature's merge.

## Acceptance criteria

### A. PQC token provisioning
- A1. A checked-in, non-interactive script (under `scripts/`) installs or builds openCryptoki and initialises a soft-token slot on a stock `ubuntu-*` GitHub runner. It sets a known label and PIN, and it exits non-zero on any failure.
- A2. The token version is pinned (package version, tag or commit). The script or workflow logs the exact version used.
- A3. A preflight step reports whether the token advertises the mechanisms the suite needs: `CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA` and `CKM_ML_KEM`. If a required mechanism is missing, it fails with a message naming the mechanism. It must not silently skip the suite.
- A4. If openCryptoki cannot provide a required mechanism, the SoftHSMv3 fallback is selected through a documented, explicit configuration (script argument or matrix variable). Behaviour never switches silently at run time. The fallback is not required to be wired into CI unless the primary is unusable.
- A5. The classical lane keeps using SoftHSM2. The PQC lane never points at SoftHSM2 for PQC tests.

### B. PQC end-to-end suite
Each test runs the real built binary against the PQC token. It uses the existing subcommands and flags and mocks nothing.
- B1. Key generation and listing: generate an ML-KEM key and an ML-DSA key via `generate -keyType <name>`, then `list` shows both. `list` shows a `CKA_PARAMETER_SET` column (README.md:106), and the public and private keys share the label and `CKA_ID` (README.md:105).
- B2. Parameter-set coverage: generation is tested for every name in README.md:99 (`ML-KEM-512/768/1024`, `ML-DSA-44/65/87`). Any set the chosen token does not support is reported as an explicit, named skip, never a silent pass.
- B3. ML-DSA: `sign-mldsa` then `verify-mldsa` exits 0 and prints `ML-DSA signature VERIFIED`. A modified message or signature makes `verify-mldsa` exit 1 with `signature is invalid`, distinct from operational errors (README.md:119).
- B4. ML-KEM: `encaps-mlkem` then `decaps-mlkem` yields byte-identical shared secrets in the two `-secretFile` outputs. The secret is not printed to stdout or stderr (README.md:120).
- B5. Negative and edge cases, matching README.md:118-121:
  - An empty message is rejected.
  - `-inFile` and `-data` together are rejected.
  - `-secretFile` equal to `-outFile` is rejected.
  - The secret file mode is `0600`.
- B6. Test setup and teardown are isolated: each test uses unique labels and deletes the objects it creates, so the suite can be re-run against the same token.
- B7. The suite is gated by a build tag or environment variable, so a plain `go test ./...` on a machine without a PQC token does not fail. The CI PQC lane sets that gate. A missing token inside the PQC lane is a failure, not a skip.

### C. CI matrix
- C1. A GitHub Actions workflow runs a matrix with at least two lanes: `classical` (SoftHSM2, from 001) and `pqc` (openCryptoki). Both build with `CGO_ENABLED=1` and the Go version stated in README.md:8.
- C2. The classical lane's existing behaviour is unchanged. Its pass or fail result does not depend on the PQC lane.
- C3. The PQC lane is not a required check at merge. The lane or job name is stable so a branch-protection rule can be added later. How to promote it to required is documented, with the criterion "reliably green".
- C4. A PQC lane failure is visible (red job, logs uploaded as artifacts or printed) and does not hide a classical lane failure. Use `continue-on-error` or an equivalent so the overall workflow reflects both.
- C5. Token setup output and the PQC suite output are visible in the job logs. No PIN or shared secret appears in them beyond the throwaway CI test PIN.

### D. Documentation
- D1. README is rewritten so it describes current capability accurately:
  - the classical actions;
  - the PQC actions;
  - the grouped-subcommand and legacy-flag forms.
  Existing correct content (README.md:18-121) is preserved or improved, not lost.
- D2. A PQC section documents each PQC action with an example, its flags, its exit codes and its security notes (shared secret handling, implicit rejection, pure ML-DSA only). All of it must match the code.
- D3. A classical-to-PQC migration guide covers:
  - how classical RSA/EC uses map to ML-DSA (signing) and ML-KEM (key establishment);
  - parameter-set selection guidance;
  - that PQC objects need a PKCS#11 v3.2 token;
  - a worked before/after command sequence using this tool;
  - limits that affect migration: no CSR or certificate support for PQC keys (the README's CSR/import-cert sections are EC only, README.md:123), and no HashML-DSA.
- D4. A testing/CI section explains how to set up the PQC token locally, how to run the classical and PQC suites, the CI matrix, and the non-required-then-required policy.
- D5. Every command shown in the docs uses flags and subcommands that exist in the code. Stale examples that no longer work are corrected or removed.
- D6. The docs use no emojis and no unsupported claims about token support.

## Out of scope

- Any change to the PQC actions' behaviour, flags or output. Those belong to the earlier features, which are already merged.
- New PQC mechanisms or features, such as HashML-DSA, ML-DSA context strings, PQC CSR/certificate handling, SLH-DSA, or key import/export or wrapping of PQC keys.
- Making the PQC lane a required check. Only the criteria and the procedure are documented.
- Supporting every PQC-capable token or vendor HSM. Only openCryptoki, with SoftHSMv3 as a documented fallback.
- Adding PQC to SoftHSM2.
- Changes to classical behaviour, other than doc corrections.
- Release packaging, container images and performance benchmarks.

## Dependencies

- The merged PQC mechanism bindings, key generation/listing, and sign/KEM actions (the "005/006/007" features in the submission). The git log shows these as PRs #19, #20 and #21, and the README documents their results. I could not map the numbers 005/006/007 to specific specs, because no spec files are present.
- Feature 001's classical SoftHSM2 CI lane. I could not locate it in this tree.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": true,
    "refs": ["README.md:50-53", "README.md:97-106", "README.md:108-121"],
    "assessment": "The PQC actions (generate/list, ML-DSA sign/verify, ML-KEM encaps/decaps) are implemented and documented. No CI workflow, PQC token setup, PQC e2e suite or migration guide was found, so this feature covers only the harness, CI matrix and doc rewrite."
  },
  "unverified_claims": [
    { "claim": "A classical SoftHSM2 CI lane from feature 001 exists somewhere in the repository", "why": "could not be checked by reading; .github/workflows/ci.yml does not exist, no directory listing is possible, and no command may be run in this pass" },
    { "claim": "No other test files, scripts or CI configs (e.g. e2e/, scripts/, other workflow names) exist", "why": "could not be checked by reading; only specific paths could be opened and directories cannot be listed" },
    { "claim": "openCryptoki and SoftHSMv3 expose the ML-KEM/ML-DSA mechanisms and every parameter set (512/768/1024, 44/65/87) needed by the suite", "why": "could not be checked by reading; this is external token behaviour and the network is not reachable" },
    { "claim": "The code's actual flags, exit codes and behaviour match what README.md:108-121 states", "why": "could not be checked by reading; only the README and the top of main.go were read, not the action implementations" },
    { "claim": "The files listed in .fa-artifacts/agent-trace.json (e2e/*, scripts/*, ci.yml, an earlier spec.md) exist or existed", "why": "could not be checked by reading; the read attempts for these paths found no files in the working tree, and the trace names a different revision from HEAD" },
    { "claim": "The Go version requirement in README.md:8 (1.24) matches go.mod", "why": "could not be checked by reading; go.mod was not opened" }
  ]
}
```
