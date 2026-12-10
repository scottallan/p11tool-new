# Onboarding p11tool-new to Weftra (Feature Agent)

This runbook records the exact steps used to enrol **p11tool-new** in a
[Feature Agent / Weftra](https://github.com/scottallan/featureagent) instance and to
compose the modernization + post-quantum (PQC) feature set. It is reproducible: set the
environment variables below and re-run the commands against any Weftra instance.

> **Scope of the work staged here:** modernize the tool and its build, **maintain all current
> capability**, and add **ML-KEM (FIPS 203) + ML-DSA (FIPS 204)** PQC support. Every feature is
> gated so existing behaviour cannot silently regress.

---

## 0. Prerequisites

```bash
# The Weftra instance base URL (local dev default shown; use your deployed host otherwise)
export WEFTRA_URL="http://127.0.0.1:3100"

# Admin credential — minted by the operator; needed to ENROL a project and to APPROVE features.
# Keep it out of shell history / commits (the examples read it from the environment).
export WEFTRA_ADMIN_KEY="wf_...admin..."

# Project (tenant) credential — returned when the project is created (step 1); used to SUBMIT features.
export WEFTRA_PROJECT_KEY="wf_...project..."
```

Two credential classes are used deliberately:

| Action | Credential | Why |
| --- | --- | --- |
| Enrol a project, approve a feature | **admin** (`WEFTRA_ADMIN_KEY`) | project CRUD + approval are operator/approver actions |
| Submit a feature | **project** (`WEFTRA_PROJECT_KEY`) | a tenant submits work with its own low-privilege key |

---

## 1. Enrol the project

Weftra clones over **SSH using the host's SSH key**, so the repo must be given in the
`git@host:owner/repo.git` form (an `https://` remote is refused). Because the project is
enrolled in **`po_approval`** mode, a **`po_email`** is required — every feature then lands in
`awaiting_approval` until a human approves it.

```bash
curl -sS -X POST "$WEFTRA_URL/api/projects" \
  -H "Authorization: Bearer $WEFTRA_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "p11tool-new",
    "repo_url": "git@github.com:scottallan/p11tool-new.git",
    "default_branch": "master",
    "autonomy_mode": "po_approval",
    "po_email": "scott@redshoehomes.com",
    "runtime_image": "fa-runtime-go:latest",
    "setup_command": "go mod download",
    "test_command": "go build ./... && go vet ./...",
    "tech_stack": ["go", "pkcs11", "cgo"],
    "protected": false
  }'
```

The response includes the new project `id` and its `api_key` (the project/tenant key). Record both:

```bash
export WEFTRA_PROJECT_ID="6e76e2f2-0842-424c-b0a0-15ef65123ecc"
export WEFTRA_PROJECT_KEY="wf_...project..."   # from the create response
```

### Enrolment choices and why

| Field | Value | Rationale |
| --- | --- | --- |
| `repo_url` | `git@github.com:scottallan/p11tool-new.git` | SSH form required; cloned with the host key |
| `default_branch` | `master` | the repo's default branch |
| `autonomy_mode` | `po_approval` | nothing builds until a human approves it |
| `runtime_image` | `fa-runtime-go:latest` | curated Go sandbox image (auto-maps from `go.mod`) |
| `setup_command` | `go mod download` | fetch modules in the sandbox before the gate runs |
| `test_command` | `go build ./... && go vet ./...` | **build-only gate** until feature 1 lands a real test suite; `go vet` compiles the cgo `miekg/pkcs11` code, so it is a real compile+vet gate, not a no-op |
| `tech_stack` | `["go","pkcs11","cgo"]` | descriptive |
| `protected` | `false` | not deletion-protected |

### Resolved gates

With a `test_command` declared and no explicit `test_gate`, the test gate **self-arms to
`blocking`** — a non-zero exit fails the run (no commit / no PR). No `verify_command` is set, so
the verify gate is informational (`warn`). No operator policy floor is applied, so these remain
project-settable. Feature 1 replaces `test_command` with the real `go test` suite, upgrading the
gate from "compiles cleanly" to "all current behaviour verified."

---

## 2. Compose the feature set

Features are submitted with the **project key**. Each carries a `spec_path` (where Weftra writes
the spec of record on the branch) and a `description` (the ask). Under `po_approval` each returns
`status: "awaiting_approval"`.

The set is **dependency-ordered**. Feature 1 (the SoftHSM2 regression harness) is the safety net
and must be built first — it locks in every current action so the later modernization changes
cannot silently break behaviour.

```bash
submit () {  # submit <title> <spec_path> <description>
  curl -sS -X POST "$WEFTRA_URL/api/features" \
    -H "Authorization: Bearer $WEFTRA_PROJECT_KEY" \
    -H "Content-Type: application/json" \
    -d "$(jq -n --arg t "$1" --arg s "$2" --arg d "$3" \
          '{title:$t, spec_path:$s, description:$d}')"
  echo
}

# 1 — FOUNDATION: classical regression harness (build first)
submit "SoftHSM2 classical regression harness + CI" \
  "specs/001-softhsm2-regression-harness/spec.md" \
  "FOUNDATION / build first. Stand up a SoftHSM2-backed Go test suite that exercises every CURRENT p11tool-new action end to end (list, generate/generateAndImport, import, generateSecret/AES/DES3, getSKI, SignHMAC384, TestAESGCM, generateCSR, importCert, deleteObj, wrap/unwrap) against a SoftHSM2 token provisioned in the test environment, plus a GitHub Actions workflow that runs it. This is the safety net that lets every later modernization change prove it did not break existing behaviour. Update the project test_command to the new suite once green. Do NOT change tool behaviour in this feature."

# 2 — toolchain + dependencies
submit "Go toolchain + dependency modernization" \
  "specs/002-toolchain-dependency-modernization/spec.md" \
  "Modernize the build: raise go.mod to a current Go (1.23+), update dependencies (golang.org/x/crypto, miekg/pkcs11, cloudflare/cfssl, youmark/pkcs8, tablewriter) to current releases, replace any deprecated/removed APIs, and get go vet + staticcheck clean. MAINTAIN ALL CURRENT CAPABILITY — every action and flag behaves identically. Must stay green against the SoftHSM2 regression harness (feature 001). Dependency-ordered: do after 001."

# 3 — CLI modernization (back-compatible)
submit "CLI subcommand modernization (back-compatible)" \
  "specs/003-cli-subcommand-modernization/spec.md" \
  "Modernize the flat flag-based CLI into a structured subcommand interface (cobra or urfave/cli) with grouped help and structured errors, while PRESERVING every existing flag and -action value as working aliases so existing invocations keep working byte-for-byte. No capability removed. Green against the 001 harness. After 002."

# 4 — crypto hygiene / legacy deprecation (non-breaking)
submit "Crypto hygiene + legacy-mechanism deprecation (non-breaking)" \
  "specs/004-crypto-hygiene-legacy-deprecation/spec.md" \
  "Harden crypto handling without removing capability: ensure crypto/rand everywhere randomness is needed, constant-time comparisons where relevant, and mark genuinely-legacy mechanisms (DES3 wrap/unwrap, SHA1 paths) as deprecated with a runtime warning and an opt-in flag — kept working, not deleted. Green against 001. After 002."

# 5 — PQC mechanism bindings
submit "PQC PKCS#11 v3.2 mechanism bindings (ML-KEM / ML-DSA)" \
  "specs/005-pqc-pkcs11-mechanism-bindings/spec.md" \
  "Add the PKCS#11 v3.2 post-quantum mechanism + key-type constants and wrapper plumbing for ML-KEM (FIPS 203) and ML-DSA (FIPS 204) into pkcs11wrapper (CKM_ML_KEM*, CKM_ML_DSA*, CKK_ML_KEM, CKK_ML_DSA and the parameter sets), with Go types/abstractions for PQC key objects. No new user-facing action yet; unit-level coverage. Foundation for PQC keygen/sign. After 002."

# 6 — PQC key generation
submit "PQC key generation + listing (ML-KEM-768, ML-DSA-65, param sets)" \
  "specs/006-pqc-key-generation/spec.md" \
  "Extend the generate and list actions to create and enumerate ML-KEM and ML-DSA keys by parameter set (e.g. -keyType ML-KEM-768 / ML-DSA-65), on a PQC-capable PKCS#11 token. Mirror the existing keygen UX. Classical keygen unchanged. Depends on 005; tested on the PQC token added in 008."

# 7 — PQC signing + KEM
submit "PQC signing (ML-DSA) + KEM (ML-KEM encap/decap) actions" \
  "specs/007-pqc-sign-and-kem-ops/spec.md" \
  "Add actions for ML-DSA sign/verify and ML-KEM encapsulate/decapsulate, mirroring the existing SignHMAC / wrap-unwrap action patterns and output conventions. Classical signing/wrapping unchanged. Depends on 005/006; tested on the PQC token (008)."

# 8 — PQC test harness + CI matrix + docs
submit "PQC test harness (openCryptoki/SoftHSMv3) + CI matrix + docs/migration" \
  "specs/008-pqc-test-harness-and-docs/spec.md" \
  "Stand up a PQC-capable PKCS#11 token in CI (openCryptoki soft token or SoftHSMv3 — SoftHSM2 cannot do PQC) and a second CI lane running the ML-KEM/ML-DSA suite, matrixed with the SoftHSM2 classical lane from 001. Rewrite README/usage docs to cover current capability plus the new PQC actions and a classical->PQC migration guide. Depends on 005/006/007."
```

### The feature set

| # | feature | depends on |
| --- | --- | --- |
| 1 | **SoftHSM2 classical regression harness + CI** — safety net; locks in every current action | — (first) |
| 2 | Go toolchain + dependency modernization (Go 1.23+, dep bumps, vet/staticcheck) | 1 |
| 3 | CLI subcommand modernization — back-compatible (every flag/action preserved as aliases) | 2 |
| 4 | Crypto hygiene + legacy-mechanism deprecation (DES3/SHA1 kept, warned, opt-in) | 2 |
| 5 | PQC PKCS#11 v3.2 mechanism bindings (ML-KEM/ML-DSA constants + wrapper plumbing) | 2 |
| 6 | PQC key generation + listing (ML-KEM-768, ML-DSA-65, param sets) | 5 |
| 7 | PQC signing (ML-DSA) + KEM (ML-KEM encap/decap) actions | 5, 6 |
| 8 | PQC test harness (openCryptoki/SoftHSMv3) + CI matrix + docs/migration | 5, 6, 7 |

> **Why SoftHSM2 for classical but not PQC:** SoftHSM2 implements the classical PKCS#11
> mechanisms (RSA/EC/AES/DES3/HMAC) but has **no** ML-KEM/ML-DSA. The PQC suite (feature 8) runs
> against a PQC-capable token — **openCryptoki** soft token or **SoftHSMv3** (PKCS#11 v3.2);
> other options include wolfPKCS11. SoftHSM2 stays as the classical regression lane.

---

## 3. Approve and run (po_approval lifecycle)

Under `po_approval` each feature waits in `awaiting_approval`. An approver/admin approves it with
`approved_by`; it then analyzes → queues → builds in the sandbox and opens a draft PR. Approve in
dependency order (feature 1 first).

```bash
# Approve one feature (NOTE: /api/features/:id/approve, not /admin/:id/approve)
curl -sS -X POST "$WEFTRA_URL/api/features/<FEATURE_ID>/approve" \
  -H "Authorization: Bearer $WEFTRA_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"approved_by": "scott@redshoehomes.com"}'
```

A submitter cannot approve their own feature (separation of duties), so approval uses the
admin/approver credential, not the project key.

---

## Appendix — reference

```
Project:  p11tool-new
Project ID: 6e76e2f2-0842-424c-b0a0-15ef65123ecc
Mode:     po_approval      Branch: master      Runtime image: fa-runtime-go:latest
Gate:     go build ./... && go vet ./...   (blocking; replaced by the go test suite in feature 1)
```

| # | feature id | title |
| --- | --- | --- |
| 1 | `cecc5549` | SoftHSM2 classical regression harness + CI |
| 2 | `8d967760` | Go toolchain + dependency modernization |
| 3 | `ef57968e` | CLI subcommand modernization (back-compatible) |
| 4 | `f189eda8` | Crypto hygiene + legacy-mechanism deprecation |
| 5 | `49cfb8b1` | PQC PKCS#11 v3.2 mechanism bindings (ML-KEM / ML-DSA) |
| 6 | `a73d4882` | PQC key generation + listing |
| 7 | `b3e78eac` | PQC signing (ML-DSA) + KEM (ML-KEM encap/decap) |
| 8 | `7a2f89a8` | PQC test harness (openCryptoki/SoftHSMv3) + CI matrix + docs |

*(Feature IDs are shown short; use the full id from the submit response or the dashboard when
calling the approve endpoint.)*
