# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `b3e78eac-51d4-4406-a507-e19be5875bbf`
- **Title:** PQC signing (ML-DSA) + KEM (ML-KEM encap/decap) actions
- **Generated at:** 2026-12-10T03:16:18.812Z

### Engine · Model (per role)

| Role | Engine | Model |
|---|---|---|
| `all` | `claude-code` | _(server default)_ |

Scope: the agent turns of the run that produced this artifact. The security reviewer, the spec-conformance reviewer and the security fixer run after this file is written, so they are absent from the table above — an absent role is not a statement that it used the same engine or model. Their engine and model are stamped on their own run-ledger events (`run_events`) instead.

## Execution Environment

| Property | Value |
|---|---|
| Isolation | container (Docker) |
| Runtime image | `fa-runtime-go:latest` |
| Network policy | bridge |
| Sandbox hardening | strict (seccomp profile: fa-default) |
| Runtime egress | allowlist (6 hosts): proxy.golang.org, sum.golang.org, storage.googleapis.com, github.com, objects.githubusercontent.com, api.anthropic.com; model endpoint: api.anthropic.com |

## Data Mounts (Read-Only)

_No data directories were declared for this run._

## Declared Commands and Results

> _Command text is tenant-declared configuration, hex-encoded (UTF-8 bytes) so it can never render as literal text adjacent to the exit marker; decode e.g. `Buffer.from(hex, 'hex').toString()`._

| Stage | Command | Exit code |
|---|---|---|
| Setup | `676f206d6f6420646f776e6c6f6164` | ✓ 0 |
| Tests | `676f206275696c64202e2f2e2e2e20262620676f20766574202e2f2e2e2e` | ✓ 0 |

## Approval

- **Approved by:** scott@redshoehomes.com (✓ credential-verified identity) (kind: unspecified)
- **Approved at:** 2026-12-10T00:21:34.120Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** How do the new actions obtain their keys? Should this feature also add ML-DSA and ML-KEM key pair generation (e.g. new -keyType values such as ML-DSA-44/65/87 and ML-KEM-512/768/1024), or do 005/006 already provide that and these actions only select an existing key by label or CKA_ID? If existing keys are used, which flag selects the key and which parameter set is used?

**A:** Keys come from feature 006 keygen (or already on the token), referenced by label/handle like the current actions. This feature does NOT re-add keygen — it operates on existing ML-KEM/ML-DSA keys.

**Q:** What are the exact inputs and outputs of each action? For example, does sign take an input file or message flag and write the signature to -outFile, and does verify take a signature file and print pass/fail? For encapsulate, where do the ciphertext and the shared secret go (files, hex on stdout, or the shared secret kept on the token as a session object), and does decapsulate take the ciphertext as a file or hex?

**A:** Mirror existing flags (-keyLabel, -keyFile, -outFile, -slot, -pin). ML-DSA sign: input data/file + key label -> signature to -outFile; verify: data + signature + key label -> pass/fail. ML-KEM encapsulate: recipient public key by label -> ciphertext + shared secret; decapsulate: ciphertext + private key label -> shared secret. Match SignHMAC384 / wrap-unwrap style.

**Q:** Which PKCS#11 interface and mechanisms are expected (PKCS#11 v3.2 CKM_ML_DSA / CKM_ML_KEM with C_Encapsulate/C_Decapsulate, or a vendor-specific mechanism on the PQC token in 008)? Should ML-DSA support pure only, or also HashML-DSA and context strings?

**A:** PKCS#11 v3.2 standard: CKM_ML_DSA (sign/verify) and CKM_ML_KEM (encaps/decaps), using the bindings from feature 005. No vendor-proprietary mechanisms.

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 6 m 46 s |
| Agent turns | 45 |
| Total cost | $1.0655 |
| Input tokens | 1,503,924 |
| Output tokens | 40,191 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
