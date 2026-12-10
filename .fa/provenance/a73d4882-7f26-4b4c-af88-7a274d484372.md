# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `a73d4882-7f26-4b4c-af88-7a274d484372`
- **Title:** PQC key generation + listing (ML-KEM-768, ML-DSA-65, param sets)
- **Generated at:** 2026-12-10T02:51:23.553Z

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
- **Approved at:** 2026-12-10T00:21:32.000Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** Which PKCS#11 interface will be used for the PQC mechanisms: standard PKCS#11 v3.2 (CKK_ML_KEM/CKK_ML_DSA, CKM_ML_*_KEY_PAIR_GEN, CKA_PARAMETER_SET), or vendor-specific constants for the token added in 008 (e.g. Luna)? And does the dependency 005 already provide the binding or library upgrade needed to call these, or must this feature add it?

**A:** Standard PKCS#11 v3.2 — CKK_ML_KEM / CKK_ML_DSA with CKM_ML_KEM_KEY_PAIR_GEN / CKM_ML_DSA_KEY_PAIR_GEN, using the constants/types from feature 005. No vendor-proprietary mechanisms. Parameter set via -keyType (e.g. ML-KEM-768, ML-DSA-65).

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 4 m 51 s |
| Agent turns | 34 |
| Total cost | $0.6936 |
| Input tokens | 812,643 |
| Output tokens | 21,102 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
