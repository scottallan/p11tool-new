# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `7a2f89a8-56e7-42f8-8f40-04bf5237adc1`
- **Title:** PQC test harness (openCryptoki/SoftHSMv3) + CI matrix + docs/migration
- **Generated at:** 2026-12-10T03:47:15.061Z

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
- **Approved at:** 2026-12-10T00:21:36.175Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** Which PQC-capable token should the CI lane use: openCryptoki (soft token) or SoftHSMv3? Or should the lane try one first and fall back to the other? The two differ in build and install steps, token init, and supported ML-KEM/ML-DSA mechanisms and parameter sets, so this decision shapes the whole harness. If the choice is open, should I pick whichever builds reproducibly on ubuntu runners and supports every mechanism that 005/006/007 need?

**A:** openCryptoki soft token as primary PQC token (maintained, PKCS#11 v3.2 ML-KEM/ML-DSA); SoftHSMv3 acceptable fallback. SoftHSM2 remains the classical lane only (no PQC).

**Q:** What are the exact new PQC actions and flags from 005/006/007 (e.g. generate ML-KEM/ML-DSA keys, sign/verify, encapsulate/decapsulate, and parameter sets 512/768/1024 or 44/65/87) that the suite and docs must cover? Are those already merged, or should the docs be written against a planned interface?

**A:** The PQC actions/flags from 006/007: generate ML-KEM/ML-DSA keys by parameter set via generate (-keyType ML-KEM-768 / ML-DSA-65 etc.), list, ML-DSA sign/verify, ML-KEM encapsulate/decapsulate — exercised end to end on the PQC token.

**Q:** Which CI system is in use (GitHub Actions assumed), and should the PQC lane be a required check that blocks merges, or allowed to fail because the PQC tokens are still maturing? Should the token be built from source or pinned to a container image or package version?

**A:** GitHub Actions. PQC suite as a matrix lane alongside the SoftHSM2 classical lane from feature 001. Start non-required while PQC token setup stabilizes, then promote to required once reliably green.

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 4 m 42 s |
| Agent turns | 25 |
| Total cost | $0.5826 |
| Input tokens | 708,173 |
| Output tokens | 22,994 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
