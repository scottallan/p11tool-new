# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `49cfb8b1-0ae9-45ea-8db7-30956299a17d`
- **Title:** PQC PKCS#11 v3.2 mechanism bindings (ML-KEM / ML-DSA)
- **Generated at:** 2026-12-10T02:35:00.509Z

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
- **Approved at:** 2026-12-10T00:21:29.585Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** Should this be limited to constants, parameter-set enums and Go types (using the existing pkcs11 binding's generic mechanism/attribute APIs), or must it also add cgo/wrapper plumbing for new v3.2 functions such as C_EncapsulateKey / C_DecapsulateKey and the new message-based sign/verify calls, which likely requires forking, vendoring, or extending the underlying Go pkcs11 library?

**A:** Yes — bindings/plumbing only: add PKCS#11 v3.2 mechanism constants (CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA), key-type constants (CKK_ML_KEM, CKK_ML_DSA), parameter-set enums, and Go types/abstractions in pkcs11wrapper. No user-facing action/CLI change here; unit-level coverage only. Keygen/sign/KEM come in 006/007.

**Q:** Which exact set of mechanisms and parameter sets is in scope (e.g. CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKM_HASH_ML_DSA* variants; ML-KEM-512/768/1024 and ML-DSA-44/65/87), and should the numeric values follow the final OASIS PKCS#11 v3.2 spec or vendor-specific values (e.g. Luna) if the HSM in use differs?

**A:** ML-KEM: CKM_ML_KEM_KEY_PAIR_GEN + CKM_ML_KEM, parameter sets ML-KEM-512/768/1024. ML-DSA: CKM_ML_DSA_KEY_PAIR_GEN + CKM_ML_DSA, parameter sets ML-DSA-44/65/87. PKCS#11 v3.2 standard numeric constants. SLH-DSA and stateful hash-based signatures OUT of scope.

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 3 m 58 s |
| Agent turns | 16 |
| Total cost | $0.4196 |
| Input tokens | 270,312 |
| Output tokens | 18,318 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
