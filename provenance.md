# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `f189eda8-f4c4-41cb-94ba-97df3cc0c961`
- **Title:** Crypto hygiene + legacy-mechanism deprecation (non-breaking)
- **Generated at:** 2026-12-10T02:25:55.097Z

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
- **Approved at:** 2026-12-10T00:21:27.436Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** What should the opt-in flag do? (a) Legacy actions (DES3 wrap/unwrap, SHA1 paths) continue to run by default and emit a deprecation warning, with the flag (e.g. -allowLegacy) only suppressing or acknowledging the warning; or (b) legacy actions are refused unless the flag is passed. Option (b) would break existing invocations, which seems to conflict with 'non-breaking'. Which do you want, and should the flag be a single global flag or per-mechanism?

**A:** run and emit deprecation warning

**Q:** What do 'Green against 001' and 'After 002' refer to? For example, is 001 a test suite or a prior feature that must still pass, and is 002 a feature that must land first? Which specific tests or behaviors define 'green'?

**A:** yes 001 and 002 and features in flight

**Q:** Which comparisons count as 'where relevant' for constant-time handling? For example, HMAC verification results, PIN or key comparisons, and SKI/CKA_ID matching. Is a code audit of all bytes.Equal and string == uses on secret-derived data intended, or only the specific spots you already know about?

**A:** this is generic.  If we have capabilities that are time dependent or randomness depends on time then we need to track and ensure consistentcy between create and check

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 4 m 23 s |
| Agent turns | 47 |
| Total cost | $0.8069 |
| Input tokens | 986,979 |
| Output tokens | 17,864 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
