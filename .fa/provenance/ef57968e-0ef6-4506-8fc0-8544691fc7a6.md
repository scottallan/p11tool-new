# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `ef57968e-0ef6-4506-8fc0-8544691fc7a6`
- **Title:** CLI subcommand modernization (back-compatible)
- **Generated at:** 2026-12-10T02:13:30.000Z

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
- **Approved at:** 2026-12-10T00:21:25.695Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** What does 'byte-for-byte' back-compat cover for legacy invocations (e.g. `p11tool-new -action list -slot ... -pin ...`)? Specifically: must stdout (tables, log lines like 'PKCS11 provider found specified slot label...'), stderr, error message text, and exit codes be identical, and does `-help` output for the legacy form have to stay identical to today's Go `flag` output? If so, structured errors and grouped help would apply only to the new subcommand form, and the legacy flat-flag form would need to keep its current code path/output. Or is it only the behavior and results that must be preserved, with error/help formatting allowed to change?

**A:** stdout tables, log lines, stderr, error message text and exit codes do not need to be identical.  They should be relevant and sensible.

**Q:** What does the 001 harness check, and where does it live (e.g. golden-output tests, a SoftHSM-based integration suite)? Is it expected to run unchanged against the new CLI as the definition of done?

**A:** not sure what you mean

**Q:** Should the new subcommand names and grouping be specified up front (e.g. `key generate`, `key list`, `csr generate`, `cert import`, `obj delete`), or is it left to the implementer to design the mapping from the existing -action values?

**A:** implementer can decide

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 6 m 27 s |
| Agent turns | 45 |
| Total cost | $0.9305 |
| Input tokens | 1,342,306 |
| Output tokens | 38,313 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
