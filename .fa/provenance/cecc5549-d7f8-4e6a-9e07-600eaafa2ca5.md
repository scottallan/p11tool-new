# Run Provenance

> Machine-generated audit trail — committed by [Feature Agent](https://github.com/weftra/weftra) for every standard implementation run. Reports only enforcement facts. Captured command output and declared command text are both passed through a credential-shape floor before being recorded — never inline a credential into a command.

## Feature

- **ID:** `cecc5549-d7f8-4e6a-9e07-600eaafa2ca5`
- **Title:** SoftHSM2 classical regression harness + CI
- **Generated at:** 2026-12-10T00:59:24.250Z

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
- **Approved at:** 2026-12-10T00:21:16.032Z
- **Identity:** ✓ **Verified** — the approver presented a user credential bound to this identity.

## Clarifying Q&A

**Q:** Should the tests drive the tool as a black box (build the p11tool-new binary and run it via os/exec with -lib pointing at libsofthsm2.so, asserting on stdout/exit code and verifying state afterwards), or call its Go functions in-process? If in-process, may minimal non-behavioural refactoring (e.g. moving logic out of main or replacing os.Exit/log.Fatal) be done to make this testable?

**A:** in process and refactoring is allowed

**Q:** Some actions rely on mechanisms SoftHSM2 may not support or that are Luna/Gemalto-specific (DES3 wrap/unwrap onto Gemalto, CKM_SHA384_HMAC, AES-GCM, and so on). For any that fail on SoftHSM2, should the tests skip them with a documented reason, assert the current failure behaviour as the baseline, or should the feature be considered incomplete?

**A:** skip with reason

## Run Metrics

| Metric | Value |
|---|---|
| Duration | 4 m 53 s |
| Agent turns | 29 |
| Total cost | $0.4594 |
| Input tokens | 614,606 |
| Output tokens | 15,456 |

## Model Endpoint

_Default Anthropic API endpoint (no org-controlled routing declared for this run)._

## Helper Delegations

_No helper-role delegations were made during this run._

## Privileged Actions

> **Placeholder — forthcoming.** Once the mid-run permission gate (specs 020/021) lands, this section will list every privileged action the agent requested during the run and the identity that allowed it. For now, see the `permission_policy` field on the project or feature record.
