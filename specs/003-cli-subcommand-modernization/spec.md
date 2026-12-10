# Spec 003 — CLI subcommand modernization (back-compatible)

## 1. Summary

`p11tool-new` is driven today by one flat set of Go `flag` options. A single `-action` string selects the operation, and a `switch` in `main()` dispatches on it. This feature adds a structured subcommand interface, built on cobra or urfave/cli (the implementer chooses). It has grouped help and structured errors. Every existing flag and every existing `-action` value keeps working as an alias, so existing invocations continue to work. No capability is removed.

Why: the flat interface has about 20 flags that apply only to some actions, and the single `-action` help line is unreadable. Errors are ad-hoc `fmt.Println("Error:", err)` calls. Grouped subcommands make the tool discoverable. Keeping the legacy form working protects existing scripts and the regression safety net (feature 001). Per `docs/weftra-onboarding.md:157-159`, this feature depends on 001 and 002.

## 2. Prior art (read before writing this spec)

- The repo has no subcommand layer today. `main.go:123-145` declares 20 flags on the global `flag` package, `main.go:151` calls `flag.Parse()`, and `main.go:178` and `main.go:261` dispatch on `*action`. Neither cobra nor urfave/cli is in `go.mod:5-29`.
- No `cli.go`, `actions.go` or `cli_test.go` exists in the working tree. `.fa-artifacts/agent-trace.json` lists them as AI-authored files, but Read returned "File does not exist" for all three. The trace does not describe the tree this spec was written against.
- `main_test.go:9-26` is a help-text test. It builds the binary, runs `-help`, and asserts that the output contains a fixed list of action names and the string `-action`. This is the only test I found at the repo root.
- Exactly where the 001 SoftHSM2 harness lives could not be settled by reading. Commit 48715f7 is named in the git status context, but I found no workflow file, script or `*_test.go` for it at the paths I tried. See `unverified_claims`.

The intent is not already implemented. This feature is a full build, not a gap-fill.

## 3. Current behavior to preserve (inventory)

Everything in this section is read from `main.go`.

**Flags (`main.go:123-145`):** `lib`, `slot`, `pin`, `action`, `keyFile`, `keyType`, `keyLen`, `keyLabel`, `keyStore`, `keyStorepass`, `key`, `csrInfo`, `wrapKey`, `objClass`, `outFile`, `noDec`, `less`, `byCKAID`, `mechanismOverride`, `maxObjectsToList`.

**Defaults to preserve:**

| Flag | Default |
| --- | --- |
| `action` | `list` |
| `slot` | `ForFabric` |
| `keyType` | `EC` |
| `keyLen` | `32` |
| `keyLabel` | `tmpkey` |
| `keyStore` | `file` |
| `keyStorepass` | `securekey` |
| `wrapKey` | `wrapKey` |
| `outFile` | `out.pem` |
| `less` | `true` |
| `maxObjectsToList` | `50` |
| `pin` | empty (triggers an interactive prompt) |

**Actions that need no HSM (`main.go:178-213`):** `getSKI`, `getSkiFromCert`, `getSkiFromB64Cert`. They exit 0 after printing `SKI(sha256): ...`.

**Actions that need an HSM (`main.go:261-636`):** `import`, `importCert`, `generate`, `deleteObj`, `generateCSR`, `generateAndImport`, `SignHMAC384`, `unwrapASYMWithDES3`, `wrapKeyWithDES3`, `wrapKeyWithAES`, `TestAESGCM`, `generateSecret`, `generateAES`, `generateDES`, `testEc`, `testRsa`. The `default:` branch (`main.go:630-635`) lists objects. So `list` and any unrecognized action value behave as list.

**Cross-cutting behavior:**
- Library discovery: with no `-lib`, search `defaultLibPaths` (`main.go:19-29,221-227`).
- Interactive PIN prompt when `-pin` is empty (`main.go:228-232`).
- Signal handling on SIGINT and SIGTERM (`main.go:147-149,158-175`).
- Session lifecycle: init, login, then deferred logout, close, finalize and destroy (`main.go:245-259`).
- Error exit: `exitWhenError` prints to stdout and exits 1 (`main.go:37-42`).
- Some error paths in `generateCSR` and the wrap actions `return` without a non-zero exit (for example `main.go:331-335,414-417`). They exit 0 today.

## 4. Requirements

### 4.1 Subcommand interface (new)

- R1. The binary exposes a subcommand tree built with cobra or urfave/cli. The implementer chooses the library, the subcommand names and the grouping. The mapping from the actions in §3 must be documented in the README and in `--help`.
- R2. Every action in §3 is reachable through at least one subcommand. This includes the three no-HSM SKI actions, `list`, and the developer actions `testEc`, `testRsa` and `wrapKeyWithAES`. Developer and test actions may be grouped or hidden from default help, but they must still be invocable.
- R3. Root `--help` and each group's `--help` show grouped help, with related subcommands listed together under group headings.
- R4. Each subcommand's help lists only the flags relevant to it. Shared connection flags are `lib`, `slot`, `pin` and `less`. Each subcommand's help states those flags' defaults.
- R5. Structured errors. A failure prints a single clear message to stderr that names the failing operation and the underlying cause. It does not print a Go panic or a stack trace. Exit status is non-zero. Exact text is free to change.
- R6. Flag parsing errors (unknown subcommand, unknown flag, missing required value) produce a usage hint on stderr and a non-zero exit. They do not silently fall through to `list`.

### 4.2 Back-compatible legacy form

- R7. Every flag in §3 remains accepted in its existing spelling (`-name value`, `-name=value` and `--name`). Defaults are unchanged.
- R8. For every action value in §3, `p11tool-new -action <value> [flags]` performs the same operation as before. That means the same PKCS#11 calls, the same objects created, deleted or listed, and the same files written (`-outFile`) with the same contents. Both forms (legacy flat flags and new subcommand) must work.
- R9. With no `-action`, the legacy form defaults to `list`, as at `main.go:124`.
- R10. Per the submitter's clarification, stdout tables, log lines, stderr text, error message text and the `-help` format need not be identical to today's. Output must be relevant and sensible. The only exit-code contract is that success exits 0 and failure exits non-zero. Because R5 requires non-zero on failure, the silent-`return`-with-exit-0 paths noted in §3 may become non-zero. The implementer must note any such change in the PR description.
- R11. Legacy `-help` and `-h` continue to list every action name from §3 and the `-action` flag. This keeps `main_test.go:17-24` passing, unless that test is updated in the same change with the reason stated.
- R12. An unknown `-action` value in the legacy form is a decision for the implementer. Either keep today's behavior of listing (`main.go:630-635`) or reject with a structured error. The choice must be documented and covered by a test.

### 4.3 Behavior retained

- R13. Library auto-discovery, the PIN prompt when no PIN is given, signal handling and the session lifecycle in §3 work the same from both forms. A PIN supplied by flag must not be echoed in help, errors or logs.
- R14. The legacy invocations in the README examples (`README.md:61,77,81,118,187,212,219,231,242,253,258,262`) still work. The README is updated to document the new subcommand form and the alias mapping, and to correct stale statements (see `unverified_claims`).

### 4.4 Out of scope

- No change to PKCS#11 wrapper behavior in `pkcs11wrapper/` beyond what the CLI layer needs. No new crypto, no deprecations (feature 004), no PQC (features 005–008).
- No new actions, mechanisms or key types. No removal or renaming of any flag or action value.
- No change to Go toolchain or dependency versions beyond adding the one CLI library.
- No shell-completion, config-file, environment-variable or JSON-output features. Those are not requested.
- No requirement for byte-identical stdout, stderr, error text or help text (see R10).

## 5. Acceptance criteria

Each criterion is checkable by a test or by inspecting the diff.

- AC1. `go build ./...` and `go vet ./...` pass. The project gate is `go build ./... && go vet ./...` (`docs/weftra-onboarding.md:78`).
- AC2. The 001 SoftHSM2 regression harness passes unmodified against the new binary, using legacy-form invocations. If a harness test hard-codes output text that R10 allows to change, any edit is limited to that assertion and justified in the PR.
- AC3. A table-driven test enumerates all 19 action names from §3 (the 3 no-HSM actions, the 16 HSM actions, plus `list`). It asserts that each has a subcommand and that the legacy `-action <name>` form is routed to the same handler.
- AC4. A test (or the 001 harness extended) runs at least `list`, `generate`, `generateCSR` and `deleteObj` against SoftHSM2 in both forms. It asserts equivalent resulting token state and file output.
- AC5. A test asserts that all 20 flags in §3 are accepted by the legacy form, with the defaults listed in §3.
- AC6. A test asserts that root `--help` shows named groups. It also asserts that `<subcommand> --help` for `generate` and `list` shows only flags relevant to that subcommand.
- AC7. A test asserts that a failing operation (for example a nonexistent `-lib` path or a bad `-slot`) writes the error to stderr, exits non-zero, and produces no panic trace.
- AC8. A test asserts that an unknown subcommand or flag exits non-zero with a usage hint.
- AC9. `main_test.go` passes, or is updated with the reason stated (R11).
- AC10. The README documents the subcommand tree and a legacy-to-subcommand mapping table covering every action in §3. It is consistent with `--help`.
- AC11. The three no-HSM actions (`getSKI`, `getSkiFromCert`, `getSkiFromB64Cert`) still run without a token, a library or a PIN, in both forms.
- AC12. The PR description records the chosen CLI library, the subcommand names, the R12 decision, and any exit-code changes under R10.

## 6. Open questions (for the implementer to resolve, not blockers)

- Subcommand names and grouping: left to the implementer by the submitter's clarification.
- Meaning of "001 harness": the submitter replied "not sure what you mean". This spec treats it as whatever feature 001 delivered (the SoftHSM2-backed suite and its CI workflow). The implementer must locate it, and must state in the PR if none can be found.

## Prior art and evidence

```json
{
  "prior_art": {
    "found": true,
    "refs": [
      "main.go:123",
      "main.go:151",
      "main.go:178",
      "main.go:261",
      "main.go:630",
      "main_test.go:9",
      "go.mod:5",
      "docs/weftra-onboarding.md:122",
      "README.md:18"
    ],
    "assessment": "The tool is a single flat-flag CLI with one action switch in main.go, and no subcommand library is in go.mod. Only a help-text test (main_test.go) exists at the repo root. This feature adds the subcommand layer, grouped help and structured errors on top of the legacy flags, which stay as aliases."
  },
  "unverified_claims": [
    {
      "claim": "Location and contents of the 001 SoftHSM2 regression harness and its CI workflow",
      "why": "could not be checked by reading; no command may be run in this pass. Guessed paths (.github/workflows/*.yml, Makefile, test/, scripts/) did not exist, and git history cannot be read."
    },
    {
      "claim": "README.md:18-56 is stale. It shows -pin defaulting to 98765432 and omits noDec, less, byCKAID and mechanismOverride. It lists -allow_verification_with_non_compliant_keys, which main.go does not declare.",
      "why": "the discrepancy with main.go was read, but whether that last flag is registered on the global flag set by an imported dependency (and so is accepted by flag.Parse) could not be determined without running the binary."
    },
    {
      "claim": "Which of today's error paths exit 0 versus non-zero beyond the ones cited in main.go",
      "why": "a full path-by-path audit, including pkcs11wrapper/, was not done. Only main.go was read."
    },
    {
      "claim": ".fa-artifacts/agent-trace.json lists cli.go, actions.go, cli_test.go and a spec.md for this feature",
      "why": "those files were not found in the working tree, so the trace could not be reconciled with the tree. It was read as data only and was not used as a source of requirements."
    }
  ]
}
```
