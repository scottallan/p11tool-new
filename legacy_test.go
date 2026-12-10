package main

import (
	"bytes"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stubDispatchWarn(t *testing.T) {
	t.Helper()
	orig := dispatch
	t.Cleanup(func() { dispatch = orig; resetLegacyWarnings() })
	resetLegacyWarnings()
	// Exercise the warning path of executeAction without an HSM by running a non-HSM stub handler.
	dispatch = func(d *actionDef, o *options, out io.Writer) error {
		c := *d
		c.needHSM = false
		c.prepare = nil
		c.run = func(*options, io.Writer) error { return nil }
		return executeAction(&c, o, out)
	}
}

func TestLegacyWarningDefault(t *testing.T) {
	for _, args := range [][]string{
		{"wrap-des3"}, {"unwrap-des3"}, {"generate-des"},
		{"-action", "wrapKeyWithDES3"}, {"-action", "unwrapASYMWithDES3"}, {"-action", "generateDES"},
	} {
		stubDispatchWarn(t)
		code, so, se := run(t, args...)
		if code != 0 {
			t.Fatalf("%v: code %d", args, code)
		}
		if !strings.Contains(se, "DES3") || !strings.Contains(se, "deprecated") || !strings.Contains(se, "AES") {
			t.Errorf("%v: stderr missing warning: %q", args, se)
		}
		if strings.Contains(so, "deprecated") {
			t.Errorf("%v: warning leaked to stdout: %q", args, so)
		}
	}
}

func TestLegacyAllowFlagSuppressesButStillRuns(t *testing.T) {
	for _, args := range [][]string{
		{"wrap-des3", "--allowLegacy"}, {"generate-des", "--allowLegacy"},
		{"-action", "unwrapASYMWithDES3", "-allowLegacy"}, {"-allowLegacy", "-action", "generateDES"},
	} {
		stubDispatchWarn(t)
		code, so, se := run(t, args...)
		if code != 0 || se != "" || so != "" {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, so, se)
		}
	}
}

func TestLegacyWarnsOncePerProcess(t *testing.T) {
	stubDispatchWarn(t)
	_, _, se1 := run(t, "wrap-des3")
	_, _, se2 := run(t, "unwrap-des3")
	if strings.Count(se1, "deprecated") != 1 || se2 != "" {
		t.Errorf("expected single warning, got %q then %q", se1, se2)
	}
}

func TestNonLegacyActionsEmitNoWarning(t *testing.T) {
	for _, d := range actionDefs {
		if d.legacy != "" {
			continue
		}
		stubDispatchWarn(t)
		code, _, se := run(t, d.command)
		if code != 0 || strings.Contains(strings.ToLower(se), "deprecat") {
			t.Errorf("%s: code=%d stderr=%q", d.command, code, se)
		}
		if _, ok := lookupAction(d.action); !ok {
			t.Errorf("%s missing", d.action)
		}
	}
}

func TestAllowLegacyParsing(t *testing.T) {
	orig := dispatch
	defer func() { dispatch = orig }()
	var got *options
	dispatch = func(_ *actionDef, o *options, _ io.Writer) error { got = o; return nil }
	for _, args := range [][]string{{"-action", "generateDES", "-allowLegacy"}, {"generate-des", "--allowLegacy"}} {
		got = nil
		if code, _, se := run(t, args...); code != 0 || got == nil || !got.allowLegacy {
			t.Errorf("%v: code=%d opts=%+v stderr=%s", args, code, got, se)
		}
	}
	if code, _, _ := run(t, "-action", "generateDES"); code != 0 || got.allowLegacy {
		t.Errorf("allowLegacy should default false")
	}
	if code, _, _ := run(t, "-action", "bogus", "-allowLegacy"); code != 2 {
		t.Errorf("unknown action should still be rejected, got %d", code)
	}
}

func TestLegacyHelpListsFlag(t *testing.T) {
	_, so, _ := run(t, "-help")
	if !strings.Contains(so, "allowLegacy") {
		t.Errorf("help does not list allowLegacy")
	}
}

func TestWarnLegacyWritesToConfiguredWriter(t *testing.T) {
	var b bytes.Buffer
	old := legacyWarnOut
	legacyWarnOut = &b
	defer func() { legacyWarnOut = old; resetLegacyWarnings() }()
	resetLegacyWarnings()
	warnLegacy("X", "Y", false)
	if !strings.Contains(b.String(), "X is deprecated") {
		t.Errorf("got %q", b.String())
	}
}

// Audit: non-test code must not import math/rand or compare secrets with bytes.Equal.
func TestHygieneAudit(t *testing.T) {
	var files []string
	for _, pat := range []string{"*.go", "pkcs11wrapper/*.go"} {
		m, _ := filepath.Glob(pat)
		files = append(files, m...)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			if strings.Contains(imp.Path.Value, "math/rand") {
				t.Errorf("%s imports math/rand", f)
			}
		}
		src, _ := os.ReadFile(f)
		if strings.Contains(string(src), "bytes.Equal(") {
			t.Errorf("%s uses bytes.Equal; use subtle.ConstantTimeCompare for secret data (or review and allowlist)", f)
		}
	}
}
