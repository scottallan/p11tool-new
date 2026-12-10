package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var pqcActions = []string{"SignMLDSA", "VerifyMLDSA", "EncapsMLKEM", "DecapsMLKEM"}

func TestPQCActionsRegisteredAndListed(t *testing.T) {
	_, out, _ := run(t, "-help")
	_, root, _ := run(t, "--help")
	for _, a := range pqcActions {
		def, ok := lookupAction(a)
		if !ok || !def.needHSM || def.prepare == nil {
			t.Fatalf("%s misregistered", a)
		}
		for _, h := range []string{out, root} {
			if !strings.Contains(h, a) || !strings.Contains(h, def.command) {
				t.Errorf("%s/%s missing from help", a, def.command)
			}
		}
		_, sub, _ := run(t, def.command, "--help")
		for _, f := range []string{"--lib", "--slot", "--pin", "--less", "--keyLabel", "--byCKAID"} {
			if !strings.Contains(sub, f) {
				t.Errorf("%s help lacks %s", def.command, f)
			}
		}
		if strings.Contains(sub, "--wrapKey") || strings.Contains(sub, "--keyType") {
			t.Errorf("%s help shows irrelevant flags", def.command)
		}
	}
	_, _, se := run(t, "-action", "nope")
	for _, a := range pqcActions {
		if !strings.Contains(se, a) {
			t.Errorf("unknown-action error lacks %s", a)
		}
	}
	if !strings.Contains(root, "PQC Sign / KEM Commands:") {
		t.Error("group not rendered")
	}
}

func TestPQCFlagsParse(t *testing.T) {
	orig := dispatch
	defer func() { dispatch = orig }()
	var got *options
	dispatch = func(_ *actionDef, o *options, _ io.Writer) error { got = o; return nil }
	if code, _, se := run(t, "-action", "VerifyMLDSA", "--inFile", "a", "-sigFile", "b", "-ctFile", "c", "-secretFile", "d", "-data", "e"); code != 0 {
		t.Fatal(se)
	}
	if got.inFile != "a" || got.sigFile != "b" || got.ctFile != "c" || got.secretFile != "d" || got.data != "e" {
		t.Errorf("%+v", got)
	}
	if code, _, _ := run(t, "decaps-mlkem", "--ctFile", "x", "--secretFile", "y"); code != 0 || got.ctFile != "x" {
		t.Error("subcommand flags")
	}
}

// runPrepare executes the real executeAction; prepare errors surface before any HSM access.
func runPrepare(name string, o *options) error {
	def, _ := lookupAction(name)
	o.action = name
	return executeAction(def, o, io.Discard)
}

func isUsage(err error) bool { var u usageError; return errors.As(err, &u) }

func write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPQCValidationUsageErrors(t *testing.T) {
	msg := write(t, "m", []byte("hi"))
	sig := write(t, "s", []byte("sig"))
	cases := []struct {
		name, act string
		o         options
		want      string
	}{
		{"both", "SignMLDSA", options{inFile: msg, data: "x"}, "mutually exclusive"},
		{"neither sign", "SignMLDSA", options{}, "-inFile or -data"},
		{"neither verify", "VerifyMLDSA", options{sigFile: sig}, "-inFile or -data"},
		{"no sigFile", "VerifyMLDSA", options{data: "x"}, "-sigFile"},
		{"no ctFile", "DecapsMLKEM", options{secretFile: "s"}, "-ctFile"},
		{"decaps no secretFile", "DecapsMLKEM", options{ctFile: sig}, "-secretFile"},
		{"encaps no secretFile", "EncapsMLKEM", options{outFile: "o"}, "-secretFile"},
		{"same path", "EncapsMLKEM", options{outFile: "x/../o.bin", secretFile: "o.bin"}, "different paths"},
	}
	for _, c := range cases {
		o := c.o
		err := runPrepare(c.act, &o)
		if err == nil || !isUsage(err) || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), c.act+" failed") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestPQCUsageExitCodes(t *testing.T) {
	for _, args := range [][]string{
		{"sign-mldsa", "--inFile", "a", "--data", "b"},
		{"-action", "VerifyMLDSA", "-data", "x"},
		{"decaps-mlkem", "--secretFile", "s"},
		{"encaps-mlkem", "--outFile", "same", "--secretFile", "same"},
	} {
		if code, _, se := run(t, args...); code != 2 || !strings.Contains(se, "Error:") {
			t.Errorf("%v: code=%d %s", args, code, se)
		}
	}
}

func TestPQCFileErrorsAreOperationErrors(t *testing.T) {
	empty := write(t, "empty", nil)
	missing := filepath.Join(t.TempDir(), "nope")
	ok := write(t, "ok", []byte("x"))
	cases := []struct {
		act string
		o   options
		in  string
	}{
		{"SignMLDSA", options{inFile: missing}, missing},
		{"SignMLDSA", options{inFile: empty}, empty},
		{"VerifyMLDSA", options{data: "x", sigFile: missing}, missing},
		{"VerifyMLDSA", options{data: "x", sigFile: empty}, empty},
		{"VerifyMLDSA", options{inFile: missing, sigFile: ok}, missing},
		{"DecapsMLKEM", options{ctFile: missing, secretFile: "s"}, missing},
		{"DecapsMLKEM", options{ctFile: empty, secretFile: "s"}, empty},
	}
	for _, c := range cases {
		o := c.o
		err := runPrepare(c.act, &o)
		if err == nil || isUsage(err) || !strings.Contains(err.Error(), c.in) {
			t.Errorf("%s %+v: %v", c.act, c.o, err)
		}
	}
	if code, _, se := run(t, "decaps-mlkem", "--ctFile", missing, "--secretFile", "s"); code != 1 || !strings.Contains(se, missing) {
		t.Errorf("exit code %d: %s", code, se)
	}
}

func TestPQCPrepareLoadsInputs(t *testing.T) {
	msg := write(t, "m", []byte("hello"))
	sig := write(t, "s", []byte("sig"))
	o := &options{inFile: msg, sigFile: sig}
	if err := prepareVerifyMLDSA(o); err != nil || string(o.in.message) != "hello" || string(o.in.sig) != "sig" {
		t.Errorf("%v %+v", err, o.in)
	}
	o = &options{data: "inline"}
	if err := prepareSignMLDSA(o); err != nil || string(o.in.message) != "inline" {
		t.Errorf("%v", err)
	}
	o = &options{ctFile: sig, secretFile: "s"}
	if err := prepareDecapsMLKEM(o); err != nil || string(o.in.ct) != "sig" {
		t.Errorf("%v", err)
	}
}

func TestSamePath(t *testing.T) {
	d := t.TempDir()
	a := filepath.Join(d, "a")
	os.WriteFile(a, nil, 0o600)
	link := filepath.Join(d, "l")
	if err := os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	if !samePath(a, filepath.Join(d, ".", "a")) || !samePath(a, link) || samePath(a, filepath.Join(d, "b")) {
		t.Error("samePath wrong")
	}
}

func TestWriteSecretFilePermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sec")
	if err := writeSecretFile(p, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm()&0o077 != 0 {
		t.Errorf("mode %v", st.Mode())
	}
	loose := write(t, "loose", []byte("old-long-content"))
	if err := writeSecretFile(loose, []byte("n")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(loose)
	b, _ := os.ReadFile(loose)
	if st.Mode().Perm() != 0o600 || string(b) != "n" {
		t.Errorf("mode %v content %q", st.Mode(), b)
	}
	if writeSecretFile(filepath.Join(t.TempDir(), "no", "dir"), nil) == nil {
		t.Error("expected error")
	}
}

func TestPQCActionPanicReported(t *testing.T) {
	def := &actionDef{action: "X", prepare: func(*options) error { return nil }, run: func(*options, io.Writer) error { panic("boom") }}
	err := executeAction(def, &options{}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "X failed: internal error: boom") {
		t.Errorf("%v", err)
	}
}
