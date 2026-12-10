// Package e2e runs the built p11tool-new binary against a real PQC-capable PKCS#11 token.
//
// Gate: set P11_PQC_E2E=1 (the CI pqc lane does). When set, a missing token configuration is a
// failure, never a skip. Without it every test skips so a plain `go test ./...` stays green.
//
// Configuration: P11_PQC_LIB, P11_PQC_SLOT (token label), P11_PQC_PIN.
// P11_PQC_UNSUPPORTED is an explicit comma-separated list of parameter sets the token lacks;
// those are reported as named skips.
package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var (
	binPath string
	enabled bool
	cfg     struct{ lib, slot, pin string }
)

func TestMain(m *testing.M) { os.Exit(realMain(m)) }

func realMain(m *testing.M) int {
	enabled = os.Getenv("P11_PQC_E2E") == "1"
	if !enabled {
		return m.Run()
	}
	cfg.lib, cfg.slot, cfg.pin = os.Getenv("P11_PQC_LIB"), os.Getenv("P11_PQC_SLOT"), os.Getenv("P11_PQC_PIN")
	if cfg.lib == "" || cfg.slot == "" || cfg.pin == "" {
		fmt.Fprintln(os.Stderr, "P11_PQC_E2E=1 but P11_PQC_LIB, P11_PQC_SLOT and P11_PQC_PIN are not all set")
		return 1
	}
	if _, err := os.Stat(cfg.lib); err != nil {
		fmt.Fprintf(os.Stderr, "P11_PQC_E2E=1 but token library missing: %v\n", err)
		return 1
	}
	dir, err := os.MkdirTemp("", "p11e2e")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	binPath = filepath.Join(dir, "p11tool-new")
	build := exec.Command("go", "build", "-o", binPath, "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=1")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

func gate(t *testing.T) {
	t.Helper()
	if !enabled {
		t.Skip("P11_PQC_E2E not set; PQC token suite disabled")
	}
}

func unsupported(t *testing.T, set string) {
	t.Helper()
	for _, s := range strings.Split(os.Getenv("P11_PQC_UNSUPPORTED"), ",") {
		if strings.TrimSpace(s) == set {
			t.Skipf("SKIP (explicit): token does not support parameter set %s", set)
		}
	}
}

// run executes the binary and returns exit code, stdout and stderr.
func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	full := append(append([]string{}, args...), "-lib", cfg.lib, "-slot", cfg.slot, "-pin", cfg.pin)
	cmd := exec.Command(binPath, full...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("exec: %v", err)
		}
		code = ee.ExitCode()
	}
	return code, so.String(), se.String()
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	code, so, se := run(t, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d\nstdout:\n%s\nstderr:\n%s", args, code, so, se)
	}
	return so
}

func uniqueLabel(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// newKey generates a key pair and registers cleanup deleting both halves.
func newKey(t *testing.T, keyType string) string {
	t.Helper()
	label := uniqueLabel(strings.ToLower(keyType))
	t.Cleanup(func() {
		for _, c := range []string{"CKO_PRIVATE_KEY", "CKO_PUBLIC_KEY"} {
			run(t, "delete", "-objClass", c, "-keyLabel", label)
		}
	})
	mustRun(t, "generate", "-keyType", keyType, "-keyLabel", label)
	return label
}

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

var (
	kemSets = []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
	dsaSets = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
)

func TestGenerateAllParameterSets(t *testing.T) {
	gate(t)
	for _, set := range append(append([]string{}, kemSets...), dsaSets...) {
		t.Run(set, func(t *testing.T) {
			unsupported(t, set)
			label := newKey(t, set)
			out := mustRun(t, "list", "-keyLabel", label)
			if strings.Count(out, label) < 2 {
				t.Fatalf("expected public and private key with label %s:\n%s", label, out)
			}
			if !strings.Contains(out, "CKA_PARAMETER_SET") {
				t.Errorf("list lacks CKA_PARAMETER_SET column:\n%s", out)
			}
		})
	}
}

func TestListShowsBothKeyFamilies(t *testing.T) {
	gate(t)
	unsupported(t, "ML-KEM-768")
	unsupported(t, "ML-DSA-65")
	kem, dsa := newKey(t, "ML-KEM-768"), newKey(t, "ML-DSA-65")
	out := mustRun(t, "list")
	for _, l := range []string{kem, dsa} {
		if !strings.Contains(out, l) {
			t.Errorf("list missing %s", l)
		}
	}
	for _, row := range strings.Split(out, "\n") {
		if strings.Contains(row, kem) || strings.Contains(row, dsa) {
			f := strings.Split(row, "|")
			if len(f) > 4 && strings.TrimSpace(f[3]) != strings.TrimSpace(f[4]) {
				t.Errorf("label and CKA_ID differ: %s", row)
			}
		}
	}
}

func TestMLDSASignVerify(t *testing.T) {
	gate(t)
	for _, set := range dsaSets {
		t.Run(set, func(t *testing.T) {
			unsupported(t, set)
			label := newKey(t, set)
			msg := []byte("post-quantum message")
			msgFile := write(t, "msg", msg)
			sig := filepath.Join(t.TempDir(), "sig")
			mustRun(t, "sign-mldsa", "-keyLabel", label, "-inFile", msgFile, "-outFile", sig)
			if out := mustRun(t, "verify-mldsa", "-keyLabel", label, "-inFile", msgFile, "-sigFile", sig); !strings.Contains(out, "ML-DSA signature VERIFIED") {
				t.Errorf("missing VERIFIED: %s", out)
			}

			code, _, se := run(t, "verify-mldsa", "-keyLabel", label, "-data", "tampered message", "-sigFile", sig)
			if code != 1 || !strings.Contains(se, "signature is invalid") {
				t.Errorf("modified message: code=%d stderr=%q", code, se)
			}

			raw, _ := os.ReadFile(sig)
			raw[len(raw)/2] ^= 0x01
			badSig := write(t, "badsig", raw)
			code, _, se = run(t, "verify-mldsa", "-keyLabel", label, "-inFile", msgFile, "-sigFile", badSig)
			if code != 1 || !strings.Contains(se, "signature is invalid") {
				t.Errorf("modified signature: code=%d stderr=%q", code, se)
			}

			code, _, se = run(t, "verify-mldsa", "-keyLabel", "no-such-"+label, "-inFile", msgFile, "-sigFile", sig)
			if code == 0 || strings.Contains(se, "signature is invalid") {
				t.Errorf("missing key must be an operational error: code=%d stderr=%q", code, se)
			}
		})
	}
}

func TestMLDSAInputEdgeCases(t *testing.T) {
	gate(t)
	unsupported(t, "ML-DSA-65")
	label := newKey(t, "ML-DSA-65")
	msg := write(t, "msg", []byte("x"))
	empty := write(t, "empty", nil)
	out := filepath.Join(t.TempDir(), "sig")

	if code, _, _ := run(t, "sign-mldsa", "-keyLabel", label, "-inFile", empty, "-outFile", out); code == 0 {
		t.Error("empty -inFile accepted")
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("signature written for empty message")
	}
	if code, _, se := run(t, "sign-mldsa", "-keyLabel", label, "-inFile", msg, "-data", "y", "-outFile", out); code != 2 || !strings.Contains(se, "mutually exclusive") {
		t.Errorf("inFile+data: code=%d stderr=%q", code, se)
	}
	if code, _, _ := run(t, "sign-mldsa", "-keyLabel", label, "-outFile", out); code != 2 {
		t.Errorf("no message: want usage exit 2, got %d", code)
	}
}

func TestMLKEMEncapsDecaps(t *testing.T) {
	gate(t)
	for _, set := range kemSets {
		t.Run(set, func(t *testing.T) {
			unsupported(t, set)
			label := newKey(t, set)
			dir := t.TempDir()
			ct, s1, s2 := filepath.Join(dir, "ct"), filepath.Join(dir, "s1"), filepath.Join(dir, "s2")
			code, so, se := run(t, "encaps-mlkem", "-keyLabel", label, "-outFile", ct, "-secretFile", s1)
			if code != 0 {
				t.Fatalf("encaps: %d %s", code, se)
			}
			so2 := mustRun(t, "decaps-mlkem", "-keyLabel", label, "-ctFile", ct, "-secretFile", s2)
			a, _ := os.ReadFile(s1)
			b, _ := os.ReadFile(s2)
			if len(a) == 0 || !bytes.Equal(a, b) {
				t.Fatalf("shared secrets differ or empty (%d vs %d bytes)", len(a), len(b))
			}
			for _, f := range []string{s1, s2} {
				st, err := os.Stat(f)
				if err != nil || st.Mode().Perm() != 0o600 {
					t.Errorf("%s mode = %v, want 0600 (%v)", f, st.Mode().Perm(), err)
				}
			}
			for _, s := range []string{so, se, so2} {
				if strings.Contains(s, hex.EncodeToString(a)) || bytes.Contains([]byte(s), a) {
					t.Error("shared secret leaked to stdout/stderr")
				}
			}
		})
	}
}

func TestMLKEMEdgeCases(t *testing.T) {
	gate(t)
	unsupported(t, "ML-KEM-768")
	label := newKey(t, "ML-KEM-768")
	dir := t.TempDir()
	same := filepath.Join(dir, "same")
	if code, _, se := run(t, "encaps-mlkem", "-keyLabel", label, "-outFile", same, "-secretFile", same); code != 2 || !strings.Contains(se, "must be different") {
		t.Errorf("same path: code=%d stderr=%q", code, se)
	}
	if code, _, _ := run(t, "encaps-mlkem", "-keyLabel", label, "-outFile", filepath.Join(dir, "ct")); code != 2 {
		t.Errorf("missing -secretFile: want 2, got %d", code)
	}
	if code, _, _ := run(t, "decaps-mlkem", "-keyLabel", label, "-ctFile", filepath.Join(dir, "none"), "-secretFile", filepath.Join(dir, "s")); code == 0 {
		t.Error("missing ct file accepted")
	}
	if code, _, _ := run(t, "decaps-mlkem", "-keyLabel", label, "-ctFile", write(t, "emptyct", nil), "-secretFile", filepath.Join(dir, "s")); code == 0 {
		t.Error("empty ct file accepted")
	}

	// A pre-existing loose-mode secret file is tightened to 0600.
	ct, s := filepath.Join(dir, "ct2"), filepath.Join(dir, "loose")
	if err := os.WriteFile(s, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "encaps-mlkem", "-keyLabel", label, "-outFile", ct, "-secretFile", s)
	if st, _ := os.Stat(s); st.Mode().Perm() != 0o600 {
		t.Errorf("secret mode = %v", st.Mode().Perm())
	}
}

func TestSuiteIsRerunnable(t *testing.T) {
	gate(t)
	unsupported(t, "ML-DSA-44")
	label := newKey(t, "ML-DSA-44")
	if !strings.Contains(mustRun(t, "list"), label) {
		t.Fatal("key not listed")
	}
}
