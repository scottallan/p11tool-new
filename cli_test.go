package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	code = execute(args, &o, &e)
	return code, o.String(), e.String()
}

func TestEveryActionHasSubcommandAndLegacyRoutesToSameHandler(t *testing.T) {
	want := []string{"list", "import", "generate", "generateAndImport", "generateSecret", "generateAES", "generateDES",
		"wrapKeyWithDES3", "wrapKeyWithAES", "unwrapASYMWithDES3", "getSKI", "getSkiFromCert", "getSkiFromB64Cert",
		"SignHMAC384", "TestAESGCM", "generateCSR", "importCert", "deleteObj", "testEc", "testRsa",
		"SignMLDSA", "VerifyMLDSA", "EncapsMLKEM", "DecapsMLKEM"}
	if len(actionDefs) != len(want) {
		t.Fatalf("expected %d actions, have %d", len(want), len(actionDefs))
	}
	orig := dispatch
	defer func() { dispatch = orig }()
	var gotDef *actionDef
	var gotOpts *options
	dispatch = func(d *actionDef, o *options, _ io.Writer) error { gotDef, gotOpts = d, o; return nil }

	for _, a := range want {
		def, ok := lookupAction(a)
		if !ok {
			t.Fatalf("action %q has no definition", a)
		}
		gotDef = nil
		if code, _, se := run(t, "-action", a); code != 0 || gotDef != def {
			t.Errorf("legacy -action %s: code=%d def=%v stderr=%s", a, code, gotDef, se)
		}
		gotDef = nil
		if code, _, se := run(t, def.command); code != 0 || gotDef != def {
			t.Errorf("subcommand %s: code=%d def=%v stderr=%s", def.command, code, gotDef, se)
		}
	}
	_ = gotOpts
}

func TestLegacyAcceptsAllFlagsWithDefaults(t *testing.T) {
	orig := dispatch
	defer func() { dispatch = orig }()
	var got *options
	dispatch = func(_ *actionDef, o *options, _ io.Writer) error { got = o; return nil }

	if code, _, _ := run(t); code != 0 || got == nil {
		t.Fatal("no-arg invocation should run list")
	}
	d := *got
	if d.action != "list" || d.slot != "ForFabric" || d.keyType != "EC" || d.keyLen != 32 || d.keyLabel != "tmpkey" ||
		d.keyStore != "file" || d.keyStorepass != "securekey" || d.wrapKey != "wrapKey" || d.outFile != "out.pem" ||
		!d.less || d.maxObjects != 50 || d.pin != "" || d.lib != "" || d.noDec || d.byCKAID {
		t.Errorf("unexpected defaults: %+v", d)
	}

	code, _, se := run(t, "-lib", "L", "--slot=S", "-pin", "P", "-action", "list", "-keyFile", "kf", "-keyType", "RSA",
		"-keyLen", "7", "-keyLabel", "kl", "-keyStore", "pkcs12", "-keyStorepass", "sp", "-key", "ab", "-csrInfo", "ci",
		"-wrapKey", "wk", "-objClass", "oc", "-outFile", "of", "-noDec", "-less=false", "-byCKAID",
		"-mechanismOverride", "mo", "-maxObjectsToList", "9")
	if code != 0 {
		t.Fatalf("all flags rejected: %s", se)
	}
	want := options{lib: "L", slot: "S", pin: "P", action: "list", keyFile: "kf", keyType: "RSA", keyLen: 7, keyLabel: "kl",
		keyStore: "pkcs12", keyStorepass: "sp", key: "ab", csrInfo: "ci", wrapKey: "wk", objClass: "oc", outFile: "of",
		noDec: true, less: false, byCKAID: true, mechOver: "mo", maxObjects: 9}
	if *got != want {
		t.Errorf("got %+v want %+v", *got, want)
	}
}

func TestLegacyUnknownActionRejected(t *testing.T) {
	code, out, se := run(t, "-action", "frobnicate")
	if code == 0 || !strings.Contains(se, "frobnicate") || !strings.Contains(se, "--help") || out != "" {
		t.Errorf("code=%d stdout=%q stderr=%q", code, out, se)
	}
}

func TestUnknownCommandAndFlagsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"nosuchcmd"}, {"-nosuchflag"}, {"list", "--nosuchflag"}, {"list", "extra"}, {"-keyLen", "abc"}, {"-action"}, {"-action", "list", "stray"},
		{"ski", "--pin", "x"},
	} {
		code, _, se := run(t, args...)
		if code == 0 || !strings.Contains(se, "Error:") || !strings.Contains(se, "--help") {
			t.Errorf("%v: code=%d stderr=%q", args, code, se)
		}
	}
}

func TestRootHelpGroupedAndSubcommandHelpScoped(t *testing.T) {
	code, out, _ := run(t, "--help")
	if code != 0 {
		t.Fatal("help failed")
	}
	for _, g := range groupTitles {
		if !strings.Contains(out, g.title) {
			t.Errorf("group %q missing", g.title)
		}
	}
	for _, d := range actionDefs {
		if !strings.Contains(out, d.action) || !strings.Contains(out, d.command) {
			t.Errorf("%s/%s missing from root help", d.action, d.command)
		}
	}

	_, gen, _ := run(t, "generate", "--help")
	for _, f := range []string{"--keyType", "--keyLen", "--keyLabel", "--lib", "--slot", "--pin", "--less", `default "ForFabric"`} {
		if !strings.Contains(gen, f) {
			t.Errorf("generate help missing %s", f)
		}
	}
	for _, f := range []string{"--csrInfo", "--outFile", "--wrapKey", "--maxObjectsToList", "--keyStore", "--objClass"} {
		if strings.Contains(gen, f) {
			t.Errorf("generate help should not list %s", f)
		}
	}
	_, lst, _ := run(t, "list", "--help")
	if !strings.Contains(lst, "--maxObjectsToList") || strings.Contains(lst, "--keyType") || strings.Contains(lst, "--keyLabel") {
		t.Errorf("list help wrong:\n%s", lst)
	}
	_, ski, _ := run(t, "ski", "--help")
	if strings.Contains(ski, "--pin") || strings.Contains(ski, "--lib") {
		t.Errorf("ski help should not list connection flags:\n%s", ski)
	}
}

func TestLegacyHelpListsActionsAndFlags(t *testing.T) {
	for _, h := range []string{"-help", "-h", "--help"} {
		code, out, _ := run(t, h)
		if code != 0 || !strings.Contains(out, "-action") {
			t.Errorf("%s: code=%d", h, code)
		}
		for _, d := range actionDefs {
			if !strings.Contains(out, d.action) {
				t.Errorf("%s: %s missing", h, d.action)
			}
		}
	}
}

func TestSubcommandKeyTypeDefaults(t *testing.T) {
	orig := dispatch
	defer func() { dispatch = orig }()
	var got *options
	dispatch = func(_ *actionDef, o *options, _ io.Writer) error { got = o; return nil }
	for cmd, kt := range map[string]string{"generate-aes": "AES", "generate-des": "DES3", "generate-secret": "GENERIC_SECRET", "generate": "EC"} {
		run(t, cmd)
		if got.keyType != kt {
			t.Errorf("%s keyType=%s want %s", cmd, got.keyType, kt)
		}
	}
	run(t, "generate-aes", "--keyType", "RSA")
	if got.keyType != "RSA" {
		t.Error("explicit keyType must win")
	}
}

func TestFailureWritesStderrNoPanic(t *testing.T) {
	for _, args := range [][]string{
		{"-action", "list", "-lib", "/nonexistent/lib.so", "-pin", "SECRETPIN"},
		{"list", "--lib", "/nonexistent/lib.so", "--pin", "SECRETPIN"},
		{"-action", "getSKI", "-keyFile", "/nonexistent/key.pem"},
		{"ski", "--keyFile", "/nonexistent/key.pem"},
	} {
		code, out, se := run(t, args...)
		if code == 0 || se == "" || strings.Contains(se+out, "goroutine") || strings.Contains(se+out, "panic") ||
			strings.Contains(se+out, "SECRETPIN") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out, se)
		}
		if !strings.Contains(se, "failed") {
			t.Errorf("%v: error should name operation: %q", args, se)
		}
	}
}

func writeECKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSKINeedsNoHSMInBothForms(t *testing.T) {
	t.Setenv("SOFTHSM2_CONF", "/nonexistent")
	key := writeECKey(t)
	c1, o1, e1 := run(t, "-action", "getSKI", "-keyFile", key)
	c2, o2, e2 := run(t, "ski", "--keyFile", key)
	if c1 != 0 || c2 != 0 {
		t.Fatalf("codes %d %d: %s %s", c1, c2, e1, e2)
	}
	if !strings.HasPrefix(o1, "SKI(sha256): ") || o1 != o2 {
		t.Errorf("outputs differ: %q vs %q", o1, o2)
	}
}

func TestBadCertSKIFails(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad")
	os.WriteFile(bad, []byte("not a cert"), 0o600)
	for _, args := range [][]string{{"-action", "getSkiFromCert", "-keyFile", bad}, {"ski-cert", "--keyFile", bad},
		{"-action", "getSkiFromB64Cert", "-keyFile", "!!!"}, {"ski-b64cert", "--keyFile", "!!!"}} {
		if code, _, se := run(t, args...); code == 0 || se == "" {
			t.Errorf("%v: expected failure, code=%d", args, code)
		}
	}
}

func TestRunnerValidation(t *testing.T) {
	for _, tc := range []struct {
		def  string
		opts options
	}{
		{"generate", options{keyType: "AES"}},
		{"generateCSR", options{keyType: "RSA"}},
		{"generateCSR", options{keyType: "DES3"}},
		{"generateAES", options{keyType: "EC"}},
		{"generateDES", options{keyType: "EC"}},
		{"generateSecret", options{keyType: "EC"}},
		{"importCert", options{keyLabel: "tmpkey", keyFile: "x"}},
	} {
		d, _ := lookupAction(tc.def)
		if tc.def == "importCert" {
			continue // exercises GetCert, which needs a real file
		}
		if err := d.run(&tc.opts, io.Discard); err == nil {
			t.Errorf("%s with %+v should error", tc.def, tc.opts)
		}
	}
}

// ---- SoftHSM2 (skipped when not installed) ----

func softhsmLib() string {
	if p := os.Getenv("SOFTHSM2_LIB"); p != "" {
		return p
	}
	candidates := []string{"/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/lib64/pkcs11/libsofthsm2.so", "/usr/local/lib/softhsm/libsofthsm2.so", "/opt/homebrew/lib/softhsm/libsofthsm2.so",
		"/opt/homebrew/lib/softhsm/libsofthsm2.dylib", "/usr/local/lib/softhsm/libsofthsm2.dylib"}
	// Homebrew keg-only / unlinked install: the module lives under Cellar, versioned (.so on
	// Apple Silicon, .dylib elsewhere), so glob both prefixes. The static .a archive is skipped below.
	for _, pat := range []string{"/opt/homebrew/Cellar/softhsm/*/lib/softhsm/libsofthsm2.*",
		"/usr/local/Cellar/softhsm/*/lib/softhsm/libsofthsm2.*"} {
		if m, _ := filepath.Glob(pat); len(m) > 0 {
			candidates = append(candidates, m...)
		}
	}
	for _, p := range candidates {
		if strings.HasSuffix(p, ".a") {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func newToken(t *testing.T, label string) {
	t.Helper()
	lib := softhsmLib()
	util, err := exec.LookPath("softhsm2-util")
	if lib == "" || err != nil {
		if os.Getenv("SOFTHSM2_REQUIRED") != "" {
			t.Fatal("SoftHSM2 required but not installed")
		}
		t.Skip("SoftHSM2 not installed")
	}
	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	os.Mkdir(tokens, 0o700)
	conf := filepath.Join(dir, "softhsm2.conf")
	os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\n"), 0o600)
	t.Setenv("SOFTHSM2_CONF", conf)
	if out, err := exec.Command(util, "--init-token", "--free", "--label", label, "--so-pin", "5678", "--pin", "1234").CombinedOutput(); err != nil {
		t.Fatalf("init-token: %v %s", err, out)
	}
	t.Setenv("SOFTHSM2_LIB", lib)
}

func TestSoftHSMBothFormsEquivalent(t *testing.T) {
	newToken(t, "clitest")
	conn := []string{"-lib", softhsmLib(), "-slot", "clitest", "-pin", "1234"}
	sconn := []string{"--lib", softhsmLib(), "--slot", "clitest", "--pin", "1234"}
	ok := func(args ...string) string {
		t.Helper()
		c, o, e := run(t, args...)
		if c != 0 {
			t.Fatalf("%v failed: %s", args, e)
		}
		return o
	}
	count := func() int {
		out := ok(append([]string{"-action", "list"}, conn...)...)
		return strings.Count(out, "CKO_")
	}
	if count() != 0 {
		t.Fatal("token should start empty")
	}

	ok(append([]string{"-action", "generate", "-keyType", "RSA", "-keyLen", "2048", "-keyLabel", "legacyrsa"}, conn...)...)
	ok(append([]string{"generate", "--keyType", "RSA", "--keyLen", "2048", "--keyLabel", "subrsa"}, sconn...)...)
	lst1 := ok(append([]string{"-action", "list"}, conn...)...)
	lst2 := ok(append([]string{"list"}, sconn...)...)
	for _, l := range []string{"legacyrsa", "subrsa"} {
		if !strings.Contains(lst1, l) || !strings.Contains(lst2, l) {
			t.Errorf("%s missing from listing", l)
		}
	}
	if strings.Count(lst1, "CKO_") != 4 {
		t.Errorf("expected 4 objects, got %d", strings.Count(lst1, "CKO_"))
	}

	// CSR (may be unsupported by this SoftHSM build; require equal outcome)
	d := t.TempDir()
	c1, _, _ := run(t, append([]string{"-action", "generateCSR", "-outFile", filepath.Join(d, "a.pem")}, conn...)...)
	c2, _, _ := run(t, append([]string{"csr", "--outFile", filepath.Join(d, "b.pem")}, sconn...)...)
	if (c1 == 0) != (c2 == 0) {
		t.Errorf("csr outcomes differ: %d vs %d", c1, c2)
	}

	ok(append([]string{"-action", "deleteObj", "-objClass", "CKO_PRIVATE_KEY", "-keyLabel", "legacyrsa"}, conn...)...)
	ok(append([]string{"delete", "--objClass", "CKO_PRIVATE_KEY", "--keyLabel", "subrsa"}, sconn...)...)
	if n := strings.Count(ok(append([]string{"list"}, sconn...)...), "CKO_"); n != 2 {
		t.Errorf("expected 2 public keys remaining, got %d", n)
	}
	ok(append([]string{"delete", "--objClass", "ALL"}, sconn...)...)
	if count() != 0 {
		t.Error("ALL delete left objects")
	}

	if c, _, se := run(t, "list", "--lib", softhsmLib(), "--slot", "nosuchslot", "--pin", "1234"); c == 0 || se == "" {
		t.Errorf("bad slot should fail: %d %q", c, se)
	}
	if c, _, _ := run(t, "list", "--lib", softhsmLib(), "--slot", "clitest", "--pin", "wrong"); c == 0 {
		t.Error("bad pin should fail")
	}
}
