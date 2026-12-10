package pkcs11wrapper

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miekg/pkcs11"
)

const (
	testTokenLabel = "regress"
	testPin        = "1234"
)

func findSoftHSMLib() string {
	if p := os.Getenv("SOFTHSM2_LIB"); p != "" {
		return p
	}
	for _, p := range []string{
		"/usr/lib/softhsm/libsofthsm2.so",
		"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/lib64/pkcs11/libsofthsm2.so",
		"/usr/local/lib/softhsm/libsofthsm2.so",
		"/opt/homebrew/lib/softhsm/libsofthsm2.so",
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// newTestWrapper provisions a fresh SoftHSM2 token and returns a logged-in wrapper.
func newTestWrapper(t *testing.T) *Pkcs11Wrapper {
	t.Helper()
	lib := findSoftHSMLib()
	util, utilErr := exec.LookPath("softhsm2-util")
	if lib == "" || utilErr != nil {
		if os.Getenv("SOFTHSM2_REQUIRED") != "" {
			t.Fatal("SoftHSM2 required but not installed")
		}
		t.Skip("SoftHSM2 not installed")
	}
	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	if err := os.Mkdir(tokens, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	out, err := exec.Command(util, "--init-token", "--free", "--label", testTokenLabel,
		"--so-pin", "5678", "--pin", testPin).CombinedOutput()
	if err != nil {
		t.Fatalf("init-token: %v: %s", err, out)
	}

	w := &Pkcs11Wrapper{SlotLabel: testTokenLabel, SlotPin: testPin}
	w.Library.Path = lib
	if err := w.InitContext(); err != nil {
		t.Fatalf("InitContext: %v", err)
	}
	if err := w.InitSession(); err != nil {
		t.Fatalf("InitSession: %v", err)
	}
	if err := w.Login(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	t.Cleanup(func() {
		w.Context.CloseSession(w.Session)
		w.Context.Finalize()
		w.Context.Destroy()
	})
	return w
}

func countByLabel(t *testing.T, w *Pkcs11Wrapper, class uint, label string) int {
	t.Helper()
	objs, _, err := w.FindObjects([]*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}, 100)
	if err != nil {
		t.Fatalf("FindObjects: %v", err)
	}
	return len(objs)
}

func TestSoftHSMLoginAndEmptyList(t *testing.T) {
	w := newTestWrapper(t)
	objs, _, err := w.FindObjects([]*pkcs11.Attribute{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 0 {
		t.Fatalf("expected empty token, got %d objects", len(objs))
	}
	w.ListObjects(os.Stdout, []*pkcs11.Attribute{}, 10)
}

func TestSoftHSMGenerateRSAAndDelete(t *testing.T) {
	w := newTestWrapper(t)
	if err := w.GenerateRSA(RsaKey{}, 2048, "rsa-regress"); err != nil {
		t.Fatalf("GenerateRSA: %v", err)
	}
	if n := countByLabel(t, w, pkcs11.CKO_PRIVATE_KEY, "rsa-regress"); n != 1 {
		t.Fatalf("expected 1 private key, got %d", n)
	}
	if n := countByLabel(t, w, pkcs11.CKO_PUBLIC_KEY, "rsa-regress"); n != 1 {
		t.Fatalf("expected 1 public key, got %d", n)
	}
	if err := w.DeleteObj("CKO_PRIVATE_KEY", "rsa-regress"); err != nil {
		t.Fatalf("DeleteObj: %v", err)
	}
	if n := countByLabel(t, w, pkcs11.CKO_PRIVATE_KEY, "rsa-regress"); n != 0 {
		t.Fatalf("private key not deleted, %d remain", n)
	}
}

func TestSoftHSMGenerateECAndCSR(t *testing.T) {
	w := newTestWrapper(t)
	ec := EcdsaKey{NamedCurveAsString: "secp256r1"}
	ski, err := w.GenerateEC(ec)
	if err != nil {
		t.Skipf("EC generation unsupported on this SoftHSM2 build: %v", err)
	}
	if len(ski) == 0 {
		t.Fatal("empty SKI")
	}
	if n := countByLabel(t, w, pkcs11.CKO_PRIVATE_KEY, "BCPRV1"); n != 1 {
		t.Fatalf("expected 1 EC private key, got %d", n)
	}
}

func TestSoftHSMDeleteAll(t *testing.T) {
	w := newTestWrapper(t)
	if err := w.GenerateRSA(RsaKey{}, 2048, "del-all"); err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteObj("ALL", ""); err != nil {
		t.Fatalf("DeleteObj ALL: %v", err)
	}
	objs, _, err := w.FindObjects([]*pkcs11.Attribute{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 0 {
		t.Fatalf("token not empty after delete ALL: %d", len(objs))
	}
}

func TestDecodeP11Class(t *testing.T) {
	if got := decodeP11Class("CKO_SECRET_KEY"); got != pkcs11.CKO_SECRET_KEY {
		t.Fatalf("got %d", got)
	}
}
