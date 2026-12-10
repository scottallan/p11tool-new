package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestHelpListsAllActionsAndFlags(t *testing.T) {
	bin := t.TempDir() + "/p11tool"
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	// -help exits non-zero or zero depending on flag package; only output matters.
	out, _ := exec.Command(bin, "-help").CombinedOutput()
	help := string(out)
	actions := []string{"list", "import", "generate", "generateAndImport", "generateSecret", "generateAES", "generateDES", "wrapKeyWithDES3", "unwrapASYMWithDES3", "getSKI", "getSkiFromCert", "getSkiFromB64Cert", "SignHMAC384", "TestAESGCM", "generateCSR", "importCert", "deleteObj", "SignMLDSA", "VerifyMLDSA", "EncapsMLKEM", "DecapsMLKEM"}
	for _, a := range actions {
		if !strings.Contains(help, a) {
			t.Errorf("action %q missing from help", a)
		}
	}
	if !strings.Contains(help, "-action") {
		t.Error("-action flag missing")
	}
}
