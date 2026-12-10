package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readRepo(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestREADMEMentionsEverySubcommand(t *testing.T) {
	readme := readRepo(t, "README.md")
	for _, d := range actionDefs {
		if !strings.Contains(readme, "`"+d.command+"`") || !strings.Contains(readme, "`"+d.action+"`") {
			t.Errorf("README does not document %s / %s", d.command, d.action)
		}
	}
}

func TestREADMEHasRequiredSections(t *testing.T) {
	readme := readRepo(t, "README.md")
	for _, h := range []string{"Migrating from classical to post-quantum", "Testing and CI", "Promoting the PQC lane", "no HashML-DSA", "ML-KEM-512", "ML-DSA-87", "implicit rejection"} {
		if !strings.Contains(strings.ToLower(readme), strings.ToLower(h)) {
			t.Errorf("README lacks %q", h)
		}
	}
}

func TestREADMENoEmoji(t *testing.T) {
	re := regexp.MustCompile("[\U0001F300-\U0001FAFF\u2600-\u27BF]")
	if m := re.FindString(readRepo(t, "README.md")); m != "" {
		t.Errorf("README contains emoji %q", m)
	}
}

func TestREADMEPQCFlagsExist(t *testing.T) {
	readme := readRepo(t, "README.md")
	for _, line := range strings.Split(readme, "\n") {
		for _, cmd := range []string{"sign-mldsa", "verify-mldsa", "encaps-mlkem", "decaps-mlkem"} {
			if !strings.Contains(line, "p11tool-new "+cmd) {
				continue
			}
			for _, f := range regexp.MustCompile(`\s--?([A-Za-z]+)`).FindAllStringSubmatch(line, -1) {
				_, sub, _ := run(t, cmd, "--help")
				if !strings.Contains(sub, "--"+f[1]) {
					t.Errorf("README example %q uses unknown flag %s", cmd, f[1])
				}
			}
		}
	}
}

func TestCIWorkflowMatrix(t *testing.T) {
	wf := readRepo(t, ".github/workflows/softhsm2-regression.yml")
	for _, s := range []string{"classical", "pqc", "softhsm2", "opencryptoki", "continue-on-error", "CGO_ENABLED", "scripts/setup-opencryptoki.sh", "P11_PQC_E2E"} {
		if !strings.Contains(wf, s) {
			t.Errorf("workflow lacks %q", s)
		}
	}
}

func TestSetupScriptsStrictAndPinned(t *testing.T) {
	for _, p := range []string{"scripts/setup-opencryptoki.sh", "scripts/preflight-pqc.sh"} {
		s := readRepo(t, p)
		if !strings.Contains(s, "set -euo pipefail") {
			t.Errorf("%s lacks strict mode", p)
		}
	}
	s := readRepo(t, "scripts/setup-opencryptoki.sh")
	for _, k := range []string{"OPENCRYPTOKI_REF", "SOFTHSMV3_REF", "--backend"} {
		if !strings.Contains(s, k) {
			t.Errorf("setup script lacks %q", k)
		}
	}
	pf := readRepo(t, "scripts/preflight-pqc.sh")
	for _, m := range []string{"CKM_ML_KEM_KEY_PAIR_GEN", "CKM_ML_DSA_KEY_PAIR_GEN", "CKM_ML_DSA", "CKM_ML_KEM"} {
		if !strings.Contains(pf, m) {
			t.Errorf("preflight lacks %s", m)
		}
	}
}
