package pkcs11wrapper

import (
	"strings"
	"testing"

	"github.com/miekg/pkcs11"
)

func attrVal(attrs []*pkcs11.Attribute, t uint) []byte {
	for _, a := range attrs {
		if a.Type == t {
			return a.Value
		}
	}
	return nil
}

func le(v uint) []byte {
	b := make([]byte, 8)
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
	return b
}

func TestNewPQCKeyGenSpecAllNames(t *testing.T) {
	cases := []struct {
		name string
		mech uint
		kt   uint
		ckp  uint
	}{
		{"ML-KEM-512", CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, CKP_ML_KEM_512},
		{"ML-KEM-768", CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, CKP_ML_KEM_768},
		{"ML-KEM-1024", CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, CKP_ML_KEM_1024},
		{"ML-DSA-44", CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, CKP_ML_DSA_44},
		{"ML-DSA-65", CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, CKP_ML_DSA_65},
		{"ML-DSA-87", CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, CKP_ML_DSA_87},
	}
	for _, c := range cases {
		s, err := NewPQCKeyGenSpec(c.name, "lbl")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s.Mechanism != c.mech {
			t.Errorf("%s: mech 0x%X", c.name, s.Mechanism)
		}
		for _, tmpl := range [][]*pkcs11.Attribute{s.PublicTmpl, s.PrivateTmpl} {
			if string(attrVal(tmpl, pkcs11.CKA_KEY_TYPE)) != string(le(c.kt)) {
				t.Errorf("%s: key type", c.name)
			}
			if string(attrVal(tmpl, CKA_PARAMETER_SET)) != string(le(c.ckp)) {
				t.Errorf("%s: param set", c.name)
			}
			if string(attrVal(tmpl, pkcs11.CKA_ID)) != "lbl" || string(attrVal(tmpl, pkcs11.CKA_LABEL)) != "lbl" {
				t.Errorf("%s: id/label", c.name)
			}
			if attrVal(tmpl, pkcs11.CKA_TOKEN)[0] != 1 {
				t.Errorf("%s: not persistent", c.name)
			}
		}
		if string(attrVal(s.PublicTmpl, pkcs11.CKA_CLASS)) != string(le(pkcs11.CKO_PUBLIC_KEY)) ||
			string(attrVal(s.PrivateTmpl, pkcs11.CKA_CLASS)) != string(le(pkcs11.CKO_PRIVATE_KEY)) {
			t.Errorf("%s: class", c.name)
		}
	}
}

func TestNewPQCKeyGenSpecUsage(t *testing.T) {
	k, _ := NewPQCKeyGenSpec("ML-KEM-768", "x")
	if attrVal(k.PublicTmpl, pkcs11.CKA_ENCRYPT) == nil || attrVal(k.PrivateTmpl, pkcs11.CKA_DECRYPT) == nil {
		t.Error("ML-KEM usage flags missing")
	}
	d, _ := NewPQCKeyGenSpec("ML-DSA-65", "x")
	if attrVal(d.PublicTmpl, pkcs11.CKA_VERIFY) == nil || attrVal(d.PrivateTmpl, pkcs11.CKA_SIGN) == nil {
		t.Error("ML-DSA usage flags missing")
	}
	if attrVal(d.PublicTmpl, pkcs11.CKA_ENCRYPT) != nil {
		t.Error("ML-DSA public key must not have encrypt")
	}
}

func TestNewPQCKeyGenSpecInvalid(t *testing.T) {
	for _, n := range []string{"ML-KEM-256", "ml-kem-768", "ML-KEM", "ML-DSA", "", "EC", "ML-DSA-65 "} {
		_, err := NewPQCKeyGenSpec(n, "l")
		if err == nil {
			t.Errorf("%q should fail", n)
			continue
		}
		if !strings.Contains(err.Error(), "ML-KEM-768") || !strings.Contains(err.Error(), "ML-DSA-87") {
			t.Errorf("%q: error should list valid names: %v", n, err)
		}
	}
}

func TestFamilyMismatchRejected(t *testing.T) {
	if err := ValidatePQCMechanism(CKM_ML_KEM_KEY_PAIR_GEN, ParamSetMLDSA65); err == nil {
		t.Error("mechanism mismatch accepted")
	}
	if err := ValidatePQCKeyType(CKK_ML_DSA, ParamSetMLKEM768); err == nil {
		t.Error("key type mismatch accepted")
	}
}

func TestLooksLikePQCKeyType(t *testing.T) {
	for n, want := range map[string]bool{"ML-KEM-768": true, "ml-dsa-65": true, "ML-KEM": true, "EC": false, "RSA": false, "AES": false, "": false} {
		if LooksLikePQCKeyType(n) != want {
			t.Errorf("%q", n)
		}
	}
}

func TestRenderPQCParameterSet(t *testing.T) {
	cases := []struct {
		kt   uint
		raw  []byte
		want string
	}{
		{CKK_ML_KEM, le(CKP_ML_KEM_768), "ML-KEM-768"},
		{CKK_ML_DSA, le(CKP_ML_DSA_65), "ML-DSA-65"},
		{CKK_ML_DSA, le(CKP_ML_DSA_44), "ML-DSA-44"},
		{CKK_ML_KEM, le(CKP_ML_KEM_1024), "ML-KEM-1024"},
		{CKK_ML_KEM, nil, "UNKNOWN"},
		{CKK_ML_KEM, []byte{}, "UNKNOWN"},
		{CKK_ML_KEM, le(0x99), "UNKNOWN"},
		{CKK_ML_KEM, make([]byte, 9), "UNKNOWN"},
		{pkcs11.CKK_RSA, le(1), "UNKNOWN"},
	}
	for _, c := range cases {
		if got := RenderPQCParameterSet(c.kt, c.raw); got != c.want {
			t.Errorf("kt=%x raw=%v got %q want %q", c.kt, c.raw, got, c.want)
		}
	}
}
