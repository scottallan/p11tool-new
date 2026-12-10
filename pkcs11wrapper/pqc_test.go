package pkcs11wrapper

import (
	"encoding/binary"
	"testing"

	"github.com/miekg/pkcs11"
)

func TestPQCConstantValues(t *testing.T) {
	cases := map[string][2]uint{
		"CKM_ML_KEM_KEY_PAIR_GEN": {CKM_ML_KEM_KEY_PAIR_GEN, 0x0F},
		"CKM_ML_KEM":              {CKM_ML_KEM, 0x17},
		"CKM_ML_DSA_KEY_PAIR_GEN": {CKM_ML_DSA_KEY_PAIR_GEN, 0x1C},
		"CKM_ML_DSA":              {CKM_ML_DSA, 0x1D},
		"CKK_ML_KEM":              {CKK_ML_KEM, 0x49},
		"CKK_ML_DSA":              {CKK_ML_DSA, 0x4A},
		"CKA_PARAMETER_SET":       {CKA_PARAMETER_SET, 0x61D},
	}
	for n, c := range cases {
		if c[0] != c[1] {
			t.Errorf("%s = 0x%X, want 0x%X", n, c[0], c[1])
		}
	}
}

func TestPQCMechanismsDistinct(t *testing.T) {
	mechs := []uint{CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA}
	existing := []uint{pkcs11.CKM_AES_CBC_PAD, pkcs11.CKM_AES_KEY_WRAP, pkcs11.CKM_AES_KEY_WRAP_PAD,
		pkcs11.CKM_RSA_PKCS, pkcs11.CKM_ECDSA, pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, pkcs11.CKM_EC_KEY_PAIR_GEN,
		pkcs11.CKM_AES_KEY_GEN, pkcs11.CKM_AES_CBC}
	seen := map[uint]bool{}
	for _, m := range append(mechs, existing...) {
		if seen[m] {
			t.Errorf("duplicate mechanism 0x%X", m)
		}
		seen[m] = true
	}
}

func TestPQCKeyTypesDistinct(t *testing.T) {
	seen := map[uint]bool{}
	for _, k := range []uint{CKK_ML_KEM, CKK_ML_DSA, pkcs11.CKK_RSA, pkcs11.CKK_EC, pkcs11.CKK_AES,
		pkcs11.CKK_DES3, pkcs11.CKK_GENERIC_SECRET, pkcs11.CKK_SHA256_HMAC, pkcs11.CKK_SHA384_HMAC, pkcs11.CKK_SHA512_HMAC} {
		if seen[k] {
			t.Errorf("duplicate key type 0x%X", k)
		}
		seen[k] = true
	}
}

func TestPQCParameterSetRoundTrip(t *testing.T) {
	names := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	sets := PQCParameterSets()
	if len(sets) != 6 {
		t.Fatalf("want 6 parameter sets, got %d", len(sets))
	}
	for i, ps := range sets {
		if ps.String() != names[i] {
			t.Errorf("name %q, want %q", ps.String(), names[i])
		}
		back, err := ParsePQCParameterSet(ps.String())
		if err != nil || back != ps {
			t.Errorf("round trip %s: %v %v", ps, back, err)
		}
		f, err := ps.Family()
		if err != nil {
			t.Fatal(err)
		}
		ckp, _ := ps.CKP()
		if ckp != uint(i%3+1) {
			t.Errorf("%s ckp %d", ps, ckp)
		}
		fromCKP, err := PQCParameterSetFromCKP(f, ckp)
		if err != nil || fromCKP != ps {
			t.Errorf("ckp round trip %s: %v %v", ps, fromCKP, err)
		}
	}
}

func TestPQCParameterSetInvalid(t *testing.T) {
	for _, ps := range []PQCParameterSet{0, 7, 100} {
		if ps.Valid() {
			t.Errorf("%d should be invalid", ps)
		}
		if _, err := ps.Family(); err == nil {
			t.Errorf("%d Family should error", ps)
		}
		if _, err := ps.CKP(); err == nil {
			t.Errorf("%d CKP should error", ps)
		}
	}
	for _, n := range []string{"", "ML-KEM-256", "ml-kem-768", "ML-DSA-3"} {
		if _, err := ParsePQCParameterSet(n); err == nil {
			t.Errorf("Parse(%q) should error", n)
		}
	}
	if _, err := PQCParameterSetFromCKP(PQCFamilyMLKEM, 0); err == nil {
		t.Error("ckp 0 should error")
	}
	if _, err := PQCParameterSetFromCKP(PQCFamilyMLDSA, 4); err == nil {
		t.Error("ckp 4 should error")
	}
	if _, err := PQCParameterSetFromCKP(0, 1); err == nil {
		t.Error("family 0 should error")
	}
}

func TestPQCFamilyMappings(t *testing.T) {
	for m, want := range map[uint]PQCFamily{
		CKM_ML_KEM_KEY_PAIR_GEN: PQCFamilyMLKEM, CKM_ML_KEM: PQCFamilyMLKEM,
		CKM_ML_DSA_KEY_PAIR_GEN: PQCFamilyMLDSA, CKM_ML_DSA: PQCFamilyMLDSA,
	} {
		if got, err := PQCFamilyFromMechanism(m); err != nil || got != want {
			t.Errorf("mech 0x%X: %v %v", m, got, err)
		}
	}
	if _, err := PQCFamilyFromMechanism(pkcs11.CKM_RSA_PKCS); err == nil {
		t.Error("non-PQC mechanism should error")
	}
	if _, err := PQCFamilyFromKeyType(pkcs11.CKK_RSA); err == nil {
		t.Error("non-PQC key type should error")
	}
	if _, err := PQCFamily(0).KeyType(); err == nil {
		t.Error("zero family should error")
	}
	if PQCFamily(9).String() == "" || PQCKeyRole(9).String() == "" {
		t.Error("String of invalid values should be non-empty")
	}
}

func TestPQCFamilyValidationTable(t *testing.T) {
	kemKT, dsaKT := CKK_ML_KEM, CKK_ML_DSA
	for _, ps := range PQCParameterSets() {
		f, _ := ps.Family()
		for _, kt := range []uint{kemKT, dsaKT} {
			kf, _ := PQCFamilyFromKeyType(kt)
			err := ValidatePQCKeyType(kt, ps)
			if (kf == f) != (err == nil) {
				t.Errorf("keytype 0x%X ps %s: err=%v", kt, ps, err)
			}
		}
		for _, m := range []uint{CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA} {
			mf, _ := PQCFamilyFromMechanism(m)
			err := ValidatePQCMechanism(m, ps)
			if (mf == f) != (err == nil) {
				t.Errorf("mech 0x%X ps %s: err=%v", m, ps, err)
			}
		}
	}
	if ValidatePQCKeyType(pkcs11.CKK_RSA, ParamSetMLKEM512) == nil ||
		ValidatePQCKeyType(CKK_ML_KEM, 0) == nil ||
		ValidatePQCMechanism(pkcs11.CKM_ECDSA, ParamSetMLDSA44) == nil ||
		ValidatePQCMechanism(CKM_ML_DSA, 0) == nil {
		t.Error("invalid inputs must error")
	}
}

func TestNewPQCKey(t *testing.T) {
	for _, ps := range PQCParameterSets() {
		f, _ := ps.Family()
		for _, r := range []PQCKeyRole{PQCPublicKey, PQCPrivateKey} {
			k, err := NewPQCKey(f, ps, r)
			if err != nil {
				t.Fatalf("%s %s: %v", f, ps, err)
			}
			if k.Family != f || k.ParameterSet != ps || k.Role != r {
				t.Errorf("fields wrong: %+v", k)
			}
		}
	}
	bad := []struct {
		f PQCFamily
		p PQCParameterSet
		r PQCKeyRole
	}{
		{PQCFamilyMLKEM, ParamSetMLDSA44, PQCPublicKey},
		{PQCFamilyMLDSA, ParamSetMLKEM768, PQCPrivateKey},
		{0, ParamSetMLKEM512, PQCPublicKey},
		{PQCFamilyMLKEM, 0, PQCPublicKey},
		{PQCFamilyMLKEM, ParamSetMLKEM512, 0},
		{PQCFamilyMLKEM, ParamSetMLKEM512, 3},
	}
	for _, b := range bad {
		if _, err := NewPQCKey(b.f, b.p, b.r); err == nil {
			t.Errorf("expected error for %+v", b)
		}
	}
}

func attrValue(t *testing.T, attrs []*pkcs11.Attribute, typ uint) uint {
	t.Helper()
	for _, a := range attrs {
		if a.Type == typ {
			v := make([]byte, 8)
			copy(v, a.Value)
			return uint(binary.LittleEndian.Uint64(v))
		}
	}
	t.Fatalf("attribute 0x%X not found", typ)
	return 0
}

func TestPQCKeyTemplate(t *testing.T) {
	attrs, err := PQCKeyTemplate(CKK_ML_KEM, ParamSetMLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	if len(attrs) != 2 || attrValue(t, attrs, pkcs11.CKA_KEY_TYPE) != CKK_ML_KEM ||
		attrValue(t, attrs, CKA_PARAMETER_SET) != CKP_ML_KEM_768 {
		t.Errorf("unexpected KEM attrs %+v", attrs)
	}
	attrs, err = PQCKeyTemplate(CKK_ML_DSA, ParamSetMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	if attrValue(t, attrs, pkcs11.CKA_KEY_TYPE) != CKK_ML_DSA || attrValue(t, attrs, CKA_PARAMETER_SET) != CKP_ML_DSA_87 {
		t.Errorf("unexpected DSA attrs %+v", attrs)
	}
	if _, err := PQCKeyTemplate(CKK_ML_DSA, ParamSetMLKEM512); err == nil {
		t.Error("mismatch should error")
	}
}

func TestPQCKeyAttributes(t *testing.T) {
	k, _ := NewPQCKey(PQCFamilyMLDSA, ParamSetMLDSA65, PQCPrivateKey)
	attrs, err := k.Attributes()
	if err != nil {
		t.Fatal(err)
	}
	if attrValue(t, attrs, pkcs11.CKA_CLASS) != pkcs11.CKO_PRIVATE_KEY ||
		attrValue(t, attrs, pkcs11.CKA_KEY_TYPE) != CKK_ML_DSA ||
		attrValue(t, attrs, CKA_PARAMETER_SET) != CKP_ML_DSA_65 {
		t.Errorf("unexpected attrs %+v", attrs)
	}
	pub, _ := NewPQCKey(PQCFamilyMLKEM, ParamSetMLKEM1024, PQCPublicKey)
	attrs, _ = pub.Attributes()
	if attrValue(t, attrs, pkcs11.CKA_CLASS) != pkcs11.CKO_PUBLIC_KEY {
		t.Error("public class wrong")
	}
	if _, err := (PQCKey{}).Attributes(); err == nil {
		t.Error("zero key should error")
	}
	if _, err := (PQCKey{}).ObjectClass(); err == nil {
		t.Error("zero role should error")
	}
}

func TestPQCKeyTypeDisplayMap(t *testing.T) {
	if CKA_KEY_TYPE_MAP[byte(CKK_ML_KEM)] != "CKK_ML_KEM" || CKA_KEY_TYPE_MAP[byte(CKK_ML_DSA)] != "CKK_ML_DSA" {
		t.Error("PQC key types missing from display map")
	}
	if CKK_ML_KEM > 0xFF || CKK_ML_DSA > 0xFF {
		t.Error("PQC key types must fit in a byte")
	}
	if CKA_KEY_TYPE_MAP[byte(pkcs11.CKK_RSA)] != "CKK_RSA" || CKA_KEY_TYPE_MAP[255] != "CERTIFICATE" ||
		CKA_KEY_TYPE_MAP[byte(pkcs11.CKK_AES)] != "CKK_AES" {
		t.Error("existing entries changed")
	}
}
