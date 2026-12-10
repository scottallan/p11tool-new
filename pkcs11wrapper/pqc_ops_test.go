package pkcs11wrapper

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"
)

func TestExpectedSizes(t *testing.T) {
	sig := map[PQCParameterSet]int{ParamSetMLDSA44: 2420, ParamSetMLDSA65: 3309, ParamSetMLDSA87: 4627}
	for ps, want := range sig {
		if got, err := ExpectedSignatureSize(ps); err != nil || got != want {
			t.Errorf("%s: %d %v", ps, got, err)
		}
	}
	ct := map[PQCParameterSet]int{ParamSetMLKEM512: 768, ParamSetMLKEM768: 1088, ParamSetMLKEM1024: 1568}
	for ps, want := range ct {
		if got, err := ExpectedCiphertextSize(ps); err != nil || got != want {
			t.Errorf("%s: %d %v", ps, got, err)
		}
	}
	if _, err := ExpectedSignatureSize(ParamSetMLKEM512); err == nil {
		t.Error("KEM set accepted for signature size")
	}
	if _, err := ExpectedCiphertextSize(ParamSetMLDSA44); err == nil {
		t.Error("DSA set accepted for ciphertext size")
	}
	if _, err := ExpectedSignatureSize(0); err == nil {
		t.Error("zero set accepted")
	}
}

func TestPQCKeyLookupTemplate(t *testing.T) {
	l := PQCKeyLookupTemplate(pkcs11.CKO_PRIVATE_KEY, "k", false)
	if len(l) != 2 || l[1].Type != pkcs11.CKA_LABEL || string(l[1].Value) != "k" {
		t.Errorf("label template: %+v", l)
	}
	id := PQCKeyLookupTemplate(pkcs11.CKO_PUBLIC_KEY, "k", true)
	if id[1].Type != pkcs11.CKA_ID || string(id[1].Value) != "k" {
		t.Errorf("id template: %+v", id)
	}
}

func TestSelectPQCKey(t *testing.T) {
	h, err := SelectPQCKey(PQCFamilyMLDSA, []pkcs11.ObjectHandle{1, 2}, []uint{CKK_ML_KEM, CKK_ML_DSA})
	if err != nil || h != 2 {
		t.Errorf("got %d %v", h, err)
	}
	_, err = SelectPQCKey(PQCFamilyMLDSA, []pkcs11.ObjectHandle{1}, []uint{CKK_ML_KEM})
	if err == nil || !strings.Contains(err.Error(), "expected ML-DSA") || !strings.Contains(err.Error(), "ML-KEM") {
		t.Errorf("mismatch error: %v", err)
	}
	_, err = SelectPQCKey(PQCFamilyMLKEM, []pkcs11.ObjectHandle{1}, []uint{pkcs11.CKK_RSA})
	if err == nil || !strings.Contains(err.Error(), "0x") {
		t.Errorf("non-PQC error: %v", err)
	}
}

func TestClassifyVerifyError(t *testing.T) {
	if classifyVerifyError(nil) != nil {
		t.Error("nil")
	}
	for _, e := range []pkcs11.Error{pkcs11.CKR_SIGNATURE_INVALID, pkcs11.CKR_SIGNATURE_LEN_RANGE} {
		if err := classifyVerifyError(e); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%v not classified invalid: %v", e, err)
		}
	}
	err := classifyVerifyError(pkcs11.Error(pkcs11.CKR_DEVICE_ERROR))
	if errors.Is(err, ErrInvalidSignature) || !strings.Contains(err.Error(), "CKR_DEVICE_ERROR") {
		t.Errorf("operational error misclassified: %v", err)
	}
}
