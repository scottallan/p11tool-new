package pkcs11wrapper

import (
	"errors"
	"fmt"

	"github.com/miekg/pkcs11"
)

// KEMSharedSecretSize is the ML-KEM shared secret length in bytes (FIPS 203).
const KEMSharedSecretSize = 32

// ErrInvalidSignature is returned by VerifyMLDSA when the token reports the signature does not verify.
var ErrInvalidSignature = errors.New("signature is invalid")

// ExpectedSignatureSize returns the FIPS 204 signature length for an ML-DSA parameter set.
func ExpectedSignatureSize(ps PQCParameterSet) (int, error) {
	switch ps {
	case ParamSetMLDSA44:
		return 2420, nil
	case ParamSetMLDSA65:
		return 3309, nil
	case ParamSetMLDSA87:
		return 4627, nil
	}
	return 0, fmt.Errorf("%s is not an ML-DSA parameter set", ps)
}

// ExpectedCiphertextSize returns the FIPS 203 ciphertext length for an ML-KEM parameter set.
func ExpectedCiphertextSize(ps PQCParameterSet) (int, error) {
	switch ps {
	case ParamSetMLKEM512:
		return 768, nil
	case ParamSetMLKEM768:
		return 1088, nil
	case ParamSetMLKEM1024:
		return 1568, nil
	}
	return 0, fmt.Errorf("%s is not an ML-KEM parameter set", ps)
}

// PQCKeyLookupTemplate builds the search template for a PQC key of a given object class,
// selected by CKA_LABEL or (byCKAID) CKA_ID.
func PQCKeyLookupTemplate(class uint, ident string, byCKAID bool) []*pkcs11.Attribute {
	t := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, class)}
	if byCKAID {
		return append(t, pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(ident)))
	}
	return append(t, pkcs11.NewAttribute(pkcs11.CKA_LABEL, ident))
}

// SelectPQCKey picks the first candidate whose CKA_KEY_TYPE belongs to the wanted family.
// If candidates exist but none match, the error names the expected and actual families.
func SelectPQCKey(want PQCFamily, handles []pkcs11.ObjectHandle, keyTypes []uint) (pkcs11.ObjectHandle, error) {
	var actual []string
	for i, h := range handles {
		fam, err := PQCFamilyFromKeyType(keyTypes[i])
		if err == nil && fam == want {
			return h, nil
		}
		if err == nil {
			actual = append(actual, fam.String())
		} else {
			actual = append(actual, fmt.Sprintf("key type 0x%X", keyTypes[i]))
		}
	}
	return 0, fmt.Errorf("key family mismatch: expected %s, found %v", want, actual)
}

// FindPQCKey locates a PQC key of the given class and family.
// notFound is true when no object of that class matched the label/CKA_ID at all.
func (p11w *Pkcs11Wrapper) FindPQCKey(class uint, want PQCFamily, ident string, byCKAID bool) (h pkcs11.ObjectHandle, notFound bool, err error) {
	handles, _, err := p11w.FindObjects(PQCKeyLookupTemplate(class, ident, byCKAID), 16)
	if err != nil {
		return 0, false, err
	}
	if len(handles) == 0 {
		return 0, true, nil
	}
	kts := make([]uint, len(handles))
	for i, o := range handles {
		attrs, err := p11w.Context.GetAttributeValue(p11w.Session, o, []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil)})
		if err != nil {
			return 0, false, fmt.Errorf("reading CKA_KEY_TYPE: %w", err)
		}
		kts[i] = bytesToUlong(attrs[0].Value)
	}
	h, err = SelectPQCKey(want, handles, kts)
	return h, false, err
}

func bytesToUlong(b []byte) uint {
	var v uint
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint(b[i])
	}
	return v
}

// SignMLDSA signs msg with a private ML-DSA key (pure ML-DSA, no context).
func (p11w *Pkcs11Wrapper) SignMLDSA(key pkcs11.ObjectHandle, msg []byte) ([]byte, error) {
	if err := p11w.Context.SignInit(p11w.Session, []*pkcs11.Mechanism{pkcs11.NewMechanism(CKM_ML_DSA, nil)}, key); err != nil {
		return nil, fmt.Errorf("C_SignInit: %w", err)
	}
	sig, err := p11w.Context.Sign(p11w.Session, msg)
	if err != nil {
		return nil, fmt.Errorf("C_Sign: %w", err)
	}
	return sig, nil
}

// VerifyMLDSA checks sig over msg. A signature the token rejects yields ErrInvalidSignature;
// any other failure is returned as an operational error.
func (p11w *Pkcs11Wrapper) VerifyMLDSA(key pkcs11.ObjectHandle, msg, sig []byte) error {
	if err := p11w.Context.VerifyInit(p11w.Session, []*pkcs11.Mechanism{pkcs11.NewMechanism(CKM_ML_DSA, nil)}, key); err != nil {
		return fmt.Errorf("C_VerifyInit: %w", err)
	}
	return classifyVerifyError(p11w.Context.Verify(p11w.Session, msg, sig))
}

func classifyVerifyError(err error) error {
	if err == nil {
		return nil
	}
	var pe pkcs11.Error
	if errors.As(err, &pe) && (pe == pkcs11.CKR_SIGNATURE_INVALID || pe == pkcs11.CKR_SIGNATURE_LEN_RANGE) {
		return fmt.Errorf("%w (%v)", ErrInvalidSignature, err)
	}
	return fmt.Errorf("C_Verify: %w", err)
}
