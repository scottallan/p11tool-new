package pkcs11wrapper

import (
	"fmt"
	"strings"

	"github.com/miekg/pkcs11"
)

// PQCKeyGenSpec is everything needed to call C_GenerateKeyPair for a PQC key pair.
type PQCKeyGenSpec struct {
	ParameterSet PQCParameterSet
	Mechanism    uint
	PublicTmpl   []*pkcs11.Attribute
	PrivateTmpl  []*pkcs11.Attribute
}

// PQCParameterSetNames returns the six canonical names.
func PQCParameterSetNames() []string {
	var n []string
	for _, ps := range PQCParameterSets() {
		n = append(n, ps.String())
	}
	return n
}

// LooksLikePQCKeyType reports whether a -keyType value is intended as a PQC name (any case).
func LooksLikePQCKeyType(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasPrefix(u, "ML-KEM") || strings.HasPrefix(u, "ML-DSA")
}

// NewPQCKeyGenSpec builds the mechanism and templates for a PQC parameter set name.
// Names are matched exactly; no default parameter set is inferred.
func NewPQCKeyGenSpec(name, label string) (*PQCKeyGenSpec, error) {
	ps, err := ParsePQCParameterSet(name)
	if err != nil {
		return nil, fmt.Errorf("%w (valid: %s)", err, strings.Join(PQCParameterSetNames(), ", "))
	}
	fam, err := ps.Family()
	if err != nil {
		return nil, err
	}
	kt, err := fam.KeyType()
	if err != nil {
		return nil, err
	}
	var mech uint
	var pubUse, prvUse uint
	switch fam {
	case PQCFamilyMLKEM:
		mech, pubUse, prvUse = CKM_ML_KEM_KEY_PAIR_GEN, pkcs11.CKA_ENCRYPT, pkcs11.CKA_DECRYPT
	case PQCFamilyMLDSA:
		mech, pubUse, prvUse = CKM_ML_DSA_KEY_PAIR_GEN, pkcs11.CKA_VERIFY, pkcs11.CKA_SIGN
	default:
		return nil, fmt.Errorf("unsupported PQC family %s", fam)
	}
	if err := ValidatePQCMechanism(mech, ps); err != nil {
		return nil, err
	}
	if err := ValidatePQCKeyType(kt, ps); err != nil {
		return nil, err
	}
	pubAttrs, err := PQCKey{Family: fam, ParameterSet: ps, Role: PQCPublicKey}.Attributes()
	if err != nil {
		return nil, err
	}
	prvAttrs, err := PQCKey{Family: fam, ParameterSet: ps, Role: PQCPrivateKey}.Attributes()
	if err != nil {
		return nil, err
	}
	id := []byte(label)
	pub := append(pubAttrs,
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, false),
		pkcs11.NewAttribute(pubUse, true),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	)
	prv := append(prvAttrs,
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(prvUse, true),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	)
	return &PQCKeyGenSpec{ParameterSet: ps, Mechanism: mech, PublicTmpl: pub, PrivateTmpl: prv}, nil
}

// GeneratePQC creates a persistent ML-KEM or ML-DSA key pair on the token.
func (p11w *Pkcs11Wrapper) GeneratePQC(name, label string) error {
	spec, err := NewPQCKeyGenSpec(name, label)
	if err != nil {
		return err
	}
	pub, prv, err := p11w.Context.GenerateKeyPair(p11w.Session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(spec.Mechanism, nil)},
		spec.PublicTmpl, spec.PrivateTmpl)
	if err != nil {
		return fmt.Errorf("P11: %s key pair generation failed: %w", spec.ParameterSet, err)
	}
	if (pub == 0) != (prv == 0) {
		if pub != 0 {
			_ = p11w.Context.DestroyObject(p11w.Session, pub)
		}
		if prv != 0 {
			_ = p11w.Context.DestroyObject(p11w.Session, prv)
		}
		return fmt.Errorf("P11: %s key pair generation returned an incomplete pair", spec.ParameterSet)
	}
	fmt.Printf("Generated %s key pair, label and CKA_ID %q\n", spec.ParameterSet, label)
	return nil
}

// RenderPQCParameterSet formats a raw CKA_PARAMETER_SET value for listing.
// Missing, malformed or undefined values render as "UNKNOWN".
func RenderPQCParameterSet(keyType uint, raw []byte) string {
	fam, err := PQCFamilyFromKeyType(keyType)
	if err != nil || len(raw) == 0 || len(raw) > 8 {
		return "UNKNOWN"
	}
	var v uint
	for i := len(raw) - 1; i >= 0; i-- { // CK_ULONG, little-endian on supported platforms
		v = v<<8 | uint(raw[i])
	}
	ps, err := PQCParameterSetFromCKP(fam, v)
	if err != nil {
		return "UNKNOWN"
	}
	return ps.String()
}
