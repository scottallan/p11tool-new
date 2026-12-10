package pkcs11wrapper

import (
	"fmt"

	"github.com/miekg/pkcs11"
)

// PKCS#11 v3.2 post-quantum identifiers.
const (
	// CKM_ML_KEM_KEY_PAIR_GEN: PKCS#11 v3.2, ML-KEM mechanisms (0x0000000F).
	CKM_ML_KEM_KEY_PAIR_GEN uint = 0x0000000F
	// CKM_ML_KEM: PKCS#11 v3.2, ML-KEM mechanisms (0x00000017).
	CKM_ML_KEM uint = 0x00000017
	// CKM_ML_DSA_KEY_PAIR_GEN: PKCS#11 v3.2, ML-DSA mechanisms (0x0000001C).
	CKM_ML_DSA_KEY_PAIR_GEN uint = 0x0000001C
	// CKM_ML_DSA: PKCS#11 v3.2, ML-DSA mechanisms (0x0000001D).
	CKM_ML_DSA uint = 0x0000001D

	// CKK_ML_KEM: PKCS#11 v3.2, key types table (0x49).
	CKK_ML_KEM uint = 0x49
	// CKK_ML_DSA: PKCS#11 v3.2, key types table (0x4A).
	CKK_ML_DSA uint = 0x4A

	// CKA_PARAMETER_SET: PKCS#11 v3.2, attribute types (0x0000061D).
	CKA_PARAMETER_SET uint = 0x0000061D

	// CKP_ML_KEM_*: PKCS#11 v3.2, ML-KEM parameter sets.
	CKP_ML_KEM_512  uint = 0x00000001
	CKP_ML_KEM_768  uint = 0x00000002
	CKP_ML_KEM_1024 uint = 0x00000003
	// CKP_ML_DSA_*: PKCS#11 v3.2, ML-DSA parameter sets.
	CKP_ML_DSA_44 uint = 0x00000001
	CKP_ML_DSA_65 uint = 0x00000002
	CKP_ML_DSA_87 uint = 0x00000003
)

// PQCFamily identifies a post-quantum algorithm family. The zero value is invalid.
type PQCFamily uint

const (
	PQCFamilyMLKEM PQCFamily = iota + 1
	PQCFamilyMLDSA
)

func (f PQCFamily) String() string {
	switch f {
	case PQCFamilyMLKEM:
		return "ML-KEM"
	case PQCFamilyMLDSA:
		return "ML-DSA"
	}
	return fmt.Sprintf("PQCFamily(%d)", uint(f))
}

// KeyType returns the CKK_* value for the family.
func (f PQCFamily) KeyType() (uint, error) {
	switch f {
	case PQCFamilyMLKEM:
		return CKK_ML_KEM, nil
	case PQCFamilyMLDSA:
		return CKK_ML_DSA, nil
	}
	return 0, fmt.Errorf("invalid PQC family %d", uint(f))
}

// PQCFamilyFromKeyType maps a CKK_* value to its family.
func PQCFamilyFromKeyType(keyType uint) (PQCFamily, error) {
	switch keyType {
	case CKK_ML_KEM:
		return PQCFamilyMLKEM, nil
	case CKK_ML_DSA:
		return PQCFamilyMLDSA, nil
	}
	return 0, fmt.Errorf("key type 0x%X is not a PQC key type", keyType)
}

// PQCFamilyFromMechanism maps a CKM_* value to its family.
func PQCFamilyFromMechanism(mech uint) (PQCFamily, error) {
	switch mech {
	case CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM:
		return PQCFamilyMLKEM, nil
	case CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA:
		return PQCFamilyMLDSA, nil
	}
	return 0, fmt.Errorf("mechanism 0x%X is not a PQC mechanism", mech)
}

// PQCParameterSet identifies one standard ML-KEM or ML-DSA parameter set.
// Go values are distinct across families; use CKP for the PKCS#11 value.
// The zero value is invalid.
type PQCParameterSet uint

const (
	ParamSetMLKEM512 PQCParameterSet = iota + 1
	ParamSetMLKEM768
	ParamSetMLKEM1024
	ParamSetMLDSA44
	ParamSetMLDSA65
	ParamSetMLDSA87
)

var pqcParamSets = map[PQCParameterSet]struct {
	name   string
	family PQCFamily
	ckp    uint
}{
	ParamSetMLKEM512:  {"ML-KEM-512", PQCFamilyMLKEM, CKP_ML_KEM_512},
	ParamSetMLKEM768:  {"ML-KEM-768", PQCFamilyMLKEM, CKP_ML_KEM_768},
	ParamSetMLKEM1024: {"ML-KEM-1024", PQCFamilyMLKEM, CKP_ML_KEM_1024},
	ParamSetMLDSA44:   {"ML-DSA-44", PQCFamilyMLDSA, CKP_ML_DSA_44},
	ParamSetMLDSA65:   {"ML-DSA-65", PQCFamilyMLDSA, CKP_ML_DSA_65},
	ParamSetMLDSA87:   {"ML-DSA-87", PQCFamilyMLDSA, CKP_ML_DSA_87},
}

// PQCParameterSets lists all six defined parameter sets.
func PQCParameterSets() []PQCParameterSet {
	return []PQCParameterSet{ParamSetMLKEM512, ParamSetMLKEM768, ParamSetMLKEM1024,
		ParamSetMLDSA44, ParamSetMLDSA65, ParamSetMLDSA87}
}

// Valid reports whether ps is one of the six defined parameter sets.
func (ps PQCParameterSet) Valid() bool {
	_, ok := pqcParamSets[ps]
	return ok
}

func (ps PQCParameterSet) String() string {
	if e, ok := pqcParamSets[ps]; ok {
		return e.name
	}
	return fmt.Sprintf("PQCParameterSet(%d)", uint(ps))
}

// Family returns the algorithm family of the parameter set.
func (ps PQCParameterSet) Family() (PQCFamily, error) {
	e, ok := pqcParamSets[ps]
	if !ok {
		return 0, fmt.Errorf("invalid PQC parameter set %d", uint(ps))
	}
	return e.family, nil
}

// CKP returns the PKCS#11 v3.2 CKP_* value of the parameter set.
func (ps PQCParameterSet) CKP() (uint, error) {
	e, ok := pqcParamSets[ps]
	if !ok {
		return 0, fmt.Errorf("invalid PQC parameter set %d", uint(ps))
	}
	return e.ckp, nil
}

// ParsePQCParameterSet converts a canonical name such as "ML-KEM-768" to its parameter set.
func ParsePQCParameterSet(name string) (PQCParameterSet, error) {
	for ps, e := range pqcParamSets {
		if e.name == name {
			return ps, nil
		}
	}
	return 0, fmt.Errorf("unknown PQC parameter set %q", name)
}

// PQCParameterSetFromCKP converts a CKP_* value within a family to a parameter set.
func PQCParameterSetFromCKP(family PQCFamily, ckp uint) (PQCParameterSet, error) {
	for ps, e := range pqcParamSets {
		if e.family == family && e.ckp == ckp {
			return ps, nil
		}
	}
	return 0, fmt.Errorf("CKP value 0x%X is not a valid %s parameter set", ckp, family)
}

// ValidatePQCKeyType checks that a key type and parameter set belong to the same family.
func ValidatePQCKeyType(keyType uint, ps PQCParameterSet) error {
	kf, err := PQCFamilyFromKeyType(keyType)
	if err != nil {
		return err
	}
	pf, err := ps.Family()
	if err != nil {
		return err
	}
	if kf != pf {
		return fmt.Errorf("parameter set %s does not match key type %s", ps, kf)
	}
	return nil
}

// ValidatePQCMechanism checks that a mechanism and parameter set belong to the same family.
func ValidatePQCMechanism(mech uint, ps PQCParameterSet) error {
	mf, err := PQCFamilyFromMechanism(mech)
	if err != nil {
		return err
	}
	pf, err := ps.Family()
	if err != nil {
		return err
	}
	if mf != pf {
		return fmt.Errorf("parameter set %s does not match mechanism family %s", ps, mf)
	}
	return nil
}

// PQCKeyRole says whether a PQC key object is public or private.
type PQCKeyRole uint

const (
	PQCPublicKey PQCKeyRole = iota + 1
	PQCPrivateKey
)

func (r PQCKeyRole) String() string {
	switch r {
	case PQCPublicKey:
		return "public"
	case PQCPrivateKey:
		return "private"
	}
	return fmt.Sprintf("PQCKeyRole(%d)", uint(r))
}

// PQCKey describes a PQC key object. It holds no session or HSM state.
type PQCKey struct {
	Family       PQCFamily
	ParameterSet PQCParameterSet
	Role         PQCKeyRole
}

// NewPQCKey builds a PQCKey, rejecting invalid family, parameter set, role or mismatched pairings.
func NewPQCKey(family PQCFamily, ps PQCParameterSet, role PQCKeyRole) (PQCKey, error) {
	if _, err := family.KeyType(); err != nil {
		return PQCKey{}, err
	}
	pf, err := ps.Family()
	if err != nil {
		return PQCKey{}, err
	}
	if pf != family {
		return PQCKey{}, fmt.Errorf("parameter set %s does not belong to family %s", ps, family)
	}
	if role != PQCPublicKey && role != PQCPrivateKey {
		return PQCKey{}, fmt.Errorf("invalid PQC key role %d", uint(role))
	}
	return PQCKey{Family: family, ParameterSet: ps, Role: role}, nil
}

// KeyType returns the CKK_* value of the key.
func (k PQCKey) KeyType() (uint, error) { return k.Family.KeyType() }

// ObjectClass returns CKO_PUBLIC_KEY or CKO_PRIVATE_KEY.
func (k PQCKey) ObjectClass() (uint, error) {
	switch k.Role {
	case PQCPublicKey:
		return pkcs11.CKO_PUBLIC_KEY, nil
	case PQCPrivateKey:
		return pkcs11.CKO_PRIVATE_KEY, nil
	}
	return 0, fmt.Errorf("invalid PQC key role %d", uint(k.Role))
}

// Attributes builds the CKA_CLASS, CKA_KEY_TYPE and CKA_PARAMETER_SET template entries.
func (k PQCKey) Attributes() ([]*pkcs11.Attribute, error) {
	if _, err := NewPQCKey(k.Family, k.ParameterSet, k.Role); err != nil {
		return nil, err
	}
	class, _ := k.ObjectClass()
	kt, _ := k.KeyType()
	attrs, err := PQCKeyTemplate(kt, k.ParameterSet)
	if err != nil {
		return nil, err
	}
	return append([]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, class)}, attrs...), nil
}

// PQCKeyTemplate builds CKA_KEY_TYPE and CKA_PARAMETER_SET attributes after validating the pairing.
func PQCKeyTemplate(keyType uint, ps PQCParameterSet) ([]*pkcs11.Attribute, error) {
	if err := ValidatePQCKeyType(keyType, ps); err != nil {
		return nil, err
	}
	ckp, _ := ps.CKP()
	return []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
		pkcs11.NewAttribute(CKA_PARAMETER_SET, ckp),
	}, nil
}
