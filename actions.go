package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/miekg/pkcs11"
	pw "github.com/scottallan/p11tool-new/pkcs11wrapper"
)

// options holds every value that the legacy flat flags can set.
type options struct {
	lib          string
	slot         string
	pin          string
	action       string
	keyFile      string
	keyType      string
	keyLen       int
	keyLabel     string
	keyStore     string
	keyStorepass string
	key          string
	csrInfo      string
	wrapKey      string
	objClass     string
	outFile      string
	noDec        bool
	less         bool
	byCKAID      bool
	mechOver     string
	maxObjects   int
	allowLegacy  bool
	inFile       string
	data         string
	sigFile      string
	ctFile       string
	secretFile   string

	in *pqcInput // inputs read by the prepare step
}

type handler func(o *options, out io.Writer) error

type actionDef struct {
	action  string // legacy -action value
	command string // subcommand name
	group   string
	short   string
	needHSM bool
	flags   []string               // action-specific flags (connection flags are added for HSM actions)
	keyType string                 // subcommand-form default for keyType ("" = EC)
	legacy  string                 // deprecated mechanism this action uses ("" = none)
	prepare func(o *options) error // validates flags and reads input files before any token access
	run     handler
}

const (
	groupObjects = "objects"
	groupKeys    = "keys"
	groupCerts   = "certs"
	groupWrap    = "wrap"
	groupSKI     = "ski"
	groupPQC     = "pqc"
	groupDev     = "dev"
)

var groupTitles = []struct{ id, title string }{
	{groupObjects, "Token Object Commands:"},
	{groupKeys, "Key Commands:"},
	{groupCerts, "Certificate Commands:"},
	{groupWrap, "Key Wrapping Commands:"},
	{groupPQC, "PQC Sign / KEM Commands:"},
	{groupSKI, "SKI Commands (no HSM required):"},
	{groupDev, "Developer / Test Commands:"},
}

const (
	legacyDES3      = "DES3 (CKM_DES3_KEY_GEN / CKM_DES3_CBC_PAD)"
	legacyDES3Alter = "AES (wrap-aes / generate-aes)"
)

var connFlags = []string{"lib", "slot", "pin", "less"}

var actionDefs = []actionDef{
	{action: "list", command: "list", group: groupObjects, short: "List objects on the token", needHSM: true,
		flags: []string{"maxObjectsToList"}, run: runList},
	{action: "deleteObj", command: "delete", group: groupObjects, short: "Delete objects by class and label (-objClass ALL deletes everything)", needHSM: true,
		flags: []string{"objClass", "keyLabel"}, run: runDeleteObj},

	{action: "generate", command: "generate", group: groupKeys, short: "Generate an EC, RSA or PQC (ML-KEM-*, ML-DSA-*) key pair on the token", needHSM: true,
		flags: []string{"keyType", "keyLen", "keyLabel"}, run: runGenerate},
	{action: "import", command: "import", group: groupKeys, short: "Import a key from a file or hex string", needHSM: true,
		flags: []string{"keyFile", "keyType", "keyStore", "keyStorepass", "key", "keyLabel"}, run: runImport},
	{action: "generateAndImport", command: "generate-import", group: groupKeys, short: "Generate a key in software and import it", needHSM: true,
		flags: []string{"keyType"}, run: runGenerateAndImport},
	{action: "generateSecret", command: "generate-secret", group: groupKeys, short: "Generate a generic/HMAC secret and test HMAC-SHA384", needHSM: true,
		flags: []string{"keyType", "keyLen", "keyLabel", "maxObjectsToList"}, keyType: "GENERIC_SECRET", run: runGenerateSecret},
	{action: "generateAES", command: "generate-aes", group: groupKeys, short: "Generate an AES key", needHSM: true,
		flags: []string{"keyType", "keyLen", "keyLabel", "maxObjectsToList"}, keyType: "AES", run: runGenerateAES},
	{action: "generateDES", command: "generate-des", group: groupKeys, short: "Generate a DES3 key", needHSM: true,
		flags: []string{"keyType", "keyLen", "keyLabel"}, keyType: "DES3", legacy: legacyDES3, run: runGenerateDES},

	{action: "generateCSR", command: "csr", group: groupCerts, short: "Generate a CSR from an EC key on the token", needHSM: true,
		flags: []string{"keyType", "keyLabel", "csrInfo", "outFile"}, run: runGenerateCSR},
	{action: "importCert", command: "import-cert", group: groupCerts, short: "Import a certificate onto the token", needHSM: true,
		flags: []string{"keyFile", "keyLabel"}, run: runImportCert},

	{action: "wrapKeyWithDES3", command: "wrap-des3", group: groupWrap, short: "Wrap a token key with a DES3 wrapping key", needHSM: true,
		flags: []string{"wrapKey", "keyType", "objClass", "keyLabel", "byCKAID", "mechanismOverride", "outFile", "noDec"}, legacy: legacyDES3, run: runWrapDES3},
	{action: "wrapKeyWithAES", command: "wrap-aes", group: groupWrap, short: "Wrap a token key with an AES wrapping key", needHSM: true,
		flags: []string{"wrapKey", "keyType", "objClass", "keyLabel", "byCKAID", "mechanismOverride", "outFile", "noDec"}, run: runWrapAES},
	{action: "unwrapASYMWithDES3", command: "unwrap-des3", group: groupWrap, short: "Unwrap key material onto the token using a DES3 wrapping key", needHSM: true,
		flags: []string{"wrapKey", "keyType", "keyFile", "keyStore", "keyStorepass", "keyLabel", "key", "keyLen"}, legacy: legacyDES3, run: runUnwrapDES3},

	{action: "getSKI", command: "ski", group: groupSKI, short: "Compute the SKI of a private key file",
		flags: []string{"keyFile", "keyType"}, run: runGetSKI},
	{action: "getSkiFromCert", command: "ski-cert", group: groupSKI, short: "Compute the SKI from a certificate file",
		flags: []string{"keyFile"}, run: runGetSkiFromCert},
	{action: "getSkiFromB64Cert", command: "ski-b64cert", group: groupSKI, short: "Compute the SKI from a base64 certificate",
		flags: []string{"keyFile"}, run: runGetSkiFromB64Cert},

	{action: "SignMLDSA", command: "sign-mldsa", group: groupPQC, short: "Sign a message with an ML-DSA private key (signature to -outFile)", needHSM: true,
		flags: []string{"keyLabel", "byCKAID", "inFile", "data", "outFile"}, prepare: prepareSignMLDSA, run: runSignMLDSA},
	{action: "VerifyMLDSA", command: "verify-mldsa", group: groupPQC, short: "Verify an ML-DSA signature with an ML-DSA public key", needHSM: true,
		flags: []string{"keyLabel", "byCKAID", "inFile", "data", "sigFile"}, prepare: prepareVerifyMLDSA, run: runVerifyMLDSA},
	{action: "EncapsMLKEM", command: "encaps-mlkem", group: groupPQC, short: "Encapsulate to an ML-KEM public key (ciphertext to -outFile, secret to -secretFile)", needHSM: true,
		flags: []string{"keyLabel", "byCKAID", "outFile", "secretFile"}, prepare: prepareEncapsMLKEM, run: runEncapsMLKEM},
	{action: "DecapsMLKEM", command: "decaps-mlkem", group: groupPQC, short: "Decapsulate an ML-KEM ciphertext with an ML-KEM private key (secret to -secretFile)", needHSM: true,
		flags: []string{"keyLabel", "byCKAID", "ctFile", "secretFile"}, prepare: prepareDecapsMLKEM, run: runDecapsMLKEM},

	{action: "SignHMAC384", command: "sign-hmac384", group: groupDev, short: "Sign a test message with an HMAC-SHA384 key", needHSM: true,
		flags: []string{"keyLabel", "maxObjectsToList"}, run: runSignHMAC384},
	{action: "TestAESGCM", command: "test-aesgcm", group: groupDev, short: "Encrypt/decrypt a test message with an AES-GCM key", needHSM: true,
		flags: []string{"keyLabel", "maxObjectsToList"}, run: runTestAESGCM},
	{action: "testEc", command: "test-ec", group: groupDev, short: "Run the EC sign/verify/derive developer test", needHSM: true, run: runTestEc},
	{action: "testRsa", command: "test-rsa", group: groupDev, short: "Run the RSA sign developer test", needHSM: true, run: runTestRsa},
}

func lookupAction(name string) (*actionDef, bool) {
	for i := range actionDefs {
		if actionDefs[i].action == name {
			return &actionDefs[i], true
		}
	}
	return nil, false
}

func labelAttr(label string) []*pkcs11.Attribute {
	return []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_LABEL, label)}
}

func runList(o *options, out io.Writer) error {
	p11w.ListObjects(out, []*pkcs11.Attribute{}, o.maxObjects)
	return nil
}

func runImport(o *options, out io.Writer) error {
	switch o.keyType {
	case "RSA":
		return p11w.ImportRSAKeyFromFile(o.keyFile, o.keyStore)
	case "AES", "GENERIC_SECRET", "SHA256_HMAC", "SHA384_HMAC":
		return p11w.ImportSymKey(o.keyType, o.key, o.keyStore, o.keyStorepass, o.keyLabel)
	default:
		return p11w.ImportECKeyFromFile(o.keyFile, o.keyStore, o.keyStorepass, o.keyLabel)
	}
}

func runImportCert(o *options, out io.Writer) error {
	ec := pw.EcdsaKey{}
	ec.Certificate = pw.GetCert(o.keyFile)
	ec.SKI.Sha256 = o.keyLabel
	b, err := hex.DecodeString(ec.SKI.Sha256)
	if err != nil {
		return fmt.Errorf("-keyLabel must be the hex SKI of the key for certificate import: %w", err)
	}
	ec.SKI.Sha256Bytes = b
	return p11w.ImportCertificate(ec)
}

func runGenerate(o *options, out io.Writer) error {
	switch o.keyType {
	case "RSA":
		return p11w.GenerateRSA(pw.RsaKey{}, o.keyLen, o.keyLabel)
	case "EC":
		ec := pw.EcdsaKey{}
		ec.NamedCurveAsString = "P-256"
		_, err := p11w.GenerateEC(ec)
		return err
	}
	if pw.LooksLikePQCKeyType(o.keyType) {
		return p11w.GeneratePQC(o.keyType, o.keyLabel)
	}
	return fmt.Errorf("generate supports keyType EC, RSA or PQC (%s), got %q", strings.Join(pw.PQCParameterSetNames(), ", "), o.keyType)
}

func runDeleteObj(o *options, out io.Writer) error {
	if o.objClass == "ALL" {
		return p11w.DeleteObj("ALL", "")
	}
	return p11w.DeleteObj(o.objClass, o.keyLabel)
}

func runGenerateCSR(o *options, out io.Writer) error {
	switch o.keyType {
	case "EC":
		ec := pw.EcdsaKey{}
		ec.SKI.Sha256 = o.keyLabel
		info := ec.GetCSRInfo(o.csrInfo)
		ec.Req = &info
		fmt.Fprintln(out, pw.ToJson(info))
		csr, _, err := p11w.GenCSR(ec)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "writing csr to %s\n", o.outFile)
		if err := os.WriteFile(o.outFile, csr, 0644); err != nil {
			return fmt.Errorf("unable to write CSR: %w", err)
		}
		return nil
	case "RSA":
		return fmt.Errorf("CSR generation for RSA keys is not implemented")
	}
	return fmt.Errorf("generateCSR supports keyType EC, got %q", o.keyType)
}

func runGenerateAndImport(o *options, out io.Writer) error {
	if o.keyType == "RSA" {
		rsa := pw.RsaKey{}
		if err := rsa.Generate(2048); err != nil {
			return err
		}
		return p11w.ImportRSAKey(rsa)
	}
	ec := pw.EcdsaKey{}
	if err := ec.Generate("P-256"); err != nil {
		return err
	}
	return p11w.ImportECKey(ec)
}

func runSignHMAC384(o *options, out io.Writer) error {
	p11w.ListObjects(out, labelAttr(o.keyLabel), o.maxObjects)
	obj, err := findOne(labelAttr(o.keyLabel), "key with label "+o.keyLabel)
	if err != nil {
		return err
	}
	hmac, err := p11w.SignHmacSha384(obj, []byte("someRandomString"))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "successfully tested CKM_SHA384_HMAC on key with LABEL: %s\n HMAC %x\n", o.keyLabel, hmac)
	return nil
}

func findOne(tmpl []*pkcs11.Attribute, what string) (pkcs11.ObjectHandle, error) {
	objs, _, err := p11w.FindObjects(tmpl, 1)
	if err != nil {
		return 0, err
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("%s not found on token", what)
	}
	return objs[0], nil
}

func runUnwrapDES3(o *options, out io.Writer) error {
	w, err := findOne(labelAttr(o.wrapKey), "wrapping key "+o.wrapKey)
	if err != nil {
		return err
	}
	switch o.keyType {
	case "EC":
		return p11w.UnWrapECKeyFromFile(o.keyFile, o.keyStore, o.keyStorepass, o.keyLabel, w)
	case "RSA":
		return p11w.UnWrapRSAKeyFromFile(o.keyFile, o.keyStore, o.keyStorepass, o.keyLabel, w)
	case "AES":
		wrapped, err := p11w.WrapSymKey("AES", o.key, o.keyLen, w)
		if err != nil {
			return fmt.Errorf("unable to wrap key: %w", err)
		}
		fmt.Fprintf(out, "Wrapped Key to Value: %v\n", wrapped)
		return p11w.UnwrapSymKey("AES", wrapped, w, o.keyLabel)
	}
	return fmt.Errorf("unwrapASYMWithDES3 supports keyType EC, RSA or AES, got %q", o.keyType)
}

func runWrapDES3(o *options, out io.Writer) error { return runWrap("DES3", o, out) }
func runWrapAES(o *options, out io.Writer) error  { return runWrap("AES", o, out) }

func runWrap(wrapType string, o *options, out io.Writer) error {
	w, err := findOne(labelAttr(o.wrapKey), "wrapping key "+o.wrapKey)
	if err != nil {
		return err
	}
	switch o.keyType {
	case "RSA":
		wrapped, err := p11w.WrapP11Key(wrapType, o.objClass, o.keyLabel, w, o.byCKAID, o.mechOver)
		if err != nil {
			return err
		}
		decrypted, err := p11w.DecryptP11Key(wrapType, wrapped, w, o.mechOver)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "writing key to %s\n", o.outFile)
		data := decrypted
		if o.noDec {
			fmt.Fprintln(out, "writing encrypted")
			data = wrapped
		} else {
			fmt.Fprintln(out, "writing decrypted")
		}
		if err := os.WriteFile(o.outFile, data, 0644); err != nil {
			return fmt.Errorf("unable to write key: %w", err)
		}
		return nil
	case "EC":
		return fmt.Errorf("EC key wrapping is not implemented")
	}
	return fmt.Errorf("wrapping supports keyType RSA, got %q", o.keyType)
}

func runTestAESGCM(o *options, out io.Writer) error {
	p11w.ListObjects(out, labelAttr(o.keyLabel), o.maxObjects)
	obj, err := findOne(labelAttr(o.keyLabel), "key with label "+o.keyLabel)
	if err != nil {
		return err
	}
	msg := []byte("ThisIsATestClearTextString")
	enc, iv, err := p11w.EncAESGCM(obj, msg)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "successfully encrypted  message '%s' with CKM_AES_GCM and key with LABEL: %s\n CipherText %v\n IV: %v\n", msg, o.keyLabel, enc, iv)
	dec, err := p11w.DecAESGCM(obj, enc, iv)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "successfully decrypted ciptherText '%v' with CKM_AES_GCM and key with LABEL: %s\n ClearText %s\n", enc, o.keyLabel, dec)
	return nil
}

func runGenerateSecret(o *options, out io.Writer) error {
	switch o.keyType {
	case "GENERIC_SECRET", "SHA256_HMAC", "SHA384_HMAC":
	default:
		return fmt.Errorf("generateSecret supports keyType GENERIC_SECRET, SHA256_HMAC or SHA384_HMAC, got %q", o.keyType)
	}
	symKey, err := p11w.CreateSymKey(o.keyLabel, o.keyLen, o.keyType)
	if err != nil {
		return err
	}
	hmac, err := p11w.SignHmacSha384(symKey, []byte("someRandomString"))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Successfully tested CKM_SHA384_HMAC on key with label: %s \n HMAC %x\n", o.keyLabel, hmac)
	p11w.ListObjects(out, []*pkcs11.Attribute{}, o.maxObjects)
	return nil
}

func runGenerateAES(o *options, out io.Writer) error {
	if o.keyType != "AES" {
		return fmt.Errorf("generateAES requires -keyType AES, got %q", o.keyType)
	}
	if _, err := p11w.CreateSymKey(o.keyLabel, o.keyLen, o.keyType); err != nil {
		return err
	}
	p11w.ListObjects(out, []*pkcs11.Attribute{}, o.maxObjects)
	return nil
}

func runGenerateDES(o *options, out io.Writer) error {
	if o.keyType != "DES3" {
		return fmt.Errorf("generateDES requires -keyType DES3, got %q", o.keyType)
	}
	_, err := p11w.CreateSymKey(o.keyLabel, o.keyLen, o.keyType)
	return err
}

func runTestEc(o *options, out io.Writer) error {
	message := "Some Test Message"
	ec := pw.EcdsaKey{}
	if err := ec.ImportPrivKeyFromFile("contrib/testfiles/key.pem"); err != nil {
		return err
	}
	sig, err := ec.SignMessage(message)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Signature:", sig)
	fmt.Fprintln(out, "Verified:", ec.VerifySignature(message, sig))

	id, err := hex.DecodeString("018f389d200e48536367f05b99122f355ba33572009bd2b8b521cdbbb717a5b5")
	if err != nil {
		return err
	}
	find := func(label string, class uint) (pkcs11.ObjectHandle, error) {
		return findOne([]*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
			pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
			pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		}, "EC key "+label)
	}
	priv, err := find("BCPRV1", pkcs11.CKO_PRIVATE_KEY)
	if err != nil {
		return err
	}
	sig, err = p11w.SignMessage(message, priv)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "pkcs11 Signature:", sig)
	fmt.Fprintln(out, "Verified:", ec.VerifySignature(message, sig))

	pub, err := find("BCPUB1", pkcs11.CKO_PUBLIC_KEY)
	if err != nil {
		return err
	}
	verified, err := p11w.VerifySignature(message, sig, pub)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "pkcs11 Verified:", verified)

	ec2 := pw.EcdsaKey{}
	if err := ec2.Generate("P-256"); err != nil {
		return err
	}
	secret, err := ec.DeriveSharedSecret(ec2.PubKey)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "shared secret: %x\n", secret)
	secret, err = ec2.DeriveSharedSecret(ec.PubKey)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "shared secret: %x\n", secret)
	return nil
}

func runTestRsa(o *options, out io.Writer) error {
	message := "Some Test Message"
	rsa := pw.RsaKey{}
	if err := rsa.ImportPrivKeyFromFile("contrib/testfiles/key.rsa.pem"); err != nil {
		return err
	}
	rsa.GenSKI()
	if err := p11w.ImportRSAKey(rsa); err != nil {
		return err
	}
	sig, err := rsa.SignMessage(message, 256)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "Signature:", sig)

	id, err := hex.DecodeString("0344ae0121e025d998f5923174e9e4d69b899144ac79bfdf01c065bd4d99d6cb")
	if err != nil {
		return err
	}
	obj, err := findOne([]*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "TLSPRVKEY"),
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	}, "RSA key TLSPRVKEY")
	if err != nil {
		return err
	}
	sig, err = p11w.SignMessageAdvanced([]byte(message), obj, pkcs11.NewMechanism(pkcs11.CKM_SHA256_RSA_PKCS, nil))
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "pkcs11 Signature:", sig)
	return nil
}

func runGetSKI(o *options, out io.Writer) error {
	if o.keyType == "RSA" {
		key := pw.RsaKey{}
		if err := key.ImportPrivKeyFromFile(o.keyFile); err != nil {
			return err
		}
		key.GenSKI()
		fmt.Fprintf(out, "SKI(sha256): %s\n", key.SKI.Sha256)
		return nil
	}
	key := pw.EcdsaKey{}
	if err := key.ImportPrivKeyFromFile(o.keyFile); err != nil {
		return err
	}
	key.GenSKI()
	fmt.Fprintf(out, "SKI(sha256): %s\n", key.SKI.Sha256)
	return nil
}

func runGetSkiFromCert(o *options, out io.Writer) error {
	key := pw.EcdsaKey{}
	if err := key.ImportPubKeyFromCertFile(o.keyFile); err != nil {
		return err
	}
	key.GenSKI()
	fmt.Fprintf(out, "SKI(sha256): %s\n", key.SKI.Sha256)
	return nil
}

func runGetSkiFromB64Cert(o *options, out io.Writer) error {
	key := pw.EcdsaKey{}
	if err := key.ImportPubKeyFromBase64Cert(o.keyFile); err != nil {
		return err
	}
	key.GenSKI()
	fmt.Fprintf(out, "SKI(sha256): %s\n", key.SKI.Sha256)
	return nil
}
