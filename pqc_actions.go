package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/miekg/pkcs11"
	pw "github.com/scottallan/p11tool-new/pkcs11wrapper"
)

// Empty messages are rejected: the behaviour is fixed here rather than left to the token.
var errEmptyMessage = errors.New("message is empty; refusing to sign or verify an empty message")

type pqcInput struct{ message, sig, ct []byte }

func (o *options) input() *pqcInput {
	if o.in == nil {
		o.in = &pqcInput{}
	}
	return o.in
}

func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

func readNonEmpty(flagName, path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read -%s %q: %w", flagName, path, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("-%s %q is empty", flagName, path)
	}
	return b, nil
}

func prepareMessage(o *options) error {
	switch {
	case o.inFile != "" && o.data != "":
		return usagef("-inFile and -data are mutually exclusive")
	case o.inFile == "" && o.data == "":
		return usagef("one of -inFile or -data is required")
	case o.data != "":
		o.input().message = []byte(o.data)
		return nil
	}
	b, err := os.ReadFile(o.inFile)
	if err != nil {
		return fmt.Errorf("cannot read -inFile %q: %w", o.inFile, err)
	}
	if len(b) == 0 {
		return fmt.Errorf("-inFile %q: %w", o.inFile, errEmptyMessage)
	}
	o.input().message = b
	return nil
}

func prepareSignMLDSA(o *options) error { return prepareMessage(o) }

func prepareVerifyMLDSA(o *options) error {
	if err := prepareMessage(o); err != nil {
		return err
	}
	if o.sigFile == "" {
		return usagef("-sigFile is required")
	}
	sig, err := readNonEmpty("sigFile", o.sigFile)
	if err != nil {
		return err
	}
	o.input().sig = sig
	return nil
}

func prepareEncapsMLKEM(o *options) error {
	if o.secretFile == "" {
		return usagef("-secretFile is required")
	}
	if samePath(o.secretFile, o.outFile) {
		return usagef("-secretFile and -outFile must be different paths (%q)", o.outFile)
	}
	return nil
}

func prepareDecapsMLKEM(o *options) error {
	if o.ctFile == "" {
		return usagef("-ctFile is required")
	}
	if o.secretFile == "" {
		return usagef("-secretFile is required")
	}
	ct, err := readNonEmpty("ctFile", o.ctFile)
	if err != nil {
		return err
	}
	o.input().ct = ct
	return nil
}

func samePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 == nil && err2 == nil && aa == bb {
		return true
	}
	ia, err1 := os.Stat(a)
	ib, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(ia, ib)
}

// writeSecretFile writes key material with mode 0600, tightening an existing file's mode too.
func writeSecretFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func findPQC(o *options, class uint, fam pw.PQCFamily, what string) (pkcs11.ObjectHandle, error) {
	h, notFound, err := p11w.FindPQCKey(class, fam, o.keyLabel, o.byCKAID)
	if err != nil {
		return 0, err
	}
	if notFound {
		return 0, fmt.Errorf("%s with %s %q not found on token", what, idKind(o.byCKAID), o.keyLabel)
	}
	return h, nil
}

func idKind(byCKAID bool) string {
	if byCKAID {
		return "CKA_ID"
	}
	return "label"
}

func runSignMLDSA(o *options, out io.Writer) error {
	key, err := findPQC(o, pkcs11.CKO_PRIVATE_KEY, pw.PQCFamilyMLDSA, "ML-DSA private key")
	if err != nil {
		return err
	}
	sig, err := p11w.SignMLDSA(key, o.in.message)
	if err != nil {
		return err
	}
	if err := os.WriteFile(o.outFile, sig, 0o644); err != nil {
		return fmt.Errorf("unable to write signature: %w", err)
	}
	fmt.Fprintf(out, "wrote %d-byte ML-DSA signature to %s\n", len(sig), o.outFile)
	return nil
}

func runVerifyMLDSA(o *options, out io.Writer) error {
	key, err := findPQC(o, pkcs11.CKO_PUBLIC_KEY, pw.PQCFamilyMLDSA, "ML-DSA public key")
	if err != nil {
		return err
	}
	if err := p11w.VerifyMLDSA(key, o.in.message, o.in.sig); err != nil {
		return err
	}
	fmt.Fprintf(out, "ML-DSA signature VERIFIED with key %q\n", o.keyLabel)
	return nil
}

func runEncapsMLKEM(o *options, out io.Writer) error {
	key, err := findPQC(o, pkcs11.CKO_PUBLIC_KEY, pw.PQCFamilyMLKEM, "ML-KEM public key")
	if err != nil {
		return err
	}
	ct, secret, err := p11w.EncapsulateMLKEM(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(o.outFile, ct, 0o644); err != nil {
		return fmt.Errorf("unable to write ciphertext: %w", err)
	}
	if err := writeSecretFile(o.secretFile, secret); err != nil {
		return fmt.Errorf("unable to write shared secret: %w", err)
	}
	fmt.Fprintf(out, "wrote %d-byte ML-KEM ciphertext to %s and shared secret to %s\n", len(ct), o.outFile, o.secretFile)
	return nil
}

func runDecapsMLKEM(o *options, out io.Writer) error {
	key, err := findPQC(o, pkcs11.CKO_PRIVATE_KEY, pw.PQCFamilyMLKEM, "ML-KEM private key")
	if err != nil {
		return err
	}
	secret, err := p11w.DecapsulateMLKEM(key, o.in.ct)
	if err != nil {
		return err
	}
	if err := writeSecretFile(o.secretFile, secret); err != nil {
		return fmt.Errorf("unable to write shared secret: %w", err)
	}
	fmt.Fprintf(out, "wrote shared secret to %s\n", o.secretFile)
	return nil
}
