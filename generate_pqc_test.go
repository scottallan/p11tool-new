package main

import (
	"io"
	"strings"
	"testing"
)

func TestRunGenerateRejectsInvalidPQCNames(t *testing.T) {
	for _, n := range []string{"ML-KEM-256", "ml-kem-768", "ML-KEM", "ML-DSA"} {
		err := runGenerate(&options{keyType: n, keyLabel: "x"}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
			t.Errorf("%q: want error listing valid names, got %v", n, err)
		}
	}
}

func TestRunGenerateUnknownTypeMentionsPQC(t *testing.T) {
	err := runGenerate(&options{keyType: "AES"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "EC, RSA or PQC") {
		t.Fatalf("got %v", err)
	}
}
