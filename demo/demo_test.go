package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func readPEMFile(filePath, expectedType string) ([]byte, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != expectedType || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s: expected single %s PEM block", filePath, expectedType)
	}
	return block.Bytes, nil
}

func verifyVectors(t *testing.T, dir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "test-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []testCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("parse test-vectors.json: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.Outer, func(t *testing.T) {
			// Verify the exported config.json round-trips cleanly through the generator.
			cfgPath := filepath.Join(dir, filepath.Dir(filepath.FromSlash(tc.Outer)), "config.json")
			cfgData, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var cfg CertificateConfig
			if err := json.Unmarshal(cfgData, &cfg); err != nil {
				t.Fatalf("unmarshal %s: %v", cfgPath, err)
			}
			if _, err := CreateCertificates(&cfg); err != nil {
				t.Fatalf("CreateCertificates(%s): %v", cfgPath, err)
			}

			outerDER, err := readPEMFile(filepath.Join(dir, filepath.FromSlash(tc.Outer)), "CERTIFICATE")
			if err != nil {
				t.Fatal(err)
			}
			outer, err := x509.ParseCertificate(outerDER)
			if len(tc.Alternates) == 0 {
				if err != nil {
					return
				}
				certs, err := extractAlternateCertificates(outer)
				if err == nil && len(certs) != 0 {
					t.Errorf("extracted %d alternates, want 0", len(certs))
				}
				return
			}
			if err != nil {
				t.Fatalf("parse outer cert: %v", err)
			}
			certs, err := extractAlternateCertificates(outer)
			if err != nil {
				t.Fatalf("extract alternates: %v", err)
			}
			if len(certs) != len(tc.Alternates) {
				t.Fatalf("extracted %d alternates, want %d", len(certs), len(tc.Alternates))
			}
			for i, altPath := range tc.Alternates {
				wantDER, err := readPEMFile(filepath.Join(dir, filepath.FromSlash(altPath)), "CERTIFICATE")
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(certs[i].Raw, wantDER) {
					t.Errorf("alt %d DER does not match %s", i, altPath)
				}
			}
		})
	}
}

func TestGenerateAndVerifyVectors(t *testing.T) {
	dir := t.TempDir()
	if err := generateVectors(dir); err != nil {
		t.Fatalf("generateVectors: %v", err)
	}
	verifyVectors(t, dir)
}
