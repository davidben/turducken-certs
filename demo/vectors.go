package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

type testCase struct {
	Description string   `json:"description"`
	Outer       string   `json:"outer"`
	Alternates  []string `json:"alternates"`
}

type testIssuer struct {
	id         string
	commonName string
	alg        x509.SignatureAlgorithm
	privDER    []byte
	keyID      []byte
}

func keyIDFromSPKI(spki []byte) []byte {
	h := sha256.Sum256(spki)
	return h[:20]
}

func (iss *testIssuer) issuerConfig(serial int64, exts ExtensionListConfig) IssuerConfig {
	return IssuerConfig{
		SerialNumber:       big.NewInt(serial),
		SignatureAlgorithm: SignatureAlgorithmConfig(iss.alg),
		IssuerKey:          iss.privDER,
		Issuer:             NameConfig{CommonName: iss.commonName},
		IssuerExtensions:   exts,
	}
}

func newTestIssuer(id, commonName string, alg x509.SignatureAlgorithm) (*testIssuer, error) {
	var signer crypto.Signer
	var err error
	switch alg {
	case x509.ECDSAWithSHA384:
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		signer, err = mldsa.GenerateKey(mldsaParamsFromAlg(alg))
	default:
		return nil, fmt.Errorf("unsupported signature algorithm %s", alg)
	}
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, err
	}
	return &testIssuer{
		id:         id,
		commonName: commonName,
		alg:        alg,
		privDER:    privDER,
		keyID:      keyIDFromSPKI(pubDER),
	}, nil
}

// syntheticCTv1SCT builds a syntactically well-formed RFC 6962 v1 SCT (version
// byte 0x00) for testing coexistence with alternate_issuer_info entries.
func syntheticCTv1SCT() []byte {
	var b cryptobyte.Builder
	b.AddUint8(0)                // v1
	b.AddBytes(make([]byte, 32)) // log_id
	b.AddUint64(1700000000000)   // timestamp
	b.AddUint16(0)               // extensions
	b.AddUint8(4)                // sha256
	b.AddUint8(3)                // ecdsa
	b.AddUint16LengthPrefixed(func(sig *cryptobyte.Builder) {
		sig.AddBytes([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01})
	})
	return b.BytesOrPanic()
}

func generateVectorsCmd(args []string) error {
	fs := flag.NewFlagSet("generate-vectors", flag.ContinueOnError)
	outDir := fs.String("out", "test-vectors", "output directory for generated test vectors")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: %s generate-vectors [-out DIR]", os.Args[0])
	}
	return generateVectors(*outDir)
}

func writePEMFile(filePath, blockType string, der []byte) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		return err
	}
	return os.WriteFile(filePath, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0644)
}

func generateVectors(outDir string) error {
	outerCA, err := newTestIssuer("outer-ca-p384", "Outer CA", x509.ECDSAWithSHA384)
	if err != nil {
		return err
	}
	altMLDSA44, err := newTestIssuer("alt-ca-mldsa44", "Alternate CA ML-DSA-44", x509.MLDSA44)
	if err != nil {
		return err
	}
	altMLDSA65, err := newTestIssuer("alt-ca-mldsa65", "Alternate CA ML-DSA-65", x509.MLDSA65)
	if err != nil {
		return err
	}
	altP384, err := newTestIssuer("alt-ca-p384", "Alternate CA P-384", x509.ECDSAWithSHA384)
	if err != nil {
		return err
	}

	subjectPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	subjectPrivDER, err := x509.MarshalPKCS8PrivateKey(subjectPriv)
	if err != nil {
		return err
	}
	subjectSPKI, err := x509.MarshalPKIXPublicKey(&subjectPriv.PublicKey)
	if err != nil {
		return err
	}
	subjectKeyID := keyIDFromSPKI(subjectSPKI)

	makeBase := func(altCAs ...*testIssuer) *CertificateConfig {
		cfg := &CertificateConfig{
			Subject:   NameConfig{CommonName: "Subject"},
			NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC),
			PublicKey: subjectSPKI,
			CommonExtensions: ExtensionListConfig{
				DNSNames:     []string{"a.example"},
				KeyUsage:     KeyUsageConfig(x509.KeyUsageDigitalSignature),
				ExtKeyUsage:  []ExtKeyUsageConfig{ExtKeyUsageConfig(oidServerAuth)},
				SubjectKeyId: subjectKeyID,
			},
			Outer: outerCA.issuerConfig(1111, ExtensionListConfig{
				AuthorityKeyId:        outerCA.keyID,
				CRLDistributionPoints: []string{"https://outer-ca.example/crl/1"},
			}),
		}
		for i, altCA := range altCAs {
			cfg.Alternates = append(cfg.Alternates, altCA.issuerConfig(int64(2222+i), ExtensionListConfig{
				AuthorityKeyId:        altCA.keyID,
				CRLDistributionPoints: []string{fmt.Sprintf("https://%s.example/crl/1", altCA.id)},
			}))
		}
		return cfg
	}

	specs := []struct {
		name        string
		description string
		invalid     bool
		altCAs      []*testIssuer
		build       func(cfg *CertificateConfig)
	}{
		// Valid cases.
		{
			name:        "basic-mldsa44",
			description: "P-384 outer certificate embedding one ML-DSA-44 alternate and a CT v1 SCT",
			altCAs:      []*testIssuer{altMLDSA44},
			build: func(cfg *CertificateConfig) {
				cfg.SCTsAfter = [][]byte{syntheticCTv1SCT()}
			},
		},
		{
			name:        "basic-p384",
			description: "P-384 outer certificate embedding one P-384 alternate",
			altCAs:      []*testIssuer{altP384},
		},
		{
			name:        "multiple-alternates",
			description: "P-384 outer certificate embedding ML-DSA-44 and ML-DSA-65 alternates",
			altCAs:      []*testIssuer{altMLDSA44, altMLDSA65},
		},
		{
			name:        "sct-list-interleaving",
			description: "Alternates surrounded by CT v1 SCTs and an unknown 1-byte SCT",
			altCAs:      []*testIssuer{altMLDSA44, altP384},
			build: func(cfg *CertificateConfig) {
				cfg.SCTsBefore = [][]byte{
					syntheticCTv1SCT(),
				}
				cfg.SCTsAfter = [][]byte{
					{0x99},
					syntheticCTv1SCT(),
				}
			},
		},
		{
			name:        "no-alternate-scts",
			description: "Outer certificate with embedded SCT extension containing only a CT v1 SCT (zero alternates)",
			build: func(cfg *CertificateConfig) {
				cfg.SCTsAfter = [][]byte{syntheticCTv1SCT()}
			},
		},
		{
			name:        "zero-common-extensions",
			description: "commonExtensionCount is 0 with non-empty outer and alternate issuer extensions",
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.CommonExtensions = ExtensionListConfig{}
			},
		},
		{
			name:        "zero-issuer-extensions",
			description: "Outer and first alternate have no issuer extensions, but second alternate does",
			altCAs:      []*testIssuer{altP384, altMLDSA44},
			build: func(cfg *CertificateConfig) {
				cfg.Outer.IssuerExtensions = ExtensionListConfig{}
				cfg.Alternates[0].IssuerExtensions = ExtensionListConfig{}
			},
		},
		{
			name:        "minimal-extensions",
			description: "Zero common extensions and zero issuer extensions on both outer and alternate",
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.CommonExtensions = ExtensionListConfig{}
				cfg.Outer.IssuerExtensions = ExtensionListConfig{}
				cfg.Alternates[0].IssuerExtensions = ExtensionListConfig{}
			},
		},
		{
			name:        "unrecognized-issuer-extensions",
			description: "Unrecognized non-critical extensions in outer and alternate issuer extensions",
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Outer.IssuerExtensions.ExtraExtensions = []ExtensionConfig{
					{ID: OIDConfig{2, 999, 1}, Value: []byte{0x05, 0x00}},
				}
				cfg.Alternates[0].IssuerExtensions.ExtraExtensions = []ExtensionConfig{
					{ID: OIDConfig{2, 999, 2}, Value: []byte{0x05, 0x00}},
				}
			},
		},
		{
			name:        "alternate-with-embedded-scts",
			description: "Alternate certificate carries id-ce-embeddedSCT-CTv1 in its issuer extensions",
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				var sctList cryptobyte.Builder
				sctList.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes(syntheticCTv1SCT())
						})
					})
				})
				cfg.Alternates[0].IssuerExtensions.ExtraExtensions = []ExtensionConfig{
					{ID: OIDConfig(oidEmbeddedSCTV1), Value: sctList.BytesOrPanic()},
				}
			},
		},

		// Invalid cases (no alternate certificates should be extracted).
		{
			name:        "invalid-outer-version-v2",
			description: "Outer certificate version is v2 instead of v3",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.VersionOverride = new(int64(1))
			},
		},
		{
			name:        "invalid-outer-sigalg-mismatch",
			description: "Outer Certificate.signatureAlgorithm does not match TBSCertificate.signature",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Outer.TBSCertSignatureAlgorithm = new(SignatureAlgorithmConfig(x509.ECDSAWithSHA256))
			},
		},
		{
			name:        "invalid-outer-issuer-unique-id",
			description: "Outer certificate contains an issuerUniqueID field",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.IssuerUniqueID = []byte{0x01, 0x02}
			},
		},
		{
			name:        "invalid-outer-subject-unique-id",
			description: "Outer certificate contains a subjectUniqueID field",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.SubjectUniqueID = []byte{0x03, 0x04}
			},
		},
		{
			name:        "invalid-sct-not-last",
			description: "Another extension follows id-ce-embeddedSCT-CTv1 in the outer certificate",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Outer.TrailingExtensions = []ExtensionConfig{
					{ID: OIDConfig{2, 999, 1}, Value: []byte{0x05, 0x00}},
				}
			},
		},
		{
			name:        "invalid-duplicate-sct-extension",
			description: "Outer certificate has a second id-ce-embeddedSCT-CTv1 extension before the final one",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Outer.IssuerExtensions.ExtraExtensions = []ExtensionConfig{
					{ID: OIDConfig(oidEmbeddedSCTV1), Value: []byte{0x04, 0x00}},
				}
			},
		},
		{
			name:        "invalid-sct-extension-trailing-bytes",
			description: "Trailing bytes after the inner OCTET STRING in id-ce-embeddedSCT-CTv1",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.SCTExtensionTrailingBytes = []byte{0x00}
			},
		},
		{
			name:        "invalid-sct-list-trailing-bytes",
			description: "Trailing bytes after SignedCertificateTimestampList inside the inner OCTET STRING",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.SCTListTrailingBytes = []byte{0x00}
			},
		},
		{
			name:        "invalid-sct-empty-entry",
			description: "Zero-length SerializedSCT entry in SignedCertificateTimestampList",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.SCTsBefore = [][]byte{{}}
			},
		},
		{
			name:        "invalid-sct-trailing-bytes",
			description: "Trailing bytes after TransItem contents in an alternate_issuer_info SCT",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Alternates[0].SCTTrailingBytes = []byte{0x00}
			},
		},
		{
			name:        "invalid-altinfo-empty",
			description: "Zero-length contents in an alternate_issuer_info TransItem",
			invalid:     true,
			build: func(cfg *CertificateConfig) {
				cfg.SCTsBefore = [][]byte{{0x3e, 0xa8, 0x00, 0x00}}
			},
		},
		{
			name:        "invalid-altinfo-malformed-der",
			description: "Truncated DER in an alternate_issuer_info TransItem",
			invalid:     true,
			build: func(cfg *CertificateConfig) {
				cfg.SCTsBefore = [][]byte{{0x3e, 0xa8, 0x00, 0x02, 0x30, 0x01}}
			},
		},
		{
			name:        "invalid-altinfo-trailing-bytes",
			description: "Trailing bytes after the AlternateIssuerInfo SEQUENCE",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Alternates[0].AltInfoTrailingBytes = []byte{0x00}
			},
		},
		{
			name:        "invalid-common-ext-count-negative",
			description: "Negative commonExtensionCount (-1) in AlternateIssuerInfo",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Alternates[0].CommonExtensionCountOverride = new(int64(-1))
			},
		},
		{
			name:        "invalid-common-ext-count-includes-sct",
			description: "commonExtensionCount equals the total number of outer extensions (off-by-one)",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				totalExts := int64(cfg.CommonExtensions.NumExtensions() + cfg.Outer.IssuerExtensions.NumExtensions() + 1)
				cfg.Alternates[0].CommonExtensionCountOverride = new(totalExts)
			},
		},
		{
			name:        "invalid-common-ext-count-too-large",
			description: "commonExtensionCount exceeds the number of outer extensions",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Alternates[0].CommonExtensionCountOverride = new(int64(100))
			},
		},
		{
			name:        "forbidden-outer-san",
			description: "subjectAltName removed from outer certificate as an issuer-specific extension",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.CommonExtensions.DNSNames = nil
				cfg.Outer.IssuerExtensions.DNSNames = []string{"outer.example"}
			},
		},
		{
			name:        "forbidden-alt-san",
			description: "subjectAltName added by AlternateIssuerInfo as an issuer-specific extension",
			invalid:     true,
			altCAs:      []*testIssuer{altP384},
			build: func(cfg *CertificateConfig) {
				cfg.Alternates[0].IssuerExtensions.DNSNames = []string{"alt.example"}
			},
		},
	}

	for _, sub := range []string{"keys", "cases"} {
		if err := os.RemoveAll(filepath.Join(outDir, sub)); err != nil {
			return err
		}
	}

	for _, key := range []struct {
		name string
		der  []byte
	}{
		{"subject-p384.pem", subjectPrivDER},
		{outerCA.id + ".pem", outerCA.privDER},
		{altMLDSA44.id + ".pem", altMLDSA44.privDER},
		{altMLDSA65.id + ".pem", altMLDSA65.privDER},
		{altP384.id + ".pem", altP384.privDER},
	} {
		if err := writePEMFile(filepath.Join(outDir, "keys", key.name), "PRIVATE KEY", key.der); err != nil {
			return err
		}
	}

	cases := make([]testCase, 0, len(specs))
	var validCases, invalidCases []testCase
	for _, sp := range specs {
		cfg := makeBase(sp.altCAs...)
		if sp.build != nil {
			sp.build(cfg)
		}
		gen, err := CreateCertificates(cfg)
		if err != nil {
			return fmt.Errorf("generate %s: %w", sp.name, err)
		}

		configRel := path.Join("cases", sp.name, "config.json")
		configJSON, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal config %s: %w", sp.name, err)
		}
		configJSON = append(configJSON, '\n')
		configPath := filepath.Join(outDir, filepath.FromSlash(configRel))
		if err := os.MkdirAll(filepath.Dir(configPath), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(configPath, configJSON, 0644); err != nil {
			return err
		}

		outerRel := path.Join("cases", sp.name, "outer.pem")
		if err := writePEMFile(filepath.Join(outDir, filepath.FromSlash(outerRel)), "CERTIFICATE", gen.Outer); err != nil {
			return err
		}

		vc := testCase{
			Description: sp.description,
			Outer:       outerRel,
			Alternates:  []string{},
		}
		if !sp.invalid {
			for i, altDER := range gen.Alternates {
				altRel := path.Join("cases", sp.name, fmt.Sprintf("alt-%d.pem", i))
				if err := writePEMFile(filepath.Join(outDir, filepath.FromSlash(altRel)), "CERTIFICATE", altDER); err != nil {
					return err
				}
				vc.Alternates = append(vc.Alternates, altRel)
			}
			validCases = append(validCases, vc)
		} else {
			invalidCases = append(invalidCases, vc)
		}
		cases = append(cases, vc)
	}

	manifestJSON, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		return err
	}
	manifestJSON = append(manifestJSON, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "test-vectors.json"), manifestJSON, 0644); err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(outDir, "README.md"), []byte(formatVectorsREADME(validCases, invalidCases)), 0644); err != nil {
		return err
	}
	return nil
}

func formatVectorsREADME(validCases, invalidCases []testCase) string {
	var b strings.Builder
	b.WriteString("<!-- Generated by `go run ./demo generate-vectors`. Do not edit by hand. -->\n\n")
	b.WriteString("# Test Vectors\n\n")
	b.WriteString("- [`test-vectors.json`](test-vectors.json): machine-readable list of test cases (`outer` certificate and expected extracted `alternates`).\n")
	b.WriteString("- `cases/`: per-case generator config (`config.json`), outer certificate (`outer.pem`), and expected extracted alternate certificates (`alt-*.pem`).\n")
	b.WriteString("- `keys/`: test-only PKCS#8 private keys used during generation.\n\n")
	b.WriteString("Regenerate with `go run ./demo generate-vectors`.\n\n")
	b.WriteString("## Valid Cases\n\n")
	for _, tc := range validCases {
		dir := path.Dir(tc.Outer)
		fmt.Fprintf(&b, "- [`%s`](%s/): %s\n", path.Base(dir), dir, tc.Description)
	}
	b.WriteString("\n## Invalid Cases\n\n")
	for _, tc := range invalidCases {
		dir := path.Dir(tc.Outer)
		fmt.Fprintf(&b, "- [`%s`](%s/): %s\n", path.Base(dir), dir, tc.Description)
	}
	return b.String()
}
