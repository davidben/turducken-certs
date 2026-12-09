package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// GeneratedCertificates holds the DER-encoded outer certificate and alternate
// certificates.
type GeneratedCertificates struct {
	Outer      []byte
	Alternates [][]byte
}

func generate(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s generate CONFIG", os.Args[0])
	}

	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}

	var config CertificateConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}

	certs, err := CreateCertificates(&config)
	if err != nil {
		return err
	}

	return pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: certs.Outer})
}

func marshalCertificate(tbs []byte, sigAlg SignatureAlgorithmConfig, sig []byte) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(cert *cryptobyte.Builder) {
		cert.AddBytes(tbs)
		cert.AddValue(sigAlg)
		cert.AddASN1BitString(sig)
	})
	return b.Bytes()
}

func CreateCertificates(config *CertificateConfig) (*GeneratedCertificates, error) {
	if len(config.SCTsBefore) == 0 && len(config.Alternates) == 0 && len(config.SCTsAfter) == 0 {
		return nil, errors.New("no alternates or SCTs specified")
	}

	outerBinding, err := marshalOuterCertificateBinding(config)
	if err != nil {
		return nil, err
	}
	outerBindingExt := ExtensionConfig{
		ID:    OIDConfig(oidOuterCertificateBinding),
		Value: outerBinding,
	}

	// Collect SCTs and sign each alternate certificate.
	altCerts := make([][]byte, len(config.Alternates))
	scts := make([][]byte, 0, len(config.SCTsBefore)+len(config.Alternates)+len(config.SCTsAfter))
	scts = append(scts, config.SCTsBefore...)
	for i := range config.Alternates {
		alt := &config.Alternates[i]
		altTBS, err := marshalTBSCertificate(config, alt, &outerBindingExt)
		if err != nil {
			return nil, err
		}
		altSig, err := alt.SignMessage(altTBS)
		if err != nil {
			return nil, err
		}
		altCert, err := marshalCertificate(altTBS, alt.SignatureAlgorithm, altSig)
		if err != nil {
			return nil, err
		}
		sct, err := marshalAlternateIssuerInfoSCT(config, alt, altSig)
		if err != nil {
			return nil, err
		}
		altCerts[i] = altCert
		scts = append(scts, sct)
	}
	scts = append(scts, config.SCTsAfter...)

	// Assemble into an SCT extension.
	sctList := cryptobyte.NewBuilder(nil)
	sctList.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, sct := range scts {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(sct)
				})
			}
		})
		b.AddBytes(config.SCTListTrailingBytes)
	})
	sctList.AddBytes(config.SCTExtensionTrailingBytes)
	sctListBytes, err := sctList.Bytes()
	if err != nil {
		return nil, err
	}
	sctListExt := ExtensionConfig{
		ID:    OIDConfig(oidEmbeddedSCTV1),
		Value: sctListBytes,
	}

	// Make the outer certificate.
	outerTBS, err := marshalTBSCertificate(config, &config.Outer, &sctListExt)
	if err != nil {
		return nil, err
	}
	outerSig, err := config.Outer.SignMessage(outerTBS)
	if err != nil {
		return nil, err
	}
	outerDER, err := marshalCertificate(outerTBS, config.Outer.SignatureAlgorithm, outerSig)
	if err != nil {
		return nil, err
	}
	return &GeneratedCertificates{
		Outer:      outerDER,
		Alternates: altCerts,
	}, nil
}

func addX509Time(b *cryptobyte.Builder, t time.Time) {
	t = t.UTC()
	if y := t.Year(); 1950 <= y && y <= 2049 {
		b.AddASN1UTCTime(t)
	} else {
		b.AddASN1GeneralizedTime(t)
	}
}

func marshalTBSCertificate(config *CertificateConfig, issuer *IssuerConfig, finalExt *ExtensionConfig) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(tbs *cryptobyte.Builder) {
		version := int64(2) // v3
		if config.VersionOverride != nil {
			version = *config.VersionOverride
		}
		if version != 0 {
			tbs.AddASN1(tagVersion, func(vers *cryptobyte.Builder) {
				vers.AddASN1Int64(version)
			})
		}
		tbs.AddASN1BigInt(issuer.SerialNumber)
		tbsSigAlg := issuer.SignatureAlgorithm
		if issuer.TBSCertSignatureAlgorithm != nil {
			tbsSigAlg = *issuer.TBSCertSignatureAlgorithm
		}
		tbs.AddValue(tbsSigAlg)
		tbs.AddValue(&issuer.Issuer)
		tbs.AddASN1(cbasn1.SEQUENCE, func(val *cryptobyte.Builder) {
			addX509Time(val, config.NotBefore)
			addX509Time(val, config.NotAfter)
		})
		tbs.AddValue(&config.Subject)
		tbs.AddBytes(config.PublicKey)
		if len(config.IssuerUniqueID) > 0 {
			tbs.AddASN1(cbasn1.Tag(1).ContextSpecific(), func(uid *cryptobyte.Builder) {
				uid.AddUint8(0) // 0 unused bits
				uid.AddBytes(config.IssuerUniqueID)
			})
		}
		if len(config.SubjectUniqueID) > 0 {
			tbs.AddASN1(cbasn1.Tag(2).ContextSpecific(), func(uid *cryptobyte.Builder) {
				uid.AddUint8(0) // 0 unused bits
				uid.AddBytes(config.SubjectUniqueID)
			})
		}
		addASN1ExplicitTag(tbs, 3, cbasn1.SEQUENCE, func(exts *cryptobyte.Builder) {
			addExtensions(exts, &config.CommonExtensions)
			addExtensions(exts, &issuer.IssuerExtensions)
			exts.AddValue(finalExt)
			for i := range issuer.TrailingExtensions {
				exts.AddValue(&issuer.TrailingExtensions[i])
			}
		})
	})
	return b.Bytes()
}

func marshalOuterCertificateBinding(config *CertificateConfig) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(bind *cryptobyte.Builder) {
		bind.AddASN1BigInt(config.Outer.SerialNumber)
		bind.AddValue(config.Outer.SignatureAlgorithm)
		bind.AddValue(&config.Outer.Issuer)
		bind.AddASN1Uint64(uint64(config.CommonExtensions.NumExtensions()))
		bind.AddASN1(cbasn1.SEQUENCE, func(exts *cryptobyte.Builder) {
			addExtensions(exts, &config.Outer.IssuerExtensions)
		})
	})
	return b.Bytes()
}

func marshalAlternateIssuerInfoSCT(config *CertificateConfig, issuer *IssuerConfig, sig []byte) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	b.AddUint16(alternateIssuerInfoSCTVersion)
	b.AddUint16LengthPrefixed(func(child *cryptobyte.Builder) {
		child.AddASN1(cbasn1.SEQUENCE, func(alt *cryptobyte.Builder) {
			alt.AddASN1BigInt(issuer.SerialNumber)
			alt.AddValue(issuer.SignatureAlgorithm)
			alt.AddValue(&issuer.Issuer)
			if issuer.CommonExtensionCountOverride != nil {
				alt.AddASN1Int64(*issuer.CommonExtensionCountOverride)
			} else {
				alt.AddASN1Uint64(uint64(config.CommonExtensions.NumExtensions()))
			}
			alt.AddASN1(cbasn1.SEQUENCE, func(exts *cryptobyte.Builder) {
				addExtensions(exts, &issuer.IssuerExtensions)
			})
			alt.AddASN1BitString(sig)
		})
		child.AddBytes(issuer.AltInfoTrailingBytes)
	})
	b.AddBytes(issuer.SCTTrailingBytes)
	return b.Bytes()
}

func mldsaParamsFromAlg(alg x509.SignatureAlgorithm) mldsa.Parameters {
	switch alg {
	case x509.MLDSA44:
		return mldsa.MLDSA44()
	case x509.MLDSA65:
		return mldsa.MLDSA65()
	case x509.MLDSA87:
		return mldsa.MLDSA87()
	}
	panic("unknown signature algorithm")
}

func ecdsaParamsFromAlg(alg x509.SignatureAlgorithm) crypto.Hash {
	switch alg {
	case x509.ECDSAWithSHA256:
		return crypto.SHA256
	case x509.ECDSAWithSHA384:
		return crypto.SHA384
	case x509.ECDSAWithSHA1:
		return crypto.SHA1
	}
	panic("unknown signature algorithm")
}

func addExtensions(b *cryptobyte.Builder, e *ExtensionListConfig) {
	if e.KeyUsage != 0 {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidKeyUsage)
			ext.AddASN1Boolean(true) // critical
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				var b [2]byte
				// DER orders the bits from most to least significant.
				b[0] = bits.Reverse8(byte(e.KeyUsage))
				b[1] = bits.Reverse8(byte(e.KeyUsage >> 8))
				// If the final byte is all zeros, skip it.
				var ku asn1.BitString
				if b[1] == 0 {
					ku.Bytes = b[:1]
				} else {
					ku.Bytes = b[:]
				}
				ku.BitLength = bits.Len16(uint16(e.KeyUsage))
				der, err := asn1.Marshal(ku)
				if err != nil {
					extVal.SetError(err)
				} else {
					extVal.AddBytes(der)
				}
			})
		})
	}

	if len(e.ExtKeyUsage) != 0 {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidExtendedKeyUsage)
			ext.AddASN1Boolean(true) // critical
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				extVal.AddASN1(cbasn1.SEQUENCE, func(ekus *cryptobyte.Builder) {
					for _, eku := range e.ExtKeyUsage {
						ekus.AddASN1ObjectIdentifier(asn1.ObjectIdentifier(eku))
					}
				})
			})
		})
	}

	if len(e.DNSNames) != 0 {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidSubjectAltName)
			ext.AddASN1Boolean(true) // critical, needed if the subject is empty
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				extVal.AddASN1(cbasn1.SEQUENCE, func(names *cryptobyte.Builder) {
					for _, dns := range e.DNSNames {
						addASN1ImplicitString(names, cbasn1.Tag(2).ContextSpecific(), []byte(dns))
					}
				})
			})
		})
	}

	if e.IsCA != nil || e.MaxPathLen != nil {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidBasicConstraints)
			ext.AddASN1Boolean(true)
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				extVal.AddASN1(cbasn1.SEQUENCE, func(bc *cryptobyte.Builder) {
					if e.IsCA != nil && *e.IsCA {
						bc.AddASN1Boolean(true)
					}
					if e.MaxPathLen != nil {
						bc.AddASN1Int64(int64(*e.MaxPathLen))
					}
				})
			})
		})
	}

	if len(e.SubjectKeyId) != 0 {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidSubjectKeyId)
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				extVal.AddASN1OctetString(e.SubjectKeyId)
			})
		})
	}

	if len(e.AuthorityKeyId) != 0 {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidAuthorityKeyId)
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				extVal.AddASN1(cbasn1.SEQUENCE, func(akid *cryptobyte.Builder) {
					addASN1ImplicitString(akid, cbasn1.Tag(0).ContextSpecific(), e.AuthorityKeyId)
				})
			})
		})
	}

	if len(e.CRLDistributionPoints) != 0 {
		b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
			ext.AddASN1ObjectIdentifier(oidCRLDistributionPoints)
			ext.AddASN1(cbasn1.OCTET_STRING, func(extVal *cryptobyte.Builder) {
				extVal.AddASN1(cbasn1.SEQUENCE, func(points *cryptobyte.Builder) {
					for _, url := range e.CRLDistributionPoints {
						points.AddASN1(cbasn1.SEQUENCE, func(point *cryptobyte.Builder) {
							point.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(dp *cryptobyte.Builder) {
								dp.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(fullName *cryptobyte.Builder) {
									addASN1ImplicitString(fullName, cbasn1.Tag(6).ContextSpecific(), []byte(url))
								})
							})
						})
					}
				})
			})
		})
	}

	for _, ext := range e.ExtraExtensions {
		b.AddValue(&ext)
	}
}
