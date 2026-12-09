package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/bits"
	"os"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const alternateIssuerInfoSCTVersion = 0x3ea8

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

	cert, err := CreateOuterCertificate(&config)
	if err != nil {
		return err
	}

	return pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: cert})
}

func CreateOuterCertificate(config *CertificateConfig) ([]byte, error) {
	outerBinding, err := marshalOuterCertificateBinding(config)
	if err != nil {
		return nil, err
	}
	outerBindingExt := ExtensionConfig{
		ID:    OIDConfig(oidOuterCertificateBinding),
		Value: outerBinding,
	}

	// Collect alternates and SCTs.
	if len(config.Alternates) == 0 {
		return nil, fmt.Errorf("no alternates specified")
	}
	scts := make([][]byte, 0, len(config.Alternates)+len(config.SCTs))
	for _, alt := range config.Alternates {
		altTBS, err := marshalTBSCertificate(config, &alt, &outerBindingExt)
		if err != nil {
			return nil, err
		}
		altSig, err := alt.SignMessage(altTBS)
		if err != nil {
			return nil, err
		}
		sct, err := marshalAlternateIssuerInfoSCT(config, &alt, altSig)
		if err != nil {
			return nil, err
		}
		scts = append(scts, sct)
	}
	scts = append(scts, config.SCTs...)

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
	})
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
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(cert *cryptobyte.Builder) {
		cert.AddBytes(outerTBS)
		cert.AddValue(config.Outer.SignatureAlgorithm)
		cert.AddASN1BitString(outerSig)
	})
	return b.Bytes()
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
		tbs.AddASN1(tagVersion, func(vers *cryptobyte.Builder) {
			vers.AddASN1Uint64(2) // v3
		})
		tbs.AddASN1BigInt(issuer.SerialNumber)
		tbs.AddValue(issuer.SignatureAlgorithm)
		tbs.AddValue(&issuer.Issuer)
		tbs.AddASN1(cbasn1.SEQUENCE, func(val *cryptobyte.Builder) {
			addX509Time(val, config.NotBefore)
			addX509Time(val, config.NotAfter)
		})
		tbs.AddValue(&config.Subject)
		tbs.AddBytes(config.PublicKey)
		addASN1ExplicitTag(tbs, 3, cbasn1.SEQUENCE, func(exts *cryptobyte.Builder) {
			addExtensions(exts, &config.CommonExtensions)
			addExtensions(exts, &issuer.IssuerExtensions)
			exts.AddValue(finalExt)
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
			alt.AddASN1Uint64(uint64(config.CommonExtensions.NumExtensions()))
			alt.AddASN1(cbasn1.SEQUENCE, func(exts *cryptobyte.Builder) {
				addExtensions(exts, &issuer.IssuerExtensions)
			})
			alt.AddASN1BitString(sig)
		})
	})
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
