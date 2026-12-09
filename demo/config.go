package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidServerAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}

	oidECDSAWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidEd25519         = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidMLDSA44         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

func addASN1ImplicitString(bb *cryptobyte.Builder, tag cbasn1.Tag, b []byte) {
	bb.AddASN1(tag, func(child *cryptobyte.Builder) { child.AddBytes(b) })
}

func addASN1ExplicitTag(bb *cryptobyte.Builder, outerTag, innerTag cbasn1.Tag, cb func(*cryptobyte.Builder)) {
	bb.AddASN1(outerTag.Constructed().ContextSpecific(), func(child *cryptobyte.Builder) {
		child.AddASN1(innerTag, cb)
	})
}

type CertificateConfig struct {
	VersionOverride           *int64              `json:",omitempty"`
	Subject                   NameConfig          `json:",omitzero"`
	NotBefore, NotAfter       time.Time
	PublicKey                 []byte
	IssuerUniqueID            []byte              `json:",omitempty"`
	SubjectUniqueID           []byte              `json:",omitempty"`
	CommonExtensions          ExtensionListConfig `json:",omitzero"`
	Outer                     IssuerConfig
	Alternates                []IssuerConfig      `json:",omitempty"`
	SCTsBefore                [][]byte            `json:",omitempty"`
	SCTsAfter                 [][]byte            `json:",omitempty"`
	SCTExtensionTrailingBytes []byte              `json:",omitempty"`
	SCTListTrailingBytes      []byte              `json:",omitempty"`
}

type IssuerConfig struct {
	SerialNumber                 *big.Int
	SignatureAlgorithm           SignatureAlgorithmConfig
	TBSCertSignatureAlgorithm    *SignatureAlgorithmConfig `json:",omitempty"`
	IssuerKey                    []byte
	Issuer                       NameConfig                `json:",omitzero"`
	IssuerExtensions             ExtensionListConfig       `json:",omitzero"`
	TrailingExtensions           []ExtensionConfig         `json:",omitempty"`
	CommonExtensionCountOverride *int64                    `json:",omitempty"`
	SCTTrailingBytes             []byte                    `json:",omitempty"`
	AltInfoTrailingBytes         []byte                    `json:",omitempty"`
}

func (issuer *IssuerConfig) SignMessage(msg []byte) ([]byte, error) {
	priv, err := x509.ParsePKCS8PrivateKey(issuer.IssuerKey)
	if err != nil {
		return nil, err
	}

	var signer crypto.Signer
	var opts crypto.SignerOpts
	switch alg := x509.SignatureAlgorithm(issuer.SignatureAlgorithm); alg {
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA1:
		hash := ecdsaParamsFromAlg(alg)
		ec, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("not an EC key")
		}
		signer = ec
		opts = hash
	case x509.PureEd25519:
		// Unlike the others, ed25519.PrivateKey is not returned as a pointer.
		ed, ok := priv.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("not an Ed25519 key")
		}
		signer = ed
		opts = crypto.Hash(0)
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		params := mldsaParamsFromAlg(alg)
		ml, ok := priv.(*mldsa.PrivateKey)
		if !ok || ml.PublicKey().Parameters() != params {
			return nil, fmt.Errorf("not a %s key", params)
		}
		signer = ml
		opts = crypto.Hash(0)
	default:
		return nil, fmt.Errorf("unexpected signature algorithm %s", alg)
	}

	return crypto.SignMessage(signer, rand.Reader, msg, opts)
}

type NameConfig struct {
	Country            []string `json:",omitempty"`
	Organization       []string `json:",omitempty"`
	OrganizationalUnit []string `json:",omitempty"`
	Locality           []string `json:",omitempty"`
	Province           []string `json:",omitempty"`
	StreetAddress      []string `json:",omitempty"`
	PostalCode         []string `json:",omitempty"`
	SerialNumber       string   `json:",omitempty"`
	CommonName         string   `json:",omitempty"`
}

func (n *NameConfig) Marshal(b *cryptobyte.Builder) error {
	p := pkix.Name{
		Country:            n.Country,
		Organization:       n.Organization,
		OrganizationalUnit: n.OrganizationalUnit,
		Locality:           n.Locality,
		Province:           n.Province,
		StreetAddress:      n.StreetAddress,
		PostalCode:         n.PostalCode,
		SerialNumber:       n.SerialNumber,
		CommonName:         n.CommonName,
	}
	b.MarshalASN1(p.ToRDNSequence())
	return nil
}

type SignatureAlgorithmConfig x509.SignatureAlgorithm

func (s SignatureAlgorithmConfig) String() string {
	return x509.SignatureAlgorithm(s).String()
}

func (s SignatureAlgorithmConfig) MarshalText() ([]byte, error) {
	if s == 0 {
		return nil, fmt.Errorf("missing signature algorithm")
	}
	return []byte(s.String()), nil
}

func (s *SignatureAlgorithmConfig) UnmarshalText(text []byte) error {
	switch string(text) {
	case "MD5-RSA":
		*s = SignatureAlgorithmConfig(x509.MD5WithRSA)
	case "SHA1-RSA":
		*s = SignatureAlgorithmConfig(x509.SHA1WithRSA)
	case "SHA256-RSA":
		*s = SignatureAlgorithmConfig(x509.SHA256WithRSA)
	case "SHA384-RSA":
		*s = SignatureAlgorithmConfig(x509.SHA384WithRSA)
	case "SHA512-RSA":
		*s = SignatureAlgorithmConfig(x509.SHA512WithRSA)
	case "SHA256-RSAPSS":
		*s = SignatureAlgorithmConfig(x509.SHA256WithRSAPSS)
	case "SHA384-RSAPSS":
		*s = SignatureAlgorithmConfig(x509.SHA384WithRSAPSS)
	case "SHA512-RSAPSS":
		*s = SignatureAlgorithmConfig(x509.SHA512WithRSAPSS)
	case "DSA-SHA1":
		*s = SignatureAlgorithmConfig(x509.DSAWithSHA1)
	case "DSA-SHA256":
		*s = SignatureAlgorithmConfig(x509.DSAWithSHA256)
	case "ECDSA-SHA1":
		*s = SignatureAlgorithmConfig(x509.ECDSAWithSHA1)
	case "ECDSA-SHA256":
		*s = SignatureAlgorithmConfig(x509.ECDSAWithSHA256)
	case "ECDSA-SHA384":
		*s = SignatureAlgorithmConfig(x509.ECDSAWithSHA384)
	case "ECDSA-SHA512":
		*s = SignatureAlgorithmConfig(x509.ECDSAWithSHA512)
	case "Ed25519":
		*s = SignatureAlgorithmConfig(x509.PureEd25519)
	case "ML-DSA-44":
		*s = SignatureAlgorithmConfig(x509.MLDSA44)
	case "ML-DSA-65":
		*s = SignatureAlgorithmConfig(x509.MLDSA65)
	case "ML-DSA-87":
		*s = SignatureAlgorithmConfig(x509.MLDSA87)
	default:
		return fmt.Errorf("invalid signature algorithm: %q", text)
	}
	return nil
}

func (alg SignatureAlgorithmConfig) Marshal(b *cryptobyte.Builder) error {
	b.AddASN1(cbasn1.SEQUENCE, func(algID *cryptobyte.Builder) {
		switch x509.SignatureAlgorithm(alg) {
		case x509.ECDSAWithSHA256:
			algID.AddASN1ObjectIdentifier(oidECDSAWithSHA256)
		case x509.ECDSAWithSHA384:
			algID.AddASN1ObjectIdentifier(oidECDSAWithSHA384)
		case x509.ECDSAWithSHA1:
			algID.AddASN1ObjectIdentifier(oidECDSAWithSHA1)
		case x509.PureEd25519:
			algID.AddASN1ObjectIdentifier(oidEd25519)
		case x509.MLDSA44:
			algID.AddASN1ObjectIdentifier(oidMLDSA44)
		case x509.MLDSA65:
			algID.AddASN1ObjectIdentifier(oidMLDSA65)
		case x509.MLDSA87:
			algID.AddASN1ObjectIdentifier(oidMLDSA87)
		default:
			algID.SetError(fmt.Errorf("unknown signature algorithm %s", alg))
		}
	})
	return nil
}

type ExtensionListConfig struct {
	DNSNames              []string            `json:",omitempty"`
	KeyUsage              KeyUsageConfig      `json:",omitempty"`
	ExtKeyUsage           []ExtKeyUsageConfig `json:",omitempty"`
	IsCA                  *bool               `json:",omitempty"`
	MaxPathLen            *int64              `json:",omitempty"`
	SubjectKeyId          []byte              `json:",omitempty"`
	AuthorityKeyId        []byte              `json:",omitempty"`
	CRLDistributionPoints []string            `json:",omitempty"`
	ExtraExtensions       []ExtensionConfig   `json:",omitempty"`
}

func (e *ExtensionListConfig) NumExtensions() int {
	num := len(e.ExtraExtensions)
	if len(e.DNSNames) != 0 {
		num++
	}
	if e.KeyUsage != 0 {
		num++
	}
	if len(e.ExtKeyUsage) != 0 {
		num++
	}
	if e.IsCA != nil || e.MaxPathLen != nil {
		num++
	}
	if len(e.SubjectKeyId) != 0 {
		num++
	}
	if len(e.AuthorityKeyId) != 0 {
		num++
	}
	if len(e.CRLDistributionPoints) != 0 {
		num++
	}
	return num
}

type ExtensionConfig struct {
	ID       OIDConfig
	Critical bool `json:",omitempty"`
	Value    []byte
}

func (e *ExtensionConfig) Marshal(b *cryptobyte.Builder) error {
	b.AddASN1(cbasn1.SEQUENCE, func(ext *cryptobyte.Builder) {
		ext.AddASN1ObjectIdentifier(asn1.ObjectIdentifier(e.ID))
		if e.Critical {
			ext.AddASN1Boolean(true)
		}
		ext.AddASN1OctetString(e.Value)
	})
	return nil
}

type KeyUsageConfig x509.KeyUsage

func (k KeyUsageConfig) MarshalJSON() ([]byte, error) {
	var values []string
	ku := x509.KeyUsage(k)
	for _, entry := range []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "DigitalSignature"},
		{x509.KeyUsageContentCommitment, "ContentCommitment"},
		{x509.KeyUsageKeyEncipherment, "KeyEncipherment"},
		{x509.KeyUsageDataEncipherment, "DataEncipherment"},
		{x509.KeyUsageKeyAgreement, "KeyAgreement"},
		{x509.KeyUsageCertSign, "CertSign"},
		{x509.KeyUsageCRLSign, "CRLSign"},
		{x509.KeyUsageEncipherOnly, "EncipherOnly"},
		{x509.KeyUsageDecipherOnly, "DecipherOnly"},
	} {
		if ku&entry.bit != 0 {
			values = append(values, entry.name)
		}
	}
	return json.Marshal(values)
}

func (k *KeyUsageConfig) UnmarshalJSON(data []byte) error {
	var values []string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	var result x509.KeyUsage
	for _, value := range values {
		switch value {
		case "DigitalSignature":
			result |= x509.KeyUsageDigitalSignature
		case "ContentCommitment":
			result |= x509.KeyUsageContentCommitment
		case "KeyEncipherment":
			result |= x509.KeyUsageKeyEncipherment
		case "DataEncipherment":
			result |= x509.KeyUsageDataEncipherment
		case "KeyAgreement":
			result |= x509.KeyUsageKeyAgreement
		case "CertSign":
			result |= x509.KeyUsageCertSign
		case "CRLSign":
			result |= x509.KeyUsageCRLSign
		case "EncipherOnly":
			result |= x509.KeyUsageEncipherOnly
		case "DecipherOnly":
			result |= x509.KeyUsageDecipherOnly
		default:
			return fmt.Errorf("unknown key usage %q", value)
		}
	}
	*k = KeyUsageConfig(result)
	return nil
}

type OIDConfig asn1.ObjectIdentifier
type ExtKeyUsageConfig asn1.ObjectIdentifier

func parseObjectIdentifier(s string) (oid asn1.ObjectIdentifier, ok bool) {
	for _, part := range strings.Split(s, ".") {
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 {
			return nil, false
		}
		oid = append(oid, v)
	}
	if len(oid) < 2 || oid[0] > 2 || (oid[0] < 2 && oid[1] >= 40) {
		return nil, false
	}
	return oid, true
}

func (o OIDConfig) MarshalText() ([]byte, error) {
	return []byte(asn1.ObjectIdentifier(o).String()), nil
}

func (o *OIDConfig) UnmarshalText(text []byte) error {
	oid, ok := parseObjectIdentifier(string(text))
	if !ok {
		return fmt.Errorf("invalid OID: %q", text)
	}
	*o = OIDConfig(oid)
	return nil
}

func (e ExtKeyUsageConfig) MarshalText() ([]byte, error) {
	oid := asn1.ObjectIdentifier(e)
	if oid.Equal(oidServerAuth) {
		return []byte("ServerAuth"), nil
	}
	return []byte(oid.String()), nil
}

func (e *ExtKeyUsageConfig) UnmarshalText(text []byte) error {
	var oid asn1.ObjectIdentifier
	switch s := string(text); s {
	case "ServerAuth":
		oid = oidServerAuth
	default:
		var ok bool
		oid, ok = parseObjectIdentifier(s)
		if !ok {
			return fmt.Errorf("invalid extended key usage: %q", s)
		}
	}
	*e = ExtKeyUsageConfig(oid)
	return nil
}
