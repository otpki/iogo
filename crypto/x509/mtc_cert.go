package x509

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"

	iogoCrypto "github.com/otpki/iogo/crypto"
)

// CreateMTCCertificate creates a certificate containing a supplied proof without
// signing its TBSCertificate. Use MTCLogEntry first to append the issuance entry.
// hashAlgorithm is the tree hash, nil selects SHA-256.
func CreateMTCCertificate(template, parent *Certificate, pub any, logNumber uint16, index uint64, proof *MTCProof, hashAlgorithm iogoCrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	c, err := mtcTemplate(template, parent, pub, logNumber, index)
	if err != nil {
		return nil, err
	}
	if proof == nil || index < proof.Start || index >= proof.End {
		return nil, fmt.Errorf("x509: invalid MTC proof")
	}
	sig, err := MarshalMTCProof(proof, hashAlgorithm)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(certificate{
		TBSCertificate:     c,
		SignatureAlgorithm: c.SignatureAlgorithm,
		SignatureValue:     asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
}

func mtcTemplate(template, parent *Certificate, pub any, logNumber uint16, index uint64) (tbsCertificate, error) {
	if template == nil || parent == nil || logNumber == 0 || index >= mtcLimit {
		return tbsCertificate{}, fmt.Errorf("x509: invalid MTC template")
	}
	issuer, err := subjectBytes(parent)
	if err != nil {
		return tbsCertificate{}, err
	}
	if _, err := mtcNameID(issuer); err != nil {
		return tbsCertificate{}, err
	}
	subject, err := subjectBytes(template)
	if err != nil {
		return tbsCertificate{}, err
	}
	if template.BasicConstraintsValid && (template.MaxPathLen < -1 || !template.IsCA && (template.MaxPathLenZero || template.MaxPathLen > 0)) {
		return tbsCertificate{}, errMTC
	}
	key, alg, err := marshalPublicKey(pub)
	if err != nil {
		return tbsCertificate{}, err
	}
	aki := template.AuthorityKeyId
	if !bytes.Equal(issuer, subject) && len(parent.SubjectKeyId) > 0 {
		aki = parent.SubjectKeyId
	}
	skid := template.SubjectKeyId
	if len(skid) == 0 && template.IsCA {
		h := sha256.Sum256(key)
		skid = h[:20]
	}
	exts, err := buildCertExtensions(template, bytes.Equal(subject, emptyASN1Subject), aki, skid)
	if err != nil {
		return tbsCertificate{}, err
	}
	return tbsCertificate{
		Version:            2,                                                     // X.509 v3 is encoded as INTEGER 2 according to rfc 5280 section 4.1.2.1
		SerialNumber:       new(big.Int).SetUint64(uint64(logNumber)<<48 | index), // draft-ietf-plants-merkle-tree-certs-08 section 6.2
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: OIDMTCProof},
		Issuer:             asn1.RawValue{FullBytes: issuer},
		Validity:           validity{template.NotBefore.UTC(), template.NotAfter.UTC()},
		Subject:            asn1.RawValue{FullBytes: subject},
		PublicKey:          publicKeyInfo{Algorithm: alg, PublicKey: asn1.BitString{Bytes: key, BitLength: len(key) * 8}},
		Extensions:         exts,
	}, nil
}

func parseMTCCertificate(cert *Certificate) (certificate, error) {
	if cert == nil {
		return certificate{}, errMTC
	}
	var wire certificate
	rest, err := asn1.Unmarshal(cert.Raw, &wire)
	if err != nil || len(rest) != 0 ||
		!wire.SignatureAlgorithm.Algorithm.Equal(OIDMTCProof) ||
		len(wire.SignatureAlgorithm.Parameters.FullBytes) != 0 ||
		!wire.TBSCertificate.SignatureAlgorithm.Algorithm.Equal(OIDMTCProof) ||
		len(wire.TBSCertificate.SignatureAlgorithm.Parameters.FullBytes) != 0 ||
		wire.SignatureValue.BitLength%8 != 0 {
		return certificate{}, errMTC
	}
	// re-encoding detects fields that encoding/asn1 would otherwise silently ignore.
	standardized := wire
	standardized.TBSCertificate.Raw = nil
	standardized.TBSCertificate.PublicKey.Raw = nil
	encoded, err := asn1.Marshal(standardized)
	if err != nil || !bytes.Equal(encoded, cert.Raw) {
		return certificate{}, errMTC
	}
	return wire, nil
}
