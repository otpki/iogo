package x509

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"time"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// MTCLogEntry encodes a tbs_cert_entry for a given cert template. hashAlgorithm is the tree has, nil select SHA256.
// encoding is performed according to draft-ietf-plants-merkle-tree-certs-08 section 5.2.1
func MTCLogEntry(template, parent *Certificate, pub any, logNumber uint16, index uint64, extensions []MTCLogEntryExtension, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	tbs, err := mtcTemplate(template, parent, pub, logNumber, index)
	if err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}
	return mtcEntry(der, extensions, hashAlgorithm)
}

// MTCLogEntryFromCertificate reconstructs the exact issuance log entry
// hashAlgorithm is the tree hash, nil selects SHA-256.
func MTCLogEntryFromCertificate(cert *Certificate, extensions []MTCLogEntryExtension, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, errMTC
	}
	return mtcEntry(cert.RawTBSCertificate, extensions, hashAlgorithm)
}

// MTCLogEntryNotAfter returns a tbss_cert_entry's certificate expiration for
// reconstructing landmark cert retention bounds. a valid null_entry has no certificate and returns
// the zero time. this function does the authenticate the entry.
func MTCLogEntryNotAfter(entry []byte, hashAlgorithm iogocrypto.Hasher) (time.Time, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return time.Time{}, err
	}
	if len(entry) > mtcByteLimit {
		return time.Time{}, errMTC
	}

	r := mtcReader{b: entry}

	// parse each extension and validate its type ordering
	extReader := mtcReader{b: r.vec(2)}
	var extensions []MTCLogEntryExtension
	for len(extReader.b) > 0 && !extReader.bad {
		extensions = append(extensions, MTCLogEntryExtension{
			Type: uint16(extReader.num(2)),
			Data: extReader.vec(2),
		})
	}
	if r.bad || extReader.bad {
		return time.Time{}, errMTC
	}
	if _, err := mtcExtensions(extensions); err != nil {
		return time.Time{}, err
	}

	// entry type 0 is an empty entry, type 1 contains certificate data according to
	// draft-ietf-plants-merkle-tree-certs-08 section 5.2.1
	typ := r.num(2)
	if r.bad {
		return time.Time{}, errMTC
	}
	if typ == 0 {
		if len(r.b) != 0 {
			return time.Time{}, errMTC
		}
		return time.Time{}, nil
	}
	if typ != 1 {
		return time.Time{}, errMTC
	}

	// mtc log entries store certificate fields without the serial number,
	// signature algorithm, or full public key
	// see draft-ietf-plants-merkle-tree-certs-08 section 5.2.1.
	type logEntry struct {
		Version            int `asn1:"optional,explicit,default:0,tag:0"`
		Issuer             asn1.RawValue
		Validity           validity
		Subject            asn1.RawValue
		PublicKeyAlgorithm pkix.AlgorithmIdentifier
		PublicKeyHash      []byte
		UniqueID           asn1.BitString   `asn1:"optional,tag:1"`
		SubjectUniqueID    asn1.BitString   `asn1:"optional,tag:2"`
		Extensions         []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
	}

	// the remaining bytes are the contents of an asn1 SEQUENCE
	// wrap them in a SEQUENCE tag so go's asn1 decoder can read them
	wrapped, err := asn1.Marshal(asn1.RawValue{
		Tag:        16,
		IsCompound: true,
		Bytes:      r.b,
	})
	if err != nil {
		return time.Time{}, err
	}

	// Decode the certificate fields and validate their basic constraints.
	var value logEntry
	rest, err := asn1.Unmarshal(wrapped, &value)
	if err != nil || len(rest) != 0 ||
		value.Version < 0 || value.Version > 2 ||
		len(value.PublicKeyHash) != hashAlgorithm.Size() {
		return time.Time{}, errMTC
	}

	// the issuer must contain a valid MTC trust anchor id
	if _, err := mtcNameID(value.Issuer.FullBytes); err != nil {
		return time.Time{}, err
	}

	// re-encode the parsed fields and compare them with the original
	// this rejects encodings that don't match the expected der structure
	reencoded, err := asn1.Marshal(value)
	if err != nil || !bytes.Equal(reencoded, wrapped) {
		return time.Time{}, errMTC
	}

	return value.Validity.NotAfter, nil
}

func mtcEntry(der []byte, extensions []MTCLogEntryExtension, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	// a TBSCertificate is an ASN.1 SEQUENCE (tag 16)
	// unmarshal it so we can access its individual fields
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Tag != 16 || seq.Class != 0 || !seq.IsCompound {
		return nil, errMTC
	}

	// decode the fields inside the SEQUENCE, retaining their original
	// DER encodings so we can reuse them without re-encoding.
	var fields []asn1.RawValue
	b := seq.Bytes
	for len(b) > 0 {
		var v asn1.RawValue
		b, err = asn1.Unmarshal(b, &v)
		if err != nil {
			return nil, err
		}
		fields = append(fields, v)
	}

	// the X.509 version field is optional and uses context specific tag 0.
	// account for its presence when locating the remaining fields.
	// see rfc 5280 section 4.1.2.1
	offset := 0
	if len(fields) > 0 && fields[0].Class == 2 && fields[0].Tag == 0 {
		offset = 1
	}
	if len(fields) < offset+6 {
		return nil, errMTC
	}

	// encode the log entry extensions
	// log entry type 1 identifies a TBSCertificateLogEntry according to
	// draft-ietf-plants-merkle-tree-certs-08 section 5.2.1
	out, err := mtcExtensions(extensions)
	if err != nil {
		return nil, err
	}
	out = append(out, 0, 1)

	// preserve the version if present
	if offset == 1 {
		out = append(out, fields[0].FullBytes...)
	}

	// copy issuer, validity, and subject
	// the serial number and signature algorithm are omitted according to
	// draft-ietf-plants-merkle-tree-certs-08 section 5.2.1 and 6.2
	for _, i := range []int{offset + 2, offset + 3, offset + 4} {
		out = append(out, fields[i].FullBytes...)
	}

	// decode SubjectPublicKeyInfo to separate its algorithm from the key
	// the log entry stores the algorithm and a hash of the entire SPKI,
	// rather than the full public key
	spki := fields[offset+5]
	var pk publicKeyInfo
	rest, err = asn1.Unmarshal(spki.FullBytes, &pk)
	if err != nil || len(rest) != 0 {
		return nil, errMTC
	}

	// preserve the public key's AlgorithmIdentifier as der
	alg, err := asn1.Marshal(pk.Algorithm)
	if err != nil {
		return nil, err
	}
	out = append(out, alg...)

	// hash the der encoded SubjectPublicKeyInfo, including its
	// algorithm identifier and public key bits
	// see draft-ietf-plants-merkle-tree-certs-08 section 5.2.1
	h := mtcSum(hashAlgorithm, spki.FullBytes)
	encodedHash, err := asn1.Marshal(h)
	if err != nil {
		return nil, err
	}
	out = append(out, encodedHash...)

	// preserve any optional issuer/subject unique IDs and x509 extensions
	for _, v := range fields[offset+6:] {
		out = append(out, v.FullBytes...)
	}

	// mtc log entries cannot exceed 65535 bytes
	// see draft-ietf-plants-merkle-tree-certs-08 section 5.2.1
	if len(out) > mtcByteLimit {
		return nil, errMTC
	}
	return out, nil
}
