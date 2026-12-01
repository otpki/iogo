package x509

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"slices"
	"strings"
)

var (
	// OIDMTCProof is id-alg-mtcProof from draft-ietf-plants-merkle-tree-certs-08
	// section 6.2. "signatureAlgorithm MUST contain...[this oid]"
	OIDMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}

	// OIDMTCAuthoritySHA256 is id-pe-mtcCertificationAuthority-SHA256 from draft-ietf-plants-merkle-tree-certs-08
	// section 5.5. it is a critical x509 ext declaring that a cert represents an MTC CA using SHA256 for its
	// merkle tree
	OIDMTCAuthoritySHA256 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}

	// oidMTCName is id-rdna-trustAnchorID from draft-ietf-tls-trust-anchor-ids-07
	// section 4.1. it is a DN component OID used to identify an MTC CA
	oidMTCName = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 25, 3}

	errMTC = fmt.Errorf("x509: malformed Merkle Tree Certificate data")
)

const (
	mtcLimit      = uint64(1<<48) - 1 // draft-ietf-plants-merkle-tree-certs-08 appendix c.2
	mtcByteLimit  = (1 << 16) - 1     // many places in draft limit to address space of 16 bits
	mtcLeafPrefix = byte(0x00)        // RFC 9162 section 2.1.1
	mtcNodePrefix = byte(0x01)        // RFC 9162 section 2.1.1
)

// MTCLogEntryExtension defines, as it sounds, extensions. it comes from draft-ietf-plants-merkle-tree-certs-08
// section 5.2.1.
type MTCLogEntryExtension struct {
	Type uint16 // MTCLogEntryExtensionType (16 bit enum)
	Data []byte // opaque byte array with at most 65535 bytes
}

// MTCCosignature signs a subtree with a relative-oid tls trust anchor id.
// it comes from draft-ietf-plants-merkle-tree-certs-08 section 6.2
type MTCCosignature struct {
	CosignerID []byte // TrustAnchorID (draft-ietf-tls-trust-anchor-ids-07)
	Signature  []byte // sig with at most 65535 bytes
}

// MTCCosignerID encodes a trust anchor ID relative to 1.3.6.1.4.1.
// The encoded ID is capped at 32 bytes. This comes from draft-ietf-tls-trust-anchor-ids-07
// section 4 and draft-ietf-plants-merkle-tree-certs-08 section 5.3.
// an example input of "32473.1" should output an encoded 81 FD 59 01.
// TLS trust anchor IDs are der encoded relative OIDs without the ASN1 tag or length
func MTCCosignerID(id string) ([]byte, error) {
	var out []byte
	for oidPart := range strings.SplitSeq(id, ".") {
		numComponent, ok := new(big.Int).SetString(oidPart, 10)
		// ensure we parse a valid number
		if !ok || numComponent.Sign() < 0 || numComponent.String() != oidPart {
			return nil, errMTC
		}
		// relative-oid encodes in base 128
		var arc []byte
		// while the number is still positive
		for numComponent.Sign() > 0 {
			// split the big int into 7 bit chunks with the lowest bits at start of slice
			arc = append(arc, byte(new(big.Int).And(numComponent, big.NewInt(127)).Uint64()))
			numComponent.Rsh(numComponent, 7)
		}
		// we need a special case for 0 since if the input is 0, the loop above never runs
		if len(arc) == 0 {
			arc = []byte{0}
		}

		// the most significant bits are first, so iterate backwards
		for i, bits := range slices.Backward(arc) {
			if i != 0 {
				// the first bit in the byte is a "continuation bit"
				// so if we have another byte to encode after this, we set it to 1
				bits |= 128
			}
			out = append(out, bits)
		}
	}
	// from draft-ieft-tls-trust-anchor-ids-07: "The length of a trust anchor ID's binary
	// representation MUST NOT exceed 32 bytes"
	if len(out) == 0 || len(out) > 32 {
		return nil, errMTC
	}
	return out, nil
}

// MTCName returns the PKIX DN assigned to a trust anchor ID
func MTCName(id string) (pkix.Name, error) {
	b, err := MTCCosignerID(id)
	if err != nil {
		return pkix.Name{}, err
	}
	return pkix.Name{
		ExtraNames: []pkix.AttributeTypeAndValue{
			{
				Type: oidMTCName,
				Value: asn1.RawValue{
					Tag:   13, // tag 13 (0x0D) tells it to encode as a "RELATIVE-OID"
					Bytes: b,
				},
			},
		},
	}, nil
}

// mtcIDString is basically the inverse of MTCCosignerID
func mtcIDString(id []byte) (string, error) {
	if len(id) == 0 || len(id) > 32 {
		return "", errMTC
	}
	var parts []string
	for len(id) > 0 {
		// if we have only a continuation byte but no number
		// this is technically an error in encoding
		if id[0] == 128 {
			return "", errMTC
		}
		numComponent := new(big.Int)
		done := false
		for len(id) > 0 {
			currentByte := id[0]
			id = id[1:] // shift the byte array
			// for each section, get the lowest 7 bits so we can append
			numComponent.Lsh(numComponent, 7)
			numComponent.Or(numComponent, big.NewInt(int64(currentByte&127)))
			// if we have no continuation bit, we are done
			if currentByte&128 == 0 {
				done = true
				break
			}
		}
		// if the bytes ran out while the continuation bit was
		// still set, we have truncated data
		if !done {
			return "", errMTC
		}
		parts = append(parts, numComponent.String())
	}
	return strings.Join(parts, "."), nil
}

// mtcNameID is basically the inverse of MTCName
func mtcNameID(raw []byte) (string, error) {
	// rdns are SETs, so we need a custom element type for this
	type attribute struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	type rdnSET []attribute
	var seq []rdnSET
	rest, err := asn1.Unmarshal(raw, &seq)
	// if we have extra bytes, or the DN contains extra things, we reject
	if err != nil || len(rest) != 0 || len(seq) != 1 || len(seq[0]) != 1 || !seq[0][0].Type.Equal(oidMTCName) {
		return "", errMTC
	}
	v := seq[0][0].Value
	// if it is not a relative-oid, it cannot be our ID
	if v.Tag != 13 || v.Class != 0 || v.IsCompound {
		return "", errMTC
	}
	return mtcIDString(v.Bytes)
}

func mtcExtensions(exts []MTCLogEntryExtension) ([]byte, error) {
	var extBytes []byte
	for i, ext := range exts {
		// from draft-ietf-plants-merkle-tree-certs-08 section 5.2.1
		// "Extensions MUST appear in the list in ascending order by extension_type,
		// and the list MUST NOT contain two extensions with the same extension_type"
		if len(ext.Data) > mtcByteLimit || (i > 0 && exts[i-1].Type >= ext.Type) {
			return nil, errMTC
		}
		// append the type, a length encoding, and then the data
		extBytes = binary.BigEndian.AppendUint16(extBytes, ext.Type)
		extBytes = binary.BigEndian.AppendUint16(extBytes, uint16(len(ext.Data)))
		extBytes = append(extBytes, ext.Data...)
	}
	// it must fit in the specified num of bytes
	if len(extBytes) > mtcByteLimit {
		return nil, errMTC
	}
	// prefix the byte slice with a 2 byte big endian integer containing byte slice length
	result := make([]byte, 2, 2+len(extBytes))
	binary.BigEndian.PutUint16(result, uint16(len(extBytes)))
	return append(result, extBytes...), nil
}

// see draft-ietf-plants-merkle-tree-certs-08 section 4.1
func mtcSubtree(start, end uint64) bool {
	// 1. ensure the range is valid
	// 2. ensure the range is not too big
	// 3. accept empty or single-entry ranges
	// 4. OR find the next power of 2 capacity and ensure start aligns with it
	// for example, a range of 5 entires (end - start = 5), it would look like this:
	// bits.Len64(5 - 1) = bits.Len64(4) = 3
	// uint64(1) << 3 = 8
	// start & 7 == 0 (this checks the lowest 3 bits are zero, meaning divisible by 8)
	return start <= end && end <= mtcLimit && (end-start <= 1 || start&((uint64(1)<<bits.Len64(end-start-1))-1) == 0)
}
func mtcOrder(a, b []byte) bool {
	// 1. shorter byte slices come first
	// 2. if equal length, sort lexicographically, ensuring a is "less than" b
	return len(a) < len(b) || len(a) == len(b) && bytes.Compare(a, b) < 0
}

// mtcReader reads TLS presentation syntax from a byte slice (see rfc 9846 section 3)
type mtcReader struct {
	b   []byte // remaining bytes to be read
	bad bool   // set when a read exceeds available bytes
}

// take consumes n bytes from the input, returning them as a slice.
func (r *mtcReader) take(n int) []byte {
	// reject invalid lengths or requests for more bytes than remain
	if n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}

	// return the requested bytes and advance the reader past them
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// num reads an unsigned big-endian integer encoded in n bytes
func (r *mtcReader) num(n int) uint64 {
	var v uint64
	for _, b := range r.take(n) {
		// shift the previous bytes left and append the next byte
		v = v<<8 | uint64(b)
	}
	return v
}

// vec reads a variable length vector. the first n bytes encode its
// length as a big-endian integer. followed by that many data bytes.
// For example, vec(2) reads a uint16 length followed by the data.
func (r *mtcReader) vec(n int) []byte {
	return r.take(int(r.num(n)))
}
