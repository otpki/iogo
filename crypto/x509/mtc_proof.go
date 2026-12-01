package x509

import (
	"bytes"
	"encoding/binary"
	"fmt"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// MTCProof is what goes in the signatureValue of an x509 certificate.
// it comes from draft-ietf-plants-merkle-tree-certs-08 section 6.2
type MTCProof struct {
	Extensions     []MTCLogEntryExtension // when encoded, at most 65535 bytes
	Start          uint64                 // technically bound to 48 bits
	End            uint64                 // technically bound to 48 bits
	InclusionProof [][]byte               // at most 65535 bytes
	Signatures     []MTCCosignature       // at most 2^24-1 bytes
}

// MarshalMTCProof encodes and validates the proof. hashAlgorithm determines the node width, nil select SHA256.
// it encodes according to the struct in draft-ietf-plants-merkle-tree-certs-08 section 6.2
func MarshalMTCProof(p *MTCProof, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	if p == nil || !mtcSubtree(p.Start, p.End) {
		return nil, fmt.Errorf("x509: invalid MTCProof")
	}
	proofBytes, err := mtcExtensions(p.Extensions)
	if err != nil {
		return nil, err
	}

	// we must encode the start and end bounds as uint48
	// go doesn't have this, so chop off the first 2 bytes
	for _, v := range []uint64{p.Start, p.End} {
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], v)
		proofBytes = append(proofBytes, tmp[2:]...)
	}

	// the inclusion proof is a sequence of merkle sibling hashes
	// the hash size changes the max num of inclusion proofs we can fit
	if len(p.InclusionProof) > mtcByteLimit/hashAlgorithm.Size() {
		return nil, errMTC
	}
	// rfc 9846 section 3 mentions the length encoding, and since inclusion proof
	// maxes out at 16-bit address space (mtcByteLimit), it requires a uint16 to describe len
	proofBytes = binary.BigEndian.AppendUint16(proofBytes, uint16(len(p.InclusionProof)*hashAlgorithm.Size()))
	// append the proofs, ensuring they are all correct size
	for _, ip := range p.InclusionProof {
		if len(ip) != hashAlgorithm.Size() {
			return nil, errMTC
		}
		proofBytes = append(proofBytes, ip...)
	}
	var sigs []byte
	for i, sig := range p.Signatures {
		// cosigner IDs use the relative-oid trust anchor id, limited to 32 bytes
		// from draft-ietf-tls-trust-anchor-ids-07 section 4
		if _, err := mtcIDString(sig.CosignerID); err != nil {
			return nil, err
		}

		// cosignatures must have unique ids, orderd by length first, then lexicographically
		// sorted for IDs of equal length, see draft-ietf-plants-merkle-tree-certs-08 section 6.2
		if len(sig.Signature) > mtcByteLimit || i > 0 && !mtcOrder(p.Signatures[i-1].CosignerID, sig.CosignerID) {
			return nil, fmt.Errorf("x509: MTCProof signatures are an invalid format")
		}

		// Encode each cosignature as:
		//   [1-byte ID length][ID][2-byte signature length][signature]
		sigs = append(sigs, byte(len(sig.CosignerID)))
		sigs = append(sigs, sig.CosignerID...)
		sigs = binary.BigEndian.AppendUint16(sigs, uint16(len(sig.Signature)))
		sigs = append(sigs, sig.Signature...)
	}

	// according to draft-ietf-plants-merkle-tree-certs-08 section 6.2,
	// the signatures section must fit in 24-bit address space
	if len(sigs) > 0xffffff {
		return nil, fmt.Errorf("x509: MTCProof signatures too large")
	}
	// we need a 24 bit length
	proofBytes = append(proofBytes, byte(len(sigs)>>16), byte(len(sigs)>>8), byte(len(sigs)))
	return append(proofBytes, sigs...), nil
}

// ParseMTCProof rejects truncated and trailing inputs. hashAlgorithm of nil select SHA256
func ParseMTCProof(proofBytes []byte, hashAlgorithm iogocrypto.Hasher) (*MTCProof, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	r := mtcReader{b: proofBytes}
	p := new(MTCProof)

	// the extension bytes should have a 2 byte
	// length vector we can read in to a new reader
	extReader := mtcReader{b: r.vec(2)}
	for len(extReader.b) > 0 && !extReader.bad {
		// 2 bytes for the type, then 2 byte length vector before data
		ext := MTCLogEntryExtension{
			Type: uint16(extReader.num(2)),
			Data: bytes.Clone(extReader.vec(2)),
		}
		// from draft-ietf-plants-merkle-tree-certs-08 section 5.2.1,
		// we must ensure that there are no duplicate extensions, and that
		// they are ordered by type
		if extReader.bad ||
			len(p.Extensions) > 0 && p.Extensions[len(p.Extensions)-1].Type >= ext.Type {
			return nil, errMTC
		}
		p.Extensions = append(p.Extensions, ext)
	}
	if r.bad || extReader.bad {
		return nil, errMTC
	}

	// subtree bounds are 48-bit numbers
	p.Start = r.num(6)
	p.End = r.num(6)
	// ensure the range is a proper subtree
	if r.bad || !mtcSubtree(p.Start, p.End) {
		return nil, errMTC
	}

	// inclusion proofs contain concatenated hashes, each with a fixed
	// width determined by the selected hash algorithm.
	hashes := r.vec(2)
	hashSize := hashAlgorithm.Size()
	if r.bad || hashSize <= 0 || len(hashes)%hashSize != 0 {
		return nil, errMTC
	}

	// we know the exact number of hashes, so allocate the slice once
	hashes = bytes.Clone(hashes)
	p.InclusionProof = make([][]byte, 0, len(hashes)/hashSize)
	for len(hashes) > 0 {
		p.InclusionProof = append(p.InclusionProof, hashes[:hashSize:hashSize])
		hashes = hashes[hashSize:]
	}

	sigReader := mtcReader{b: r.vec(3)}
	for len(sigReader.b) > 0 && !sigReader.bad {
		sig := MTCCosignature{
			CosignerID: bytes.Clone(sigReader.vec(1)),
			Signature:  bytes.Clone(sigReader.vec(2)),
		}
		if sigReader.bad {
			return nil, errMTC
		}

		// cosigner IDs are der RELATIVE-OIDs, limited to 32 bytes.
		// see draft-ietf-tls-trust-anchor-ids-07 section 4.
		if _, err := mtcIDString(sig.CosignerID); err != nil {
			return nil, err
		}

		// IDs must be unique and sorted by length, then lexicographically.
		// according to draft-ietf-plants-merkle-tree-certs-08 section 6.2.
		if len(p.Signatures) > 0 &&
			!mtcOrder(p.Signatures[len(p.Signatures)-1].CosignerID, sig.CosignerID) {
			return nil, errMTC
		}
		p.Signatures = append(p.Signatures, sig)
	}

	// reject truncated fields, malformed vectors, or trailing bytes
	if r.bad || sigReader.bad || len(r.b) != 0 {
		return nil, errMTC
	}

	return p, nil
}
