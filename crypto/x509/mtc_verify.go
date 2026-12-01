package x509

import (
	"bytes"
	"encoding/asn1"
	"fmt"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// VerifyMTCCertificate verifies a standalone proof requiring the CA's cosignature
// it does not perform path, validity, name, revocation, or witness checks.
func VerifyMTCCertificate(cert, parent *Certificate, opts *MTCOptions, revoked ...MTCRevokedRange) error {
	return VerifyMTCCertificateWithTrustedSubtrees(cert, parent, nil, opts, revoked...)
}

// VerifyMTCCertificateWithTrustedSubtrees verifies a proof agains explicitly trusted subtrees. similar to VerifyMTCCertificate
// it does not perform path, validity, name, revocation, or witness checks.
func VerifyMTCCertificateWithTrustedSubtrees(cert, parent *Certificate, trusted []MTCTrustedSubtree, opts *MTCOptions, revoked ...MTCRevokedRange) error {
	authority, err := ParseMTCAuthority(parent, opts)
	if err != nil {
		return err
	}
	return verifyMTCCertificate(cert, parent, authority, trusted, revoked)
}

// VerifyMTCCheckpoint authenticates a timestamped checkpoint using the authority
// parameters parsed from parent
func VerifyMTCCheckpoint(parent *Certificate, logNumber uint16, timestamp, size uint64, root, signature []byte, opts *MTCOptions) error {
	authority, err := ParseMTCAuthority(parent, opts)
	if err != nil {
		return err
	}
	raw, err := subjectBytes(parent)
	if err != nil {
		return err
	}
	id, err := mtcNameID(raw)
	if err != nil {
		return err
	}
	message, err := MTCCosignedCheckpoint(id, id, logNumber, timestamp, size, root, authority.Hash)
	if err != nil {
		return err
	}
	return checkSignature(authority.SignatureAlgorithm, message, signature, parent.PublicKey, false)
}

// EvaluateMTCInclusionProof reconstructs the subtree root hash from an
// entry's leaf hash and its inclusion proof.
//
// See draft-ietf-plants-merkle-tree-certs-08 section 4.3.2,
// and RFC 9162 section 2.1.3.2.
func EvaluateMTCInclusionProof(entryHash []byte, index, start, end uint64, proof [][]byte, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}

	// validate the subtree boundaries, entry index, and leaf hash size
	hashSize := hashAlgorithm.Size()
	if !mtcSubtree(start, end) || index < start || index >= end || len(entryHash) != hashSize {
		return nil, errMTC
	}

	// convert the absolute log indices into positions relative to the subtree
	nodeIndex := index - start
	rightmostIndex := end - start - 1
	// start with the leaf hash and reconstruct each successive parent hash.
	nodeHash := bytes.Clone(entryHash)

	for _, siblingHash := range proof {
		// reject additional proof hashes after reaching the root,
		// or sibling hashes with an incorrect size
		if rightmostIndex == 0 || len(siblingHash) != hashSize {
			return nil, errMTC
		}

		var parentHashInput []byte

		// if the current node is a right child or the rightmost node,
		// its proof sibling belongs on the left
		if nodeIndex&1 != 0 || nodeIndex == rightmostIndex {
			// internal node hash: HASH(0x01 || left || right)
			parentHashInput = append(append([]byte{0x01}, siblingHash...), nodeHash...)

			// skip levels without siblings in an incomplete Merkle tree
			for nodeIndex&1 == 0 {
				nodeIndex >>= 1
				rightmostIndex >>= 1
			}
		} else {
			// otherwise, the current node is on the left and its
			// sibling is on the right
			parentHashInput = append(append([]byte{0x01}, nodeHash...), siblingHash...)
		}

		// calculate the parent hash from the two child hashes
		nodeHash = mtcSum(hashAlgorithm, parentHashInput)

		// move both indices up one level of the Merkle tree
		nodeIndex >>= 1
		rightmostIndex >>= 1
	}

	// if we have not reached the root, the inclusion proof is incomplete
	if rightmostIndex != 0 {
		return nil, errMTC
	}

	return nodeHash, nil
}

func verifyMTCCertificate(cert, parent *Certificate, authority *MTCAuthority, trusted []MTCTrustedSubtree, revoked []MTCRevokedRange) error {
	// validate the certificate, parent, and 64-bit MTC serial number
	if cert == nil || parent == nil || cert.SerialNumber == nil ||
		cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 64 {
		return errMTC
	}

	// decode the certificate's ASN.1 structure to access its MTC proof
	encodedCertificate, err := parseMTCCertificate(cert)
	if err != nil {
		return err
	}

	// ensure the certificate's issuer matches the parent CA's subject
	issuerDER, err := subjectBytes(parent)
	if err != nil || !bytes.Equal(issuerDER, cert.RawIssuer) {
		return errMTC
	}

	// extract the CA's trust anchor id from its dn
	caID, err := mtcNameID(issuerDER)
	if err != nil {
		return err
	}

	// check whether the certificate has been revoked
	serialNumber := cert.SerialNumber.Uint64()
	if err := CheckMTCRevocation(caID, serialNumber, revoked); err != nil {
		return err
	}

	// ensure the serial number is within the authority's permitted range
	if serialNumber < authority.MinSerial || serialNumber > authority.MaxSerial {
		return errMTC
	}

	// fetch the proof from the cert
	hashAlgorithm := authority.Hash
	proof, err := ParseMTCProof(encodedCertificate.SignatureValue.Bytes, hashAlgorithm)
	if err != nil {
		return err
	}

	// the upper 16 bits identify the issuance log, and the lower 48 bits
	// identify the entry within that log, draft-ietf-plants-merkle-tree-certs-08 section 6.2.
	logNumber := uint16(serialNumber >> 48)
	entryIndex := serialNumber & mtcLimit
	if logNumber == 0 {
		return errMTC
	}

	// reconstruct the log entry originally committed to the Merkle tree
	logEntry, err := MTCLogEntryFromCertificate(cert, proof.Extensions, hashAlgorithm)
	if err != nil {
		return err
	}

	// calculate the Merkle leaf hash, the 0x00 prefix distinguishes leaf hashes from internal nodes
	leafHash := mtcSum(hashAlgorithm, []byte{0x00}, logEntry)

	// reconstruct the subtree root
	subtreeRootHash, err := EvaluateMTCInclusionProof(
		leafHash,
		entryIndex,
		proof.Start,
		proof.End,
		proof.InclusionProof,
		hashAlgorithm,
	)
	if err != nil {
		return err
	}

	// if the reconstructed subtree matches an independently trusted subtree,
	// the certificate's inclusion has been authenticated without needing
	// to verify an embedded cosignature.
	for _, trustedSubtree := range trusted {
		if trustedSubtree.CAID == caID &&
			trustedSubtree.LogNumber == logNumber &&
			trustedSubtree.Start == proof.Start &&
			trustedSubtree.End == proof.End &&
			len(trustedSubtree.Root) == hashAlgorithm.Size() &&
			bytes.Equal(trustedSubtree.Root, subtreeRootHash) {
			return nil
		}
	}

	// encode the CA's identifier for locating its cosignature in the proof
	caCosignerID, err := MTCCosignerID(caID)
	if err != nil {
		return err
	}

	// reconstruct the message that the CA signed to authenticate the subtree
	cosignedSubtreeMessage, err := MTCCosignedSubtree(
		caID,
		caID,
		logNumber,
		proof.Start,
		proof.End,
		subtreeRootHash,
		hashAlgorithm,
	)
	if err != nil {
		return err
	}

	// locate the CA's cosignature and verify it using the CA's public key
	for _, cosignature := range proof.Signatures {
		if bytes.Equal(cosignature.CosignerID, caCosignerID) {
			return checkSignature(
				authority.SignatureAlgorithm,
				cosignedSubtreeMessage,
				cosignature.Signature,
				parent.PublicKey,
				false,
			)
		}
	}

	return fmt.Errorf("x509: MTC proof lacks required CA cosignature")
}

func isMTCCertificate(c *Certificate) bool {
	if c == nil {
		return false
	}
	var wire certificate
	rest, err := asn1.Unmarshal(c.Raw, &wire)
	return err == nil && len(rest) == 0 && wire.SignatureAlgorithm.Algorithm.Equal(OIDMTCProof)
}

func mtcAuthorityFromCertificate(c *Certificate, options []MTCOptions) (*MTCAuthority, error) {
	if c == nil {
		return nil, errMTC
	}
	configured := append([]MTCOptions{{}}, options...)
	byOID := make(map[string]MTCOptions, len(configured))
	for _, opts := range configured {
		normalized, err := mtcOptions(&opts)
		if err != nil {
			return nil, err
		}
		oid := normalized.AuthorityOID.String()
		if previous, ok := byOID[oid]; ok && previous.Hash != normalized.Hash {
			return nil, fmt.Errorf("x509: conflicting MTC hash mappings for %s", oid)
		}
		byOID[oid] = normalized
	}
	var selected *MTCOptions
	for _, ext := range c.Extensions {
		opts, ok := byOID[ext.Id.String()]
		if !ok {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("x509: multiple recognized MTC authority extensions")
		}
		selected = &opts
	}
	if selected == nil {
		return nil, nil
	}
	return ParseMTCAuthority(c, selected)
}

func (c *Certificate) checkSignatureFromWithMTC(parent *Certificate, options []MTCOptions, trusted []MTCTrustedSubtree, revoked []MTCRevokedRange) error {
	authority, err := mtcAuthorityFromCertificate(parent, options)
	if err != nil {
		return err
	}
	// Ordinary X.509 roots can carry an MTC authority extension. An MTC root
	// instead carries a proof, which must still be checked against itself.
	if authority != nil && (isMTCCertificate(c) || !bytes.Equal(c.Raw, parent.Raw)) {
		return verifyMTCCertificate(c, parent, authority, trusted, revoked)
	}
	return c.checkX509SignatureFrom(parent)
}

func (c *Certificate) checkMTCCriticalExtensions(options []MTCOptions) error {
	authority, err := mtcAuthorityFromCertificate(c, options)
	if err != nil {
		return err
	}
	for _, oid := range c.UnhandledCriticalExtensions {
		if authority == nil || !oid.Equal(authority.AuthorityOID) {
			return UnhandledCriticalExtension{}
		}
	}
	return nil
}

func (c *Certificate) checkMTCRevocation(ranges []MTCRevokedRange) error {
	if !isMTCCertificate(c) {
		return nil
	}
	if c.SerialNumber == nil || c.SerialNumber.Sign() < 0 || c.SerialNumber.BitLen() > 64 {
		return errMTC
	}
	caID, err := mtcNameID(c.RawIssuer)
	if err != nil {
		return err
	}
	return CheckMTCRevocation(caID, c.SerialNumber.Uint64(), ranges)
}
