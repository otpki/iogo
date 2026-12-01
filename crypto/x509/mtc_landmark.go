package x509

import (
	"bytes"
	"encoding/asn1"
	"math/bits"
	"strconv"
	"strings"
	"time"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// MTCSubtreeRange identifies a range of entries in an issuance log
// Start is inclusive and End is exclusive.
type MTCSubtreeRange struct {
	Start uint64
	End   uint64
}

// MTCCoverSubtrees selects two aligned Merkle subtrees that together cover
// the requested interval. This allows an arbitrary range of log entries to
// be authenticated using at most two subtree roots.
//
// The left subtree may include entries before start, but the right subtree
// never extends beyond end.
//
// see draft-ietf-plants-merkle-tree-certs-08 section 4.5.1
func MTCCoverSubtrees(start, end uint64) (MTCSubtreeRange, MTCSubtreeRange, error) {
	if start > end || end > mtcLimit {
		return MTCSubtreeRange{}, MTCSubtreeRange{}, errMTC
	}

	// an empty interval or a single entry requires only one subtree,
	// return an empty second subtree
	if end-start <= 1 {
		return MTCSubtreeRange{Start: start, End: end},
			MTCSubtreeRange{Start: end, End: end}, nil
	}

	lastIndex := end - 1

	// find the highest bit where the first and last entry indices differ
	// this is where the tree level "paths" diverge
	divergenceLevel := bits.Len64(start^lastIndex) - 1
	lowerBitsMask := (uint64(1) << divergenceLevel) - 1

	// clear the bits below the divergence level to find the boundary
	// between the left and right branches
	subtreeBoundary := lastIndex &^ lowerBitsMask

	// find the smallest aligned left subtree that covers every entry
	// between start and the subtree boundary.
	leftSubtreeLevel := bits.Len64(^start & lowerBitsMask)
	leftSubtreeMask := (uint64(1) << leftSubtreeLevel) - 1
	leftSubtreeStart := start &^ leftSubtreeMask

	return MTCSubtreeRange{
		Start: leftSubtreeStart,
		End:   subtreeBoundary,
	}, MTCSubtreeRange{
		Start: subtreeBoundary,
		End:   end,
	}, nil
}

// MTCLandmark records the state of an issuance log at the time a landmark
// was allocated. TreeSize is the number of entries in the log, and Expiry
// is the time through which the landmark must be retained, in Unix seconds
//
// see draft-ietf-plants-merkle-tree-certs-08 section 6.4.1
type MTCLandmark struct {
	TreeSize uint64
	Expiry   uint64
}

// MTCLandmarkSequence describes the published landmarks of an issuance log.
// Latest is the landmark number of the first element in Landmarks.
// Landmarks are ordered newest first
//
// see draft-ietf-plants-merkle-tree-certs-08 section 6.4.3
type MTCLandmarkSequence struct {
	Latest    uint64
	Landmarks []MTCLandmark
}

// validateMTCLandmarks checks landmark numbering, ordering, expiration,
// and the initial empty landmark
//
// see draft-ietf-plants-merkle-tree-certs-08 section 6.4.1
// and draft-ietf-plants-merkle-tree-certs-08 section 6.4.3
func validateMTCLandmarks(sequence *MTCLandmarkSequence, now time.Time) error {
	if sequence == nil || sequence.Latest > mtcLimit {
		return errMTC
	}

	landmarkCount := len(sequence.Landmarks)
	currentTime := now.Unix()

	// landmark numbers begin at zero, so a publication cannot contain
	// more than Latest + 1 landmarks
	if landmarkCount == 0 ||
		uint64(landmarkCount) > sequence.Latest+1 ||
		currentTime <= 0 {
		return errMTC
	}

	currentTimestamp := uint64(currentTime)

	for i, landmark := range sequence.Landmarks {
		if landmark.TreeSize > mtcLimit {
			return errMTC
		}

		// because the publication is ordered newest first, tree sizes
		// must decrease and expiration times can't increase
		if i > 0 {
			newerLandmark := sequence.Landmarks[i-1]
			if landmark.TreeSize >= newerLandmark.TreeSize ||
				landmark.Expiry > newerLandmark.Expiry {
				return errMTC
			}
		}

		landmarkNumber := sequence.Latest - uint64(i)

		// landmark zero represents the initial empty issuance log,
		// every subsequent landmark must contain at least one entry
		if landmarkNumber == 0 {
			if landmark.TreeSize != 0 || landmark.Expiry != 0 {
				return errMTC
			}
		} else if landmark.TreeSize == 0 {
			return errMTC
		}
	}

	// Readers need an expired predecessor even when more landmarks have expired since publication.
	if sequence.Landmarks[landmarkCount-1].Expiry >= currentTimestamp {
		return errMTC
	}

	return nil
}

// MarshalMTCLandmarkSequence encodes a landmark publication as decimal
// integers separated by spaces and newline characters. At publication time now,
// the sequence must include exactly one expired predecessor.
//
// see draft-ietf-plants-merkle-tree-certs-08 section 6.4.3
func MarshalMTCLandmarkSequence(sequence *MTCLandmarkSequence, now time.Time) ([]byte, error) {
	if err := validateMTCLandmarks(sequence, now); err != nil {
		return nil, err
	}
	if n := len(sequence.Landmarks); n > 1 && sequence.Landmarks[n-2].Expiry < uint64(now.Unix()) {
		return nil, errMTC
	}

	encoded := make([]byte, 0, 16+len(sequence.Landmarks)*37)
	encoded = strconv.AppendUint(encoded, sequence.Latest, 10)
	encoded = append(encoded, '\n')

	for _, landmark := range sequence.Landmarks {
		encoded = strconv.AppendUint(encoded, landmark.TreeSize, 10)
		encoded = append(encoded, ' ')
		encoded = strconv.AppendUint(encoded, landmark.Expiry, 10)
		encoded = append(encoded, '\n')
	}

	return encoded, nil
}

// ParseMTCLandmarkSequence decodes and validates a landmark publication at the
// time of reading. The publication must contain at least one expired landmark.
//
// see draft-ietf-plants-merkle-tree-certs-08 section 6.4.3
func ParseMTCLandmarkSequence(data []byte, now time.Time) (*MTCLandmarkSequence, error) {
	// every line, including the final line, must end with a newline
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, errMTC
	}

	// count the records before allocating the landmark slice
	// the publication contains one header line and at least one record
	lineCount := bytes.Count(data, []byte{'\n'})
	if lineCount < 2 {
		return nil, errMTC
	}
	landmarkCount := lineCount - 1

	// parse the header separately from the landmark records
	header, records, _ := strings.Cut(string(data), "\n")
	latestLandmark, err := parseMTCDecimal(header)
	if err != nil ||
		latestLandmark > mtcLimit ||
		uint64(landmarkCount) > latestLandmark+1 {
		return nil, errMTC
	}

	sequence := &MTCLandmarkSequence{
		Latest:    latestLandmark,
		Landmarks: make([]MTCLandmark, 0, landmarkCount),
	}

	// parse each record without allocating a separate slice of lines
	for len(records) > 0 {
		line, remainingRecords, _ := strings.Cut(records, "\n")
		records = remainingRecords

		// exactly one space must separate the tree size and expiry
		// additional whitespace is rejected by parseMTCDecimal
		treeSizeText, expiryText, foundSeparator := strings.Cut(line, " ")
		if !foundSeparator {
			return nil, errMTC
		}

		treeSize, err := parseMTCDecimal(treeSizeText)
		if err != nil {
			return nil, err
		}

		expiry, err := parseMTCDecimal(expiryText)
		if err != nil {
			return nil, err
		}

		sequence.Landmarks = append(sequence.Landmarks, MTCLandmark{
			TreeSize: treeSize,
			Expiry:   expiry,
		})
	}

	if err := validateMTCLandmarks(sequence, now); err != nil {
		return nil, err
	}

	return sequence, nil
}

func parseMTCDecimal(value string) (uint64, error) {
	if len(value) == 0 {
		return 0, errMTC
	}

	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, errMTC
		}
	}

	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, errMTC
	}

	return number, nil
}

// MTCCAIDFromName extracts the CA's trust anchor id from its DN
//
// see draft-ietf-plants-merkle-tree-certs-08 section 5.1 and
// draft-ietf-tls-trust-anchor-ids-07 section 4
func MTCCAIDFromName(rawName []byte) (string, error) {
	return mtcNameID(rawName)
}

// MTCTrustedSubtree represents an authenticated subtree root associated
// with a specific CA, issuance log, and range of log entries.
//
// A relying party can use this root to authenticate landmark relative
// certificates without verifying an embedded CA cosignature.
//
// roots must come from trusted configuration or be verified against an
// independently authenticated checkpoint. an unsigned landmark publication
// is not enough to establish trust.
//
// see draft-ietf-plants-merkle-tree-certs-08 section 7.1
// and draft-ietf-plants-merkle-tree-certs-08 section 7.4
type MTCTrustedSubtree struct {
	CAID      string
	LogNumber uint16
	Start     uint64
	End       uint64
	Root      []byte
}

// CreateMTCLandmarkCertificate replaces an existing MTC certificate's
// inclusion proof while preserving its original TBSCertificate.
//
// Unlike a standalone certificate, a landmark-relative certificate
// can rely on a subtree root already trusted by the relying party,
// eliminating the need to embed the CA's cosignature
//
// The caller must select the earliest landmark containing the entry
// and obtain the corresponding inclusion proof from a verified log
//
// This function validates the replacement proof's structure and ensures
// that the certificate's committed log entry extensions are unchanged.
// It does not authenticate either the original or replacement proof.
//
// This implementation requires the replacement proof to omit cosignatures,
// although the specification permits optional cosignatures.
//
// see draft-ietf-plants-merkle-tree-certs-08 section 6.2
// and draft-ietf-plants-merkle-tree-certs-08 section 6.4.4
func CreateMTCLandmarkCertificate(der []byte, proof *MTCProof, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}

	// landmark-relative certificates produced by this function rely
	// exclusively on independently trusted subtree roots
	if proof == nil || len(proof.Signatures) != 0 {
		return nil, errMTC
	}

	// parse the certificate and recover its original ASN.1 repr
	// the TBSCertificate must remain unchanged because its contents
	// have already been committed to the issuance log
	cert, err := ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	encodedCertificate, err := parseMTCCertificate(cert)
	if err != nil {
		return nil, err
	}

	originalProof, err := ParseMTCProof(
		encodedCertificate.SignatureValue.Bytes,
		hashAlgorithm,
	)
	if err != nil {
		return nil, err
	}

	// log entry extensions are part of the committed leaf data,
	// changing them would produce a different Merkle leaf hash
	if !equalMTCLogEntryExtensions(originalProof.Extensions, proof.Extensions) {
		return nil, errMTC
	}

	// the certificate serial number consists of a 16-bit log number
	// followed by a 48-bit entry index
	//
	// see draft-ietf-plants-merkle-tree-certs-08 section 6.2
	if cert.SerialNumber == nil ||
		cert.SerialNumber.Sign() <= 0 ||
		cert.SerialNumber.BitLen() > 64 {
		return nil, errMTC
	}

	serialNumber := cert.SerialNumber.Uint64()
	logNumber := uint16(serialNumber >> 48)
	entryIndex := serialNumber & mtcLimit

	if logNumber == 0 {
		return nil, errMTC
	}

	// reconstruct the certificate's original log entry and calculate
	// its Merkle leaf hash.
	//
	// The 0x00 prefix distinguishes leaf hashes from internal nodes
	//
	// see rfc 9162 section 2.1.1
	logEntry, err := MTCLogEntryFromCertificate(
		cert,
		proof.Extensions,
		hashAlgorithm,
	)
	if err != nil {
		return nil, err
	}

	leafHash := mtcSum(hashAlgorithm, []byte{0x00}, logEntry)

	// ensure the replacement proof can reconstruct a subtree root
	// containing this entry, the resulting root is not authenticated
	// here; that remains the caller's responsibility
	//
	// see draft-ietf-plants-merkle-tree-certs-08 section 4.3.2
	if _, err := EvaluateMTCInclusionProof(
		leafHash,
		entryIndex,
		proof.Start,
		proof.End,
		proof.InclusionProof,
		hashAlgorithm,
	); err != nil {
		return nil, err
	}

	// MTC certificates store their inclusion proof in signatureValue
	// instead of a conventional signature over the TBSCertificate
	encodedProof, err := MarshalMTCProof(proof, hashAlgorithm)
	if err != nil {
		return nil, err
	}

	encodedCertificate.SignatureValue = asn1.BitString{
		Bytes:     encodedProof,
		BitLength: len(encodedProof) * 8,
	}

	return asn1.Marshal(encodedCertificate)
}

// equalMTCLogEntryExtensions compares two ordered extension lists without
// serializing them. extension ordering is significant because the encoded
// extensions are included in the Merkle leaf hash
func equalMTCLogEntryExtensions(first, second []MTCLogEntryExtension) bool {
	if len(first) != len(second) {
		return false
	}

	for i, extension := range first {
		otherExtension := second[i]

		if extension.Type != otherExtension.Type ||
			!bytes.Equal(extension.Data, otherExtension.Data) {
			return false
		}
	}

	return true
}

// VerifyMTCSubtreeConsistency verifies that a subtree contains the same
// entries as the corresponding range of a larger Merkle tree
//
// checkpointRoot must already have been authenticated. This function
// establishes consistency, not trust in the supplied checkpoint.
//
// see draft-ietf-plants-merkle-tree-certs-08 section 4.4.3
// and draft-ietf-plants-merkle-tree-certs-08 appendix B.5
func VerifyMTCSubtreeConsistency(
	start, end, treeSize uint64,
	subtreeRoot, checkpointRoot []byte,
	proof [][]byte,
	hashAlgorithm iogocrypto.Hasher,
) error {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return err
	}

	hashSize := hashAlgorithm.Size()

	// the requested interval must be an aligned subtree contained
	// entirely within the checkpoint's issuance log
	if !mtcSubtree(start, end) ||
		end > treeSize ||
		treeSize > mtcLimit ||
		len(subtreeRoot) != hashSize ||
		len(checkpointRoot) != hashSize {
		return errMTC
	}

	// an empty subtree is consistent with any tree that contains
	// its position. its root is the hash of an empty byte sequence,
	// and no consistency proof hashes are required
	if start == end {
		emptyTreeHash := mtcSum(hashAlgorithm, nil)

		if len(proof) != 0 || !bytes.Equal(subtreeRoot, emptyTreeHash) {
			return errMTC
		}
		return nil
	}

	// every proof element must be a complete Merkle node hash.
	for _, proofHash := range proof {
		if len(proofHash) != hashSize {
			return errMTC
		}
	}

	// track the paths from the first subtree entry, the last subtree
	// entry, and the last entry in the complete tree.
	//
	// these correspond to fn, sn, and tn in the draft's algorithm
	subtreeFirstIndex := start
	subtreeLastIndex := end - 1
	treeLastIndex := treeSize - 1

	// find the starting node for consistency proof evaluation.
	//
	// if the subtree reaches the right edge of the complete tree,
	// its root already exists within that tree, even if it is not
	// a complete power-of-two subtree
	if subtreeLastIndex == treeLastIndex {
		for subtreeFirstIndex != subtreeLastIndex {
			subtreeFirstIndex >>= 1
			subtreeLastIndex >>= 1
			treeLastIndex >>= 1
		}
	} else {
		// otherwise, walk upward while the subtree's rightmost node
		// is a right child. this locates either the complete subtree
		// root or a smaller node shared with the complete tree
		for subtreeFirstIndex != subtreeLastIndex && subtreeLastIndex&1 != 0 {
			subtreeFirstIndex >>= 1
			subtreeLastIndex >>= 1
			treeLastIndex >>= 1
		}
	}

	// reconstruct two roots in parallel:
	//
	// reconstructedSubtreeRoot contains only the requested interval
	// reconstructedTreeRoot contains the entire checkpoint tree
	//
	// these correspond to fr and sr in the draft's algorithm
	reconstructedSubtreeRoot := subtreeRoot
	reconstructedTreeRoot := subtreeRoot

	// if the subtree root is not itself a node in the complete tree,
	// begin with the first proof hash instead. the remaining proof
	// hashes will reconstruct both roots from this shared node
	if subtreeFirstIndex != subtreeLastIndex {
		if len(proof) == 0 {
			return errMTC
		}

		startingNodeHash := proof[0]
		reconstructedSubtreeRoot = startingNodeHash
		reconstructedTreeRoot = startingNodeHash

		// consume the starting node so it is not processed twice
		proof = proof[1:]
	}

	// internal merkle nodes are hashed as HASH(0x01 || left || right).
	//
	// see rfc 9162 section 2.1.1
	hashParent := func(leftHash, rightHash []byte) []byte {
		return mtcSum(hashAlgorithm, []byte{0x01}, leftHash, rightHash)
	}

	for _, siblingHash := range proof {
		// additional proof hashes are invalid once the complete
		// tree root has been reached
		if treeLastIndex == 0 {
			return errMTC
		}

		// a right child or the rightmost node of an incomplete tree
		// must be combined with a sibling on its left
		if subtreeLastIndex&1 != 0 || subtreeLastIndex == treeLastIndex {
			// only incorporate the sibling into the subtree root
			// if the requested interval has not yet been reconstructed
			if subtreeFirstIndex < subtreeLastIndex {
				reconstructedSubtreeRoot = hashParent(
					siblingHash,
					reconstructedSubtreeRoot,
				)
			}

			// every proof hash contributes to the complete tree root
			reconstructedTreeRoot = hashParent(
				siblingHash,
				reconstructedTreeRoot,
			)

			// incomplete trees may omit levels along their right edge
			// skip those levels until reaching a node with a left sibling
			for subtreeLastIndex&1 == 0 {
				subtreeFirstIndex >>= 1
				subtreeLastIndex >>= 1
				treeLastIndex >>= 1
			}
		} else {
			// a sibling on the right is outside the requested subtree,
			// so it contributes only to the complete tree root
			reconstructedTreeRoot = hashParent(
				reconstructedTreeRoot,
				siblingHash,
			)
		}

		// advance all three positions to their parent nodes
		subtreeFirstIndex >>= 1
		subtreeLastIndex >>= 1
		treeLastIndex >>= 1
	}

	// verification succeeds only when the proof reaches the complete
	// tree root and both reconstructed hashes match their expected values.
	if treeLastIndex != 0 ||
		!bytes.Equal(reconstructedSubtreeRoot, subtreeRoot) ||
		!bytes.Equal(reconstructedTreeRoot, checkpointRoot) {
		return errMTC
	}

	return nil
}
