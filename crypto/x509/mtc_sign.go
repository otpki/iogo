package x509

import (
	"crypto"
	"encoding/binary"
	"fmt"
	"io"
	"reflect"
	"strconv"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// MTCSignatureAlgorithm validates and algo for a given key. Unspecified selects the key's default.
// SHA1/MD5 are explicitly refused for MTCs.
func MTCSignatureAlgorithm(public crypto.PublicKey, requested SignatureAlgorithm) (SignatureAlgorithm, error) {
	if mtcNilKey(public) {
		return 0, ErrUnsupportedAlgorithm
	}
	alg, _, err := signingParamsForPublicKey(public, requested)
	if err != nil {
		return 0, err
	}
	for _, detail := range signatureAlgorithmDetails {
		if detail.algo == alg && (detail.hash == crypto.SHA1 || detail.hash == crypto.MD5) {
			return 0, InsecureAlgorithmError(alg)
		}
	}
	if _, _, err := marshalPublicKey(public); err != nil {
		return 0, err
	}
	return alg, nil
}

// SignMTCMessage signs a subtree or checkpoint input and verifies the returned signature before returning
func SignMTCMessage(random io.Reader, signer crypto.Signer, algorithm SignatureAlgorithm, message []byte) ([]byte, error) {
	if mtcNilKey(signer) || random == nil {
		return nil, errMTC
	}
	alg, err := MTCSignatureAlgorithm(signer.Public(), algorithm)
	if err != nil {
		return nil, err
	}
	signature, err := signTBS(message, signer, alg, random)
	if err != nil {
		return nil, err
	}
	if len(signature) == 0 || len(signature) > mtcByteLimit {
		return nil, fmt.Errorf("x509: MTC cosignature exceeds its 16-bit length limit")
	}
	if err := checkSignature(alg, message, signature, signer.Public(), false); err != nil {
		return nil, fmt.Errorf("x509: invalid MTC signature returned by signer: %w", err)
	}
	return signature, nil
}

// MTCCosignedSubtree prepares data for the CA or external cosigner to sign that would authenticate
// a subtree containing certificates. these can be included directly in an MTC. once signed, it basically
// proves "i certify these entries"
func MTCCosignedSubtree(cosignerID, caID string, logNumber uint16, start, end uint64, hash []byte, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	// "timestamp MAY be zero, in which case no additional constraints are placed on start or end (beyond being a valid subtree)"
	return mtcCosignedSubtree(cosignerID, caID, logNumber, 0, start, end, hash, hashAlgorithm)
}

// MTCCosignedCheckpoint prepares data for the CA or external cosigner to sign that would authenticate the
// state of an issuance log at a particular point in time. once signed, it basically proves "this is the
// state of my log"
func MTCCosignedCheckpoint(cosignerID, caID string, logNumber uint16, timestamp, end uint64, hash []byte, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	hashAlgorithm, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	// "Subtree signatures can be used to sign timestamped log checkpoints by using a non-zero timestamp"
	if timestamp == 0 {
		return nil, errMTC
	}
	// "if timestamp is non-zero, the following MUST be true:
	//    * start MUST be zero.
	//    * end MUST be the size of the largest consistent tree that the cosigner has observed for the log."
	return mtcCosignedSubtree(cosignerID, caID, logNumber, timestamp, 0, end, hash, hashAlgorithm)
}

// mtcCosignedSubtree signs according to draft-ietf-plants-merkle-tree-certs-08 section 5.3.1
func mtcCosignedSubtree(cosignerID, caID string, logNumber uint16, timestamp, start, end uint64, hash []byte, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	// ensure we have a valid subtree
	if !mtcSubtree(start, end) || len(hash) != hashAlgorithm.Size() || logNumber == 0 {
		return nil, errMTC
	}

	// ensure we have valid cosigner ids
	if _, err := MTCCosignerID(cosignerID); err != nil {
		return nil, err
	}
	if _, err := MTCCosignerID(caID); err != nil {
		return nil, err
	}

	// from draft-ietf-plants-merkle-tree-certs-08 section 5.3.1
	name := "oid/1.3.6.1.4.1." + cosignerID
	// from draft-ietf-plants-merkle-tree-certs-08 section 5.2
	origin := "oid/1.3.6.1.4.1." + caID + ".0." + strconv.Itoa(int(logNumber))

	// the CosignedSubtree sets bounds of 8-bit address space
	if len(name) > 255 || len(origin) > 255 {
		return nil, errMTC
	}

	// from draft-ietf-plants-merkle-tree-certs-08 section 5.3.1
	b := append([]byte("subtree/v1\n\x00"), byte(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint64(b, timestamp)
	b = append(b, byte(len(origin)))
	b = append(b, origin...)
	b = binary.BigEndian.AppendUint64(b, start)
	b = binary.BigEndian.AppendUint64(b, end)
	return append(b, hash...), nil
}

func mtcNilKey(key any) bool {
	if key == nil {
		return true
	}
	v := reflect.ValueOf(key)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
