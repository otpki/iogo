package x509

import (
	"crypto"
	"fmt"

	iogocrypto "github.com/otpki/iogo/crypto"
)

func MTCHashByName(name string) (iogocrypto.Hasher, error) {
	for _, h := range []iogocrypto.Hasher{
		crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA512_256,
		crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512,
		crypto.BLAKE2s_256, crypto.BLAKE2b_256, crypto.BLAKE2b_384,
		crypto.BLAKE2b_512, iogocrypto.SHAKE128, iogocrypto.SHAKE256,
	} {
		if h.String() == name && h.Available() {
			return h, nil
		}
	}
	return nil, fmt.Errorf("x509: unsupported MTC tree hash %q", name)
}

func mtcHash(h iogocrypto.Hasher) (iogocrypto.Hasher, error) {
	if h == nil {
		h = crypto.SHA256
	}
	switch v := h.(type) {
	case crypto.Hash:
		if v != crypto.SHA256 && v != crypto.SHA384 && v != crypto.SHA512 && v != crypto.SHA512_256 &&
			v != crypto.SHA3_256 && v != crypto.SHA3_384 && v != crypto.SHA3_512 &&
			v != crypto.BLAKE2s_256 && v != crypto.BLAKE2b_256 && v != crypto.BLAKE2b_384 && v != crypto.BLAKE2b_512 {
			return nil, fmt.Errorf("x509: unsupported MTC tree hash %v", h)
		}
	case iogocrypto.Hash:
		if v != iogocrypto.SHAKE128 && v != iogocrypto.SHAKE256 {
			return nil, ErrUnsupportedAlgorithm
		}
	default:
		return nil, ErrUnsupportedAlgorithm
	}
	if !h.Available() {
		return nil, fmt.Errorf("x509: MTC tree hash %v is unavailable", h)
	}
	return h, nil
}

func mtcSum(h iogocrypto.Hasher, parts ...[]byte) []byte {
	digest := h.New()
	for _, part := range parts {
		_, _ = digest.Write(part)
	}
	return digest.Sum(nil)
}

// MTCLeafHash hashes a log entry including the "leaf domain separator". hashAlgorithm is the tree
// hash, not the cosigner's signature hash. nil select SHA256
func MTCLeafHash(entry []byte, hashAlgorithm iogocrypto.Hasher) ([]byte, error) {
	h, err := mtcHash(hashAlgorithm)
	if err != nil {
		return nil, err
	}
	return mtcSum(h, []byte{mtcLeafPrefix}, entry), nil
}
