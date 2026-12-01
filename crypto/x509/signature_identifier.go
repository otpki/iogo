package x509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

func (algo SignatureAlgorithm) AlgorithmIdentifier() (pkix.AlgorithmIdentifier, error) {
	for _, detail := range signatureAlgorithmDetails {
		if detail.algo != algo {
			continue
		}
		ai := pkix.AlgorithmIdentifier{
			Algorithm:  append(asn1.ObjectIdentifier(nil), detail.oid...),
			Parameters: detail.params,
		}
		ai.Parameters.Bytes = append([]byte(nil), detail.params.Bytes...)
		ai.Parameters.FullBytes = append([]byte(nil), detail.params.FullBytes...)
		return ai, nil
	}
	return pkix.AlgorithmIdentifier{}, ErrUnsupportedAlgorithm
}

func ParseSignatureAlgorithmIdentifier(identifier pkix.AlgorithmIdentifier) (SignatureAlgorithm, error) {
	der, err := asn1.Marshal(identifier)
	if err != nil {
		return UnknownSignatureAlgorithm, err
	}
	var parsed pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		return UnknownSignatureAlgorithm, err
	}
	algorithm := getSignatureAlgorithmFromAI(parsed)
	if algorithm == UnknownSignatureAlgorithm {
		return algorithm, ErrUnsupportedAlgorithm
	}
	return algorithm, nil
}
