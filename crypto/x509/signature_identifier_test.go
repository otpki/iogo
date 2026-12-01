package x509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestSignatureAlgorithmIdentifierForStatusSignatures(t *testing.T) {
	for _, tc := range []struct {
		algorithm SignatureAlgorithm
		oid       asn1.ObjectIdentifier
	}{
		{PureEd25519, asn1.ObjectIdentifier{1, 3, 101, 112}},
		{SHA256WithRSA, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}},
		{ECDSAWithSHA384, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}},
		{MLDSA44, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
	} {
		ai, err := tc.algorithm.AlgorithmIdentifier()
		if err != nil || !ai.Algorithm.Equal(tc.oid) {
			t.Fatalf("%s: %v, %v", tc.algorithm, ai, err)
		}
	}
	for _, algorithm := range []SignatureAlgorithm{SHA384WithRSAPSS, SLHDSAWithSHA128f, SLHDSAWithSHAKE128f} {
		ai, err := algorithm.AlgorithmIdentifier()
		if err != nil || getSignatureAlgorithmFromAI(ai) != algorithm {
			t.Fatalf("lost algorithm parameters for %s: %v", algorithm, err)
		}
	}
	if _, err := UnknownSignatureAlgorithm.AlgorithmIdentifier(); err == nil {
		t.Fatal("unknown signature algorithm accepted")
	}
}

func TestSignatureAlgorithmIdentifierDoesNotExposeMutableRegistry(t *testing.T) {
	ai, err := SHA256WithRSAPSS.AlgorithmIdentifier()
	if err != nil {
		t.Fatal(err)
	}
	ai.Algorithm[0] = 0
	if len(ai.Parameters.FullBytes) == 0 {
		t.Fatal("missing PSS parameters")
	}
	ai.Parameters.FullBytes[0] ^= 0xff
	again, err := SHA256WithRSAPSS.AlgorithmIdentifier()
	if err != nil || getSignatureAlgorithmFromAI(again) != SHA256WithRSAPSS {
		t.Fatalf("caller's mutation changed shared algorithm metadata: %v", err)
	}
}

func TestParseSignatureAlgorithmIdentifier(t *testing.T) {
	for _, alg := range []SignatureAlgorithm{PureEd25519, ECDSAWithSHA384, SHA256WithRSA, SHA384WithRSAPSS, MLDSA44, SLHDSAWithSHA128f, SLHDSAWithSHAKE128f} {
		ai, err := alg.AlgorithmIdentifier()
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseSignatureAlgorithmIdentifier(ai)
		if err != nil || got != alg {
			t.Fatalf("%s: got %v, %v", alg, got, err)
		}
	}
	ai, err := PureEd25519.AlgorithmIdentifier()
	if err != nil {
		t.Fatal(err)
	}
	ai.Parameters = asn1.NullRawValue
	if _, err := ParseSignatureAlgorithmIdentifier(ai); err == nil {
		t.Fatal("Ed25519 NULL parameters accepted")
	}
	if _, err := ParseSignatureAlgorithmIdentifier(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3, 999}}); err == nil {
		t.Fatal("unknown identifier accepted")
	}
	ai, err = SHA256WithRSAPSS.AlgorithmIdentifier()
	if err != nil {
		t.Fatal(err)
	}
	ai.Parameters = asn1.RawValue{}
	if _, err := ParseSignatureAlgorithmIdentifier(ai); err == nil {
		t.Fatal("PSS parameters silently defaulted")
	}
}
