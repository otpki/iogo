package x509

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// These tests catch accidental SHA-256 fallback at every encoding and proof
// boundary, including when a replacement hash has the same digest length.
func TestMTCHashAgility(t *testing.T) {
	hashes := []iogocrypto.Hasher{
		crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA512_256,
		crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512,
		crypto.BLAKE2s_256, crypto.BLAKE2b_256, crypto.BLAKE2b_384,
		crypto.BLAKE2b_512, iogocrypto.SHAKE128, iogocrypto.SHAKE256,
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for n, h := range hashes {
		t.Run(h.String(), func(t *testing.T) {
			var oid asn1.ObjectIdentifier
			if h != crypto.SHA256 {
				oid = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 100, n + 1}
			}
			p := MTCOptions{Hash: h, AuthorityOID: oid}
			cert, parent := testMTCOptionsCertificate(t, p, key, PureEd25519)
			if err := VerifyMTCCertificate(cert, parent, &p); err != nil {
				t.Fatal(err)
			}
			if h != crypto.SHA256 && VerifyMTCCertificate(cert, parent, nil) == nil {
				t.Fatal("default verifier accepted an unconfigured private profile")
			}
			entry, err := MTCLogEntryFromCertificate(cert, nil, p.Hash)
			if err != nil {
				t.Fatal(err)
			}
			expiry, err := MTCLogEntryNotAfter(entry, p.Hash)
			if err != nil || !expiry.Equal(cert.NotAfter) {
				t.Fatalf("expiry: %v, %v", expiry, err)
			}
			digest := h.New()
			digest.Write([]byte{0})
			digest.Write(entry)
			leaf := testMTCLeafHash(t, entry, p.Hash)
			if !bytes.Equal(leaf, digest.Sum(nil)) {
				t.Fatal("wrong leaf hash")
			}
			sibling := testMTCLeafHash(t, []byte("another entry"), p.Hash)
			digest = h.New()
			digest.Write([]byte{1})
			digest.Write(leaf)
			digest.Write(sibling)
			root := digest.Sum(nil)
			got, err := EvaluateMTCInclusionProof(leaf, 0, 0, 2, [][]byte{sibling}, p.Hash)
			if err != nil || !bytes.Equal(got, root) {
				t.Fatalf("inclusion: %x, %v", got, err)
			}
			proof := &MTCProof{End: 2, InclusionProof: [][]byte{sibling}}
			wire, err := MarshalMTCProof(proof, p.Hash)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseMTCProof(wire, p.Hash)
			if err != nil || !bytes.Equal(parsed.InclusionProof[0], sibling) {
				t.Fatalf("proof: %v", err)
			}
			if _, err := EvaluateMTCInclusionProof(leaf[:len(leaf)-1], 0, 0, 2, [][]byte{sibling}, p.Hash); err == nil {
				t.Fatal("accepted wrong digest width")
			}
			if err := VerifyMTCSubtreeConsistency(0, 1, 2, leaf, root, [][]byte{sibling}, p.Hash); err != nil {
				t.Fatal(err)
			}
			relative, err := CreateMTCLandmarkCertificate(cert.Raw, &MTCProof{End: 1}, p.Hash)
			if err != nil {
				t.Fatal(err)
			}
			converted, err := ParseCertificate(relative)
			if err != nil {
				t.Fatal(err)
			}
			trusted := []MTCTrustedSubtree{{CAID: "32473.1", LogNumber: 1, End: 1, Root: leaf}}
			if err := VerifyMTCCertificateWithTrustedSubtrees(converted, parent, trusted, &p); err != nil {
				t.Fatal(err)
			}
			if VerifyMTCCertificate(converted, parent, &p) == nil {
				t.Fatal("relative certificate trusted without a root")
			}
			message, err := MTCCosignedCheckpoint("32473.1", "32473.1", 1, 1700000001, 1, leaf, p.Hash)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := SignMTCMessage(rand.Reader, key, PureEd25519, message)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyMTCCheckpoint(parent, 1, 1700000001, 1, leaf, sig, &p); err != nil {
				t.Fatal(err)
			}
			sig[0] ^= 1
			if VerifyMTCCheckpoint(parent, 1, 1700000001, 1, leaf, sig, &p) == nil {
				t.Fatal("accepted bad checkpoint")
			}
		})
	}
}

func TestMTCOptionsValidation(t *testing.T) {
	private := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 100}
	for _, h := range []iogocrypto.Hasher{crypto.MD5, crypto.SHA1, crypto.SHA224, crypto.SHA3_224, crypto.Hash(255)} {
		if _, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), &MTCOptions{Hash: h, AuthorityOID: private}); err == nil {
			t.Fatalf("accepted %v", h)
		}
	}
	for _, oid := range []asn1.ObjectIdentifier{nil, OIDMTCAuthoritySHA256, {3, 1}, {1}, {1, 2, -1}} {
		if _, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), &MTCOptions{Hash: crypto.SHA384, AuthorityOID: oid}); err == nil {
			t.Fatalf("accepted invalid hash/OID mapping %v", oid)
		}
	}
	ext, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), &MTCOptions{})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ParseMTCAuthorityExtension(ext, nil)
	if err != nil || authority.Hash != crypto.SHA256 || !authority.AuthorityOID.Equal(OIDMTCAuthoritySHA256) {
		t.Fatalf("zero options changed standard behavior: %+v, %v", authority, err)
	}
}

func testMTCLeafHash(t *testing.T, entry []byte, h iogocrypto.Hasher) []byte {
	t.Helper()
	leaf, err := MTCLeafHash(entry, h)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// Every algorithm in the shared X.509 signature table is exercised with a real
// key, so new iogo algorithms cannot silently remain unsupported by MTC.
func TestMTCSignatureFamilies(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[PublicKeyAlgorithm]crypto.Signer{RSA: rsaKey, ECDSA: ecKey, Ed25519: edKey}
	for _, detail := range signatureAlgorithmDetails {
		key := keys[detail.pubKeyAlgo]
		if key == nil || detail.hash == crypto.SHA1 || detail.hash == crypto.MD5 {
			continue
		}
		t.Run(detail.name, func(t *testing.T) {
			cert, parent := testMTCOptionsCertificate(t, MTCOptions{}, key, detail.algo)
			if err := VerifyMTCCertificate(cert, parent, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, parameter := range []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	} {
		t.Run(parameter.name, func(t *testing.T) {
			key, err := mldsa.GenerateKey(parameter.params)
			if err != nil {
				t.Fatal(err)
			}
			alg, err := MTCSignatureAlgorithm(key.Public(), UnknownSignatureAlgorithm)
			if err != nil {
				t.Fatal(err)
			}
			cert, parent := testMTCOptionsCertificate(t, MTCOptions{}, key, alg)
			if err := VerifyMTCCertificate(cert, parent, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, cs := range circlSchemes {
		t.Run(cs.scheme.Name(), func(t *testing.T) {
			_, key, err := cs.scheme.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			cert, parent := testMTCOptionsCertificate(t, MTCOptions{}, key, cs.sga)
			if err := VerifyMTCCertificate(cert, parent, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := MTCSignatureAlgorithm(ecKey.Public(), SHA256WithRSA); err == nil {
		t.Fatal("accepted mismatched key")
	}
	if _, err := MTCSignatureAlgorithm(rsaKey.Public(), SHA1WithRSA); err == nil {
		t.Fatal("accepted SHA-1")
	}
}

func testMTCOptionsCertificate(t *testing.T, p MTCOptions, signer crypto.Signer, alg SignatureAlgorithm) (*Certificate, *Certificate) {
	t.Helper()
	name, err := MTCName("32473.1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := asn1.Marshal(name.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	ext, err := MTCAuthorityExtension(alg, 1<<48, ^uint64(0), &p)
	if err != nil {
		t.Fatal(err)
	}
	parent := &Certificate{Subject: name, RawSubject: raw, PublicKey: signer.Public(), Extensions: []pkix.Extension{ext}, IsCA: true, BasicConstraintsValid: true, KeyUsage: KeyUsageCertSign}
	template := &Certificate{NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1800000000, 0), DNSNames: []string{"example.com"}}
	// Subject keys are deliberately independent of the cosigner algorithm.
	subject, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := MTCLogEntry(template, parent, subject, 1, 0, nil, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	message, err := MTCCosignedSubtree("32473.1", "32473.1", 1, 0, 1, testMTCLeafHash(t, entry, p.Hash), p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignMTCMessage(rand.Reader, signer, alg, message)
	if err != nil {
		t.Fatal(err)
	}
	id, err := MTCCosignerID("32473.1")
	if err != nil {
		t.Fatal(err)
	}
	der, err := CreateMTCCertificate(template, parent, subject, 1, 0, &MTCProof{End: 1, Signatures: []MTCCosignature{{CosignerID: id, Signature: signature}}}, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, parent
}

func TestMTCOptionsChainVerification(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := MTCOptions{Hash: crypto.SHA384, AuthorityOID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 101}}
	leaf, parent := testMTCOptionsCertificate(t, p, key, PureEd25519)
	parent.NotBefore, parent.NotAfter = leaf.NotBefore, leaf.NotAfter
	parent.SerialNumber = big.NewInt(1)
	parent.ExtraExtensions = parent.Extensions
	rootDER, err := CreateCertificate(rand.Reader, parent, parent, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := NewCertPool()
	roots.AddCert(root)
	opts := VerifyOptions{Roots: roots, CurrentTime: time.Unix(1750000000, 0), DNSName: "example.com", MTCOptions: []MTCOptions{p}}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatal(err)
	}
	opts.MTCOptions = nil
	if _, err := leaf.Verify(opts); err == nil {
		t.Fatal("private critical extension trusted without configuration")
	}
	opts.MTCOptions = []MTCOptions{p}
	root.UnhandledCriticalExtensions = append(root.UnhandledCriticalExtensions, asn1.ObjectIdentifier{1, 2, 3, 4})
	if _, err := leaf.Verify(opts); err == nil {
		t.Fatal("unrelated unknown critical extension was ignored")
	}
}

func TestMTCSelfSignedRootChecksItsProof(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name, err := MTCName("32473.90")
	if err != nil {
		t.Fatal(err)
	}
	ext, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	root := &Certificate{
		Subject: name, NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1800000000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: KeyUsageCertSign,
		PublicKey: key.Public(), ExtraExtensions: []pkix.Extension{ext},
	}
	entry, err := MTCLogEntry(root, root, key.Public(), 1, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	message, err := MTCCosignedSubtree("32473.90", "32473.90", 1, 0, 1, testMTCLeafHash(t, entry, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignMTCMessage(rand.Reader, key, PureEd25519, message)
	if err != nil {
		t.Fatal(err)
	}
	id, err := MTCCosignerID("32473.90")
	if err != nil {
		t.Fatal(err)
	}
	proof := &MTCProof{End: 1, Signatures: []MTCCosignature{{CosignerID: id, Signature: signature}}}
	der, err := CreateMTCCertificate(root, root, key.Public(), 1, 0, proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckSignatureFrom(parsed); err != nil {
		t.Fatal(err)
	}
	proof.Signatures[0].Signature[0] ^= 1
	der, err = CreateMTCCertificate(root, root, key.Public(), 1, 0, proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.CheckSignatureFrom(parsed) == nil {
		t.Fatal("accepted a forged self-signed MTC proof")
	}
}

func TestMTCRejectsNilSigningKeysAndWeakExtensions(t *testing.T) {
	var rsaKey *rsa.PublicKey
	var ecKey *ecdsa.PublicKey
	for _, key := range []crypto.PublicKey{nil, rsaKey, ecKey, ed25519.PublicKey(nil)} {
		if _, err := MTCSignatureAlgorithm(key, UnknownSignatureAlgorithm); err == nil {
			t.Fatal("accepted nil signing key")
		}
	}
	for _, algorithm := range []SignatureAlgorithm{MD5WithRSA, SHA1WithRSA, ECDSAWithSHA1} {
		if _, err := MTCAuthorityExtension(algorithm, 1<<48, ^uint64(0), nil); err == nil {
			t.Fatal("created a weak authority extension")
		}
	}
}
