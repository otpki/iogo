package x509

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"hash"
	"testing"

	iogocrypto "github.com/otpki/iogo/crypto"
)

// Recognizing an extension is library configuration, not deployment policy.
// OTPKI, rather than x509, requires operator-owned private-enterprise OIDs.
func TestMTCOptionsAllowAssignedNonEnterpriseOID(t *testing.T) {
	opts := MTCOptions{Hash: crypto.SHA384, AuthorityOID: asn1.ObjectIdentifier{1, 2, 3, 4}}
	ext, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), &opts)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ParseMTCAuthorityExtension(ext, &opts)
	if err != nil {
		t.Fatal(err)
	}
	if authority.Hash != crypto.SHA384 || authority.SignatureAlgorithm != PureEd25519 || authority.MinSerial != 1<<48 || authority.MaxSerial != ^uint64(0) {
		t.Fatalf("wrong authority parameters: %+v", authority)
	}
	// Parsed state and encoded output must not borrow the caller's OID slice.
	opts.AuthorityOID[3]++
	if !authority.AuthorityOID.Equal(asn1.ObjectIdentifier{1, 2, 3, 4}) || !ext.Id.Equal(authority.AuthorityOID) {
		t.Fatal("mutating options changed parsed authority or encoded extension")
	}
}

func TestMTCVerificationUsesCertificateSignatureParameters(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The key default is SHA-256, but this authority explicitly uses SHA-384.
	opts := MTCOptions{}
	leaf, parent := testMTCOptionsCertificate(t, opts, key, ECDSAWithSHA384)
	authority, err := ParseMTCAuthority(parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authority.SignatureAlgorithm != ECDSAWithSHA384 || authority.Hash != crypto.SHA256 {
		t.Fatalf("ignored certificate parameters: %+v", authority)
	}
	if err := VerifyMTCCertificate(leaf, parent, nil); err != nil {
		t.Fatal(err)
	}
	// Changing just the authority's signature parameters must invalidate proof.
	wrong, err := MTCAuthorityExtension(ECDSAWithSHA256, 1<<48, ^uint64(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	parent.Extensions = []pkix.Extension{wrong}
	if VerifyMTCCertificate(leaf, parent, nil) == nil {
		t.Fatal("ignored changed cosignature algorithm")
	}
}

func TestMTCVerificationRequiresTrustedOIDMapping(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := MTCOptions{Hash: crypto.SHA384, AuthorityOID: asn1.ObjectIdentifier{1, 2, 3, 4}}
	leaf, parent := testMTCOptionsCertificate(t, opts, key, PureEd25519)
	if VerifyMTCCertificate(leaf, parent, nil) == nil {
		t.Fatal("unknown critical authority OID was guessed")
	}
	if err := VerifyMTCCertificate(leaf, parent, &opts); err != nil {
		t.Fatal(err)
	}
	wrong := opts
	wrong.Hash = crypto.SHA512
	if VerifyMTCCertificate(leaf, parent, &wrong) == nil {
		t.Fatal("accepted incorrect OID/hash mapping")
	}
	wrong.Hash = crypto.SHA3_384
	if VerifyMTCCertificate(leaf, parent, &wrong) == nil {
		t.Fatal("accepted different hash with the same digest width")
	}
	wrong.Hash = crypto.SHA384
	wrong.AuthorityOID = asn1.ObjectIdentifier{1, 2, 3, 5}
	if VerifyMTCCertificate(leaf, parent, &wrong) == nil {
		t.Fatal("ignored configured authority OID")
	}

	// Certificate-derived parameters must be unambiguous even for direct checks.
	standard, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	parent.Extensions = append(parent.Extensions, standard)
	if VerifyMTCCertificate(leaf, parent, &opts) == nil {
		t.Fatal("accepted two recognized authority extensions")
	}
}

func TestMTCOptionsRejectConflictingMappings(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := MTCOptions{Hash: crypto.SHA384, AuthorityOID: asn1.ObjectIdentifier{1, 2, 3, 4}}
	_, parent := testMTCOptionsCertificate(t, opts, key, PureEd25519)
	wrong := opts
	wrong.Hash = crypto.SHA512
	if _, err := mtcAuthorityFromCertificate(parent, []MTCOptions{opts, wrong}); err == nil {
		t.Fatal("same OID was mapped to two hashes")
	}
	wrong = MTCOptions{Hash: crypto.SHA384, AuthorityOID: OIDMTCAuthoritySHA256}
	if _, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), &wrong); err == nil {
		t.Fatal("standard SHA-256 OID was rebound")
	}
	parent.Extensions = append(parent.Extensions, parent.Extensions[0])
	if _, err := ParseMTCAuthority(parent, &opts); err == nil {
		t.Fatal("duplicate authority extension accepted")
	}
}

func TestMTCHashingDoesNotRequireAuthorityOID(t *testing.T) {
	got, err := MTCLeafHash([]byte("entry"), crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	h := crypto.SHA384.New()
	h.Write([]byte{0})
	h.Write([]byte("entry"))
	if !bytes.Equal(got, h.Sum(nil)) {
		t.Fatal("wrong leaf hash")
	}
	proof := &MTCProof{End: 2, InclusionProof: [][]byte{got}}
	encoded, err := MarshalMTCProof(proof, crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseMTCProof(encoded, crypto.SHA384)
	if err != nil || !bytes.Equal(decoded.InclusionProof[0], got) {
		t.Fatalf("proof: %v", err)
	}
	if _, err := MTCLeafHash(nil, crypto.MD5); err == nil {
		t.Fatal("weak hash accepted")
	}
	defaults, err := MTCLeafHash([]byte("entry"), nil)
	if err != nil {
		t.Fatal(err)
	}
	standard, err := MTCLeafHash([]byte("entry"), crypto.SHA256)
	if err != nil || !bytes.Equal(defaults, standard) {
		t.Fatal("nil hash changed SHA-256 behavior")
	}
}
func TestProofWireFormats(t *testing.T) {
	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA512_256} {
		t.Run(h.String(), func(t *testing.T) {
			left, err := MTCLeafHash([]byte("a"), h)
			if err != nil {
				t.Fatal(err)
			}
			right, err := MTCLeafHash([]byte("b"), h)
			if err != nil {
				t.Fatal(err)
			}
			digest := h.New()
			digest.Write([]byte{1})
			digest.Write(left)
			digest.Write(right)
			root := digest.Sum(nil)
			got, err := EvaluateMTCInclusionProof(left, 0, 0, 2, [][]byte{right}, h)
			if err != nil || !bytes.Equal(root, got) {
				t.Fatalf("inclusion: %x %v", got, err)
			}
			if err := VerifyMTCSubtreeConsistency(0, 1, 2, left, root, [][]byte{right}, h); err != nil {
				t.Fatal(err)
			}
			proof := &MTCProof{End: 2, InclusionProof: [][]byte{right}}
			wire, err := MarshalMTCProof(proof, h)
			if err != nil {
				t.Fatal(err)
			}
			expected := append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, byte(h.Size())}, right...)
			expected = append(expected, 0, 0, 0)
			if !bytes.Equal(wire, expected) {
				t.Fatalf("wire changed: %x != %x", wire, expected)
			}
			parsed, err := ParseMTCProof(wire, h)
			if err != nil || !bytes.Equal(parsed.InclusionProof[0], right) {
				t.Fatalf("parse: %v", err)
			}
			if _, err := ParseMTCProof(wire[:len(wire)-1], h); err == nil {
				t.Fatal("accepted truncation")
			}
			message, err := MTCCosignedSubtree("32473.1", "32473.1", 1, 0, 2, root, h)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasSuffix(message, root) {
				t.Fatal("wrong signing input")
			}
		})
	}
	// A standard single-leaf proof has no hash nodes, so its bytes cannot depend
	// on hash choice. This fixture is independent of the production encoder.
	want, _ := hex.DecodeString("00000000000000000000000000010000000000")
	got, err := MarshalMTCProof(&MTCProof{End: 1}, nil)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("default wire: %x %v", got, err)
	}
}

type lookalikeHash struct{}

func (*lookalikeHash) String() string { return "SHA-256" }

func (*lookalikeHash) Size() int { panic("unvalidated hash used") }

func (*lookalikeHash) Available() bool { panic("unvalidated hash used") }

func (*lookalikeHash) New() hash.Hash { panic("unvalidated hash used") }

func TestHashInputsFailWithoutPanicking(t *testing.T) {
	var typedNil *lookalikeHash
	for _, h := range []iogocrypto.Hasher{typedNil, &lookalikeHash{}, crypto.Hash(255), crypto.MD5, crypto.SHA1} {
		if _, err := MTCLeafHash(nil, h); err == nil {
			t.Fatal("invalid hash accepted")
		}
		if _, err := ParseMTCProof(nil, h); err == nil {
			t.Fatal("invalid proof hash accepted")
		}
	}
}
