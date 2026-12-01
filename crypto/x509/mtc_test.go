package x509

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"
)

func TestMTCStandalone(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	name, err := MTCName("32473.1")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := asn1.Marshal(name.ToRDNSequence())
	if hex.EncodeToString(raw) != "30143112301006082b060105050719030d0481fd5901" {
		t.Fatalf("name: %x", raw)
	}
	ext, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	parent := &Certificate{Subject: name, RawSubject: raw, PublicKey: pub, Extensions: []pkix.Extension{ext}, IsCA: true, BasicConstraintsValid: true, KeyUsage: KeyUsageCertSign}
	template := &Certificate{NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1800000000, 0), DNSNames: []string{"example.com"}}
	entry, err := MTCLogEntry(template, parent, pub, 1, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	msg, err := MTCCosignedSubtree("32473.1", "32473.1", 1, 0, 1, leaf[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := MTCCosignerID("32473.1")
	proof := &MTCProof{Start: 0, End: 1, Signatures: []MTCCosignature{{CosignerID: id, Signature: ed25519.Sign(key, msg)}}}
	der, err := CreateMTCCertificate(template, parent, pub, 1, 0, proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	got, err := MTCLogEntryFromCertificate(cert, nil, nil)
	if err != nil || !bytes.Equal(entry, got) {
		t.Fatalf("entry mismatch %v", err)
	}
	if err := VerifyMTCCertificate(cert, parent, nil); err != nil {
		t.Fatal(err)
	}
	der[len(der)-1] ^= 1
	cert, err = ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyMTCCertificate(cert, parent, nil); err == nil {
		t.Fatal("accepted corrupted cosignature")
	}
}

func TestMTCProofRejectsMalformed(t *testing.T) {
	a, _ := MTCCosignerID("1")
	p := &MTCProof{End: 1, Signatures: []MTCCosignature{{CosignerID: a}, {CosignerID: a}}}
	if _, err := MarshalMTCProof(p, nil); err == nil {
		t.Fatal("accepted duplicate signers")
	}
	p.Signatures = p.Signatures[:1]
	wire, err := MarshalMTCProof(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(wire); i++ {
		if _, err := ParseMTCProof(wire[:i], nil); err == nil {
			t.Fatalf("accepted truncated proof at %d", i)
		}
	}
	if _, err := ParseMTCProof(append(wire, 0), nil); err == nil {
		t.Fatal("accepted trailing bytes")
	}
	p.Start = 1
	p.End = 4
	if _, err := MarshalMTCProof(p, nil); err == nil {
		t.Fatal("accepted unaligned subtree")
	}
}

func TestMTCInclusionSubtrees(t *testing.T) {
	// Two leaves under the aligned subtree [4,6).
	left := sha256.Sum256([]byte{0, 'a'})
	right := sha256.Sum256([]byte{0, 'b'})
	expected := sha256.Sum256(append(append([]byte{1}, left[:]...), right[:]...))
	for _, tc := range []struct {
		index         uint64
		leaf, sibling []byte
	}{{4, left[:], right[:]}, {5, right[:], left[:]}} {
		got, err := EvaluateMTCInclusionProof(tc.leaf, tc.index, 4, 6, [][]byte{tc.sibling}, nil)
		if err != nil || !bytes.Equal(got, expected[:]) {
			t.Fatalf("index %d: %x %v", tc.index, got, err)
		}
		if _, err = EvaluateMTCInclusionProof(tc.leaf, tc.index, 4, 6, nil, nil); err == nil {
			t.Fatal("accepted missing sibling")
		}
		if _, err = EvaluateMTCInclusionProof(tc.leaf, tc.index, 4, 6, [][]byte{tc.sibling, tc.sibling}, nil); err == nil {
			t.Fatal("accepted extra sibling")
		}
	}
}

func TestMTCCheckpointTimestamp(t *testing.T) {
	hash := make([]byte, 32)
	zero, err := MTCCosignedSubtree("32473.1", "32473.1", 1, 0, 2, hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	timestamped, err := MTCCosignedCheckpoint("32473.1", "32473.1", 1, 1234, 2, hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	idlen := int(zero[12])
	offset := 13 + idlen
	if !bytes.Equal(zero[:offset], timestamped[:offset]) || binary.BigEndian.Uint64(timestamped[offset:offset+8]) != 1234 || !bytes.Equal(zero[offset+8:], timestamped[offset+8:]) {
		t.Fatal("incorrect timestamp signature input")
	}
}

func TestMTCAuthorityExtension(t *testing.T) {
	ext, err := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ParseMTCAuthorityExtension(ext, nil)
	if err != nil || authority.SignatureAlgorithm != PureEd25519 || authority.MinSerial != 1<<48 || authority.MaxSerial != ^uint64(0) {
		t.Fatalf("%+v %v", authority, err)
	}
	ext.Value = append(ext.Value, 0)
	if _, err = ParseMTCAuthorityExtension(ext, nil); err == nil {
		t.Fatal("accepted trailing DER")
	}
}

func TestMTCLogEntryNotAfter(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	name, _ := MTCName("32473.1")
	template := &Certificate{NotBefore: time.Unix(100, 0), NotAfter: time.Unix(200, 0)}
	entry, err := MTCLogEntry(template, &Certificate{Subject: name}, pub, 1, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expiry, err := MTCLogEntryNotAfter(entry, nil)
	if err != nil || !expiry.Equal(template.NotAfter) {
		t.Fatalf("%v %v", expiry, err)
	}
	for _, bad := range [][]byte{nil, entry[:len(entry)-1], append(bytes.Clone(entry), 0), {0, 0, 0, 2}, {0, 0, 0, 0, 1}} {
		if _, err := MTCLogEntryNotAfter(bad, nil); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	expiry, err = MTCLogEntryNotAfter([]byte{0, 0, 0, 0}, nil)
	if err != nil || !expiry.IsZero() {
		t.Fatalf("null entry %v %v", expiry, err)
	}
}
