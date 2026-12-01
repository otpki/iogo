package x509

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"
)

func TestMTCLandmarkSequence(t *testing.T) {
	now := time.Unix(100, 0)
	text := []byte("2\n10 200\n5 100\n0 0\n")
	seq, err := ParseMTCLandmarkSequence(text, now)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := MarshalMTCLandmarkSequence(seq, now)
	if err != nil || !bytes.Equal(encoded, text) {
		t.Fatalf("%q %v", encoded, err)
	}
	later := time.Unix(201, 0)
	if _, err := ParseMTCLandmarkSequence(encoded, later); err != nil {
		t.Fatalf("parsing after additional landmarks expired: %v", err)
	}
	if _, err := MarshalMTCLandmarkSequence(seq, later); err == nil {
		t.Fatal("published more than one expired landmark")
	}
	for _, bad := range []string{"2\n10 200\n5 100\n", "", "0\n", "0\n0 0", "0\n0 0\n\n", "0\n0 0 \n", "1\n2 100\n1 100\n", "1\n2 200\n0 0\n1 0\n", "2\n2 200\n2 0\n", "2\n2 0\n1 200\n", "0\n1 0\n", "281474976710656\n0 0\n", "1\n1 100\n0 100\n", "1\n1 200\n0 0\r\n"} {
		if _, err := ParseMTCLandmarkSequence([]byte(bad), now); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestMTCCoverSubtrees(t *testing.T) {
	left, right, err := MTCCoverSubtrees(5, 13)
	if err != nil || left != (MTCSubtreeRange{4, 8}) || right != (MTCSubtreeRange{8, 13}) {
		t.Fatalf("%v %v %v", left, right, err)
	}
	for end := uint64(0); end < 64; end++ {
		for start := uint64(0); start <= end; start++ {
			a, b, err := MTCCoverSubtrees(start, end)
			if err != nil || !mtcSubtree(a.Start, a.End) || !mtcSubtree(b.Start, b.End) || a.Start > start || a.End != b.Start || b.End != end {
				t.Fatalf("cover %d %d: %v %v %v", start, end, a, b, err)
			}
		}
	}
}

func TestMTCLandmarkCertificateTrustBinding(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	name, _ := MTCName("32473.1")
	raw, _ := asn1.Marshal(name.ToRDNSequence())
	ext, _ := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), nil)
	parent := &Certificate{Subject: name, RawSubject: raw, PublicKey: pub, Extensions: []pkix.Extension{ext}, IsCA: true, BasicConstraintsValid: true, KeyUsage: KeyUsageCertSign}
	template := &Certificate{NotBefore: time.Unix(100, 0), NotAfter: time.Unix(200, 0)}
	entry, _ := MTCLogEntry(template, parent, pub, 1, 0, nil, nil)
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	msg, _ := MTCCosignedSubtree("32473.1", "32473.1", 1, 0, 1, leaf[:], nil)
	id, _ := MTCCosignerID("32473.1")
	standalone, err := CreateMTCCertificate(template, parent, pub, 1, 0, &MTCProof{End: 1, Signatures: []MTCCosignature{{id, ed25519.Sign(key, msg)}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	relative, err := CreateMTCLandmarkCertificate(standalone, &MTCProof{End: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := ParseCertificate(standalone)
	cert, err := ParseCertificate(relative)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.RawTBSCertificate, old.RawTBSCertificate) {
		t.Fatal("changed TBS")
	}
	if err := VerifyMTCCertificate(cert, parent, nil); err == nil {
		t.Fatal("trusted unsigned certificate without trust")
	}
	trust := MTCTrustedSubtree{CAID: "32473.1", LogNumber: 1, End: 1, Root: leaf[:]}
	if err := VerifyMTCCertificateWithTrustedSubtrees(cert, parent, []MTCTrustedSubtree{trust}, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []MTCTrustedSubtree{{CAID: "32473.2", LogNumber: 1, End: 1, Root: leaf[:]}, {CAID: "32473.1", LogNumber: 2, End: 1, Root: leaf[:]}, {CAID: "32473.1", LogNumber: 1, End: 2, Root: leaf[:]}, {CAID: "32473.1", LogNumber: 1, End: 1, Root: make([]byte, 32)}} {
		if err := VerifyMTCCertificateWithTrustedSubtrees(cert, parent, []MTCTrustedSubtree{bad}, nil); err == nil {
			t.Fatal("accepted mismatched trust")
		}
	}
	if _, err := CreateMTCLandmarkCertificate(standalone, &MTCProof{Start: 1, End: 2}, nil); err == nil {
		t.Fatal("accepted wrong interval")
	}
	if _, err := CreateMTCLandmarkCertificate(standalone, &MTCProof{End: 1, Extensions: []MTCLogEntryExtension{{Type: 1}}}, nil); err == nil {
		t.Fatal("changed committed extensions")
	}
}

func TestMTCSubtreeConsistency(t *testing.T) {
	leaves := make([][]byte, 8)
	for i := range leaves {
		h := sha256.Sum256([]byte{0, byte(i)})
		leaves[i] = h[:]
	}
	branch := func(a, b []byte) []byte { h := sha256.Sum256(append(append([]byte{1}, a...), b...)); return h[:] }
	h01 := branch(leaves[0], leaves[1])
	h23 := branch(leaves[2], leaves[3])
	h45 := branch(leaves[4], leaves[5])
	h67 := branch(leaves[6], leaves[7])
	h03 := branch(h01, h23)
	h47 := branch(h45, h67)
	h07 := branch(h03, h47)
	cases := []struct {
		start, end, n uint64
		subtree, root []byte
		proof         [][]byte
	}{
		{0, 4, 4, h03, h03, nil},
		{2, 4, 4, h23, h03, [][]byte{h01}},
		{0, 3, 4, branch(h01, leaves[2]), h03, [][]byte{leaves[2], leaves[3], h01}},
		{4, 7, 8, branch(h45, leaves[6]), h07, [][]byte{leaves[6], leaves[7], h45, h03}},
	}
	for _, tc := range cases {
		if err := VerifyMTCSubtreeConsistency(tc.start, tc.end, tc.n, tc.subtree, tc.root, tc.proof, nil); err != nil {
			t.Fatalf("[%d,%d) n%d: %v", tc.start, tc.end, tc.n, err)
		}
		if err := VerifyMTCSubtreeConsistency(tc.start, tc.end, tc.n, tc.subtree, make([]byte, 32), tc.proof, nil); err == nil {
			t.Fatal("accepted wrong checkpoint root")
		}
		if err := VerifyMTCSubtreeConsistency(tc.start, tc.end, tc.n, make([]byte, 32), tc.root, tc.proof, nil); err == nil {
			t.Fatal("accepted wrong subtree root")
		}
		if len(tc.proof) > 0 {
			if err := VerifyMTCSubtreeConsistency(tc.start, tc.end, tc.n, tc.subtree, tc.root, tc.proof[:len(tc.proof)-1], nil); err == nil {
				t.Fatal("accepted truncated proof")
			}
		}
		extended := append(append([][]byte{}, tc.proof...), leaves[0])
		if err := VerifyMTCSubtreeConsistency(tc.start, tc.end, tc.n, tc.subtree, tc.root, extended, nil); err == nil {
			t.Fatal("accepted extra hash")
		}
	}
	empty := sha256.Sum256(nil)
	if err := VerifyMTCSubtreeConsistency(3, 3, 4, empty[:], h03, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMTCSubtreeConsistency(1, 3, 4, h01, h03, nil, nil); err == nil {
		t.Fatal("accepted unaligned subtree")
	}
}

func TestMTCCheckpointAuthentication(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	name, _ := MTCName("32473.1")
	raw, _ := asn1.Marshal(name.ToRDNSequence())
	ext, _ := MTCAuthorityExtension(PureEd25519, 1<<48, ^uint64(0), nil)
	parent := &Certificate{Subject: name, RawSubject: raw, PublicKey: pub, Extensions: []pkix.Extension{ext}, IsCA: true, BasicConstraintsValid: true, KeyUsage: KeyUsageCertSign}
	root := sha256.Sum256([]byte("checkpoint"))
	msg, _ := MTCCosignedCheckpoint("32473.1", "32473.1", 1, 100, 4, root[:], nil)
	sig := ed25519.Sign(key, msg)
	if err := VerifyMTCCheckpoint(parent, 1, 100, 4, root[:], sig, nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMTCCheckpoint(parent, 2, 100, 4, root[:], sig, nil); err == nil {
		t.Fatal("accepted wrong log")
	}
	if err := VerifyMTCCheckpoint(parent, 1, 101, 4, root[:], sig, nil); err == nil {
		t.Fatal("accepted wrong timestamp")
	}
	if err := VerifyMTCCheckpoint(parent, 1, 100, 5, root[:], sig, nil); err == nil {
		t.Fatal("accepted wrong size")
	}
	root[0] ^= 1
	if err := VerifyMTCCheckpoint(parent, 1, 100, 4, root[:], sig, nil); err == nil {
		t.Fatal("accepted wrong root")
	}
}
