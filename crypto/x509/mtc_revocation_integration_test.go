package x509

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

// A cached landmark root must not bypass a later revocation policy update.
func TestMTCRevocationAppliesToEveryProofForm(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []MTCOptions{
		{},
		{Hash: crypto.SHA384, AuthorityOID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 101}},
	} {
		leaf, parent := testMTCOptionsCertificate(t, options, key, PureEd25519)
		revoked := MTCRevokedRange{CAID: "32473.1", MinSerial: 1 << 48, MaxSerial: 1 << 48}
		if err := VerifyMTCCertificate(leaf, parent, &options); err != nil {
			t.Fatal(err)
		}
		if err := VerifyMTCCertificate(leaf, parent, &options, revoked); !errors.Is(err, ErrMTCRevoked) {
			t.Fatalf("standalone revocation: %v", err)
		}
		entry, err := MTCLogEntryFromCertificate(leaf, nil, options.Hash)
		if err != nil {
			t.Fatal(err)
		}
		root, err := MTCLeafHash(entry, options.Hash)
		if err != nil {
			t.Fatal(err)
		}
		trusted := []MTCTrustedSubtree{{CAID: "32473.1", LogNumber: 1, End: 1, Root: root}}
		der, err := CreateMTCLandmarkCertificate(leaf.Raw, &MTCProof{End: 1}, options.Hash)
		if err != nil {
			t.Fatal(err)
		}
		relative, err := ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyMTCCertificateWithTrustedSubtrees(relative, parent, trusted, &options); err != nil {
			t.Fatal(err)
		}
		if err := VerifyMTCCertificateWithTrustedSubtrees(relative, parent, trusted, &options, revoked); !errors.Is(err, ErrMTCRevoked) {
			t.Fatalf("cached subtree bypassed revocation: %v", err)
		}
		parent.NotBefore, parent.NotAfter = leaf.NotBefore, leaf.NotAfter
		parent.SerialNumber = big.NewInt(1)
		parent.ExtraExtensions = parent.Extensions
		rootDER, err := CreateCertificate(rand.Reader, parent, parent, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		authority, err := ParseCertificate(rootDER)
		if err != nil {
			t.Fatal(err)
		}
		roots := NewCertPool()
		roots.AddCert(authority)
		opts := VerifyOptions{Roots: roots, CurrentTime: time.Unix(1750000000, 0), DNSName: "example.com", MTCOptions: []MTCOptions{options}}
		if _, err := leaf.Verify(opts); err != nil {
			t.Fatal(err)
		}
		opts.MTCRevokedRanges = []MTCRevokedRange{revoked}
		if _, err := leaf.Verify(opts); !errors.Is(err, ErrMTCRevoked) {
			t.Fatalf("chain revocation: %v", err)
		}
		opts.MTCTrustedSubtrees = trusted
		if _, err := relative.Verify(opts); !errors.Is(err, ErrMTCRevoked) {
			t.Fatalf("relative chain revocation: %v", err)
		}
		// The direct trust-anchor shortcut normally skips signature building.
		direct := NewCertPool()
		direct.AddCert(leaf)
		opts.Roots = direct
		if _, err := leaf.Verify(opts); !errors.Is(err, ErrMTCRevoked) {
			t.Fatalf("direct trust bypassed revocation: %v", err)
		}
		opts.MTCRevokedRanges[0].CAID = "32473.2"
		if _, err := leaf.Verify(opts); err != nil {
			t.Fatalf("another CA's policy affected leaf: %v", err)
		}
	}
}
