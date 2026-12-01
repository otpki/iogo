package x509

import (
	"errors"
	"testing"
)

func TestMTCRevokedRanges(t *testing.T) {
	const first = uint64(1) << 48
	ranges := []MTCRevokedRange{
		{CAID: "32473.1", MinSerial: first + 2, MaxSerial: first + 4},
		{CAID: "32473.1", MinSerial: uint64(2) << 48, MaxSerial: ^uint64(0)},
	}
	for _, tc := range []struct {
		name, ca string
		serial   uint64
		revoked  bool
	}{
		{"before", "32473.1", first + 1, false},
		{"inclusive lower", "32473.1", first + 2, true},
		{"inside", "32473.1", first + 3, true},
		{"inclusive upper", "32473.1", first + 4, true},
		{"after", "32473.1", first + 5, false},
		{"other CA", "32473.2", first + 2, false},
		{"next log", "32473.1", uint64(2) << 48, true},
		{"max uint64", "32473.1", ^uint64(0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckMTCRevocation(tc.ca, tc.serial, ranges)
			if errors.Is(err, ErrMTCRevoked) != tc.revoked || (!tc.revoked && err != nil) {
				t.Fatalf("serial %d: %v", tc.serial, err)
			}
		})
	}
	if err := CheckMTCRevocation("32473.1", 0, []MTCRevokedRange{{CAID: "32473.1", MinSerial: 0, MaxSerial: ^uint64(0)}}); !errors.Is(err, ErrMTCRevoked) {
		t.Fatalf("full space: %v", err)
	}
}

func TestMTCRevokedRangeConfiguration(t *testing.T) {
	for _, ranges := range [][]MTCRevokedRange{
		{{CAID: "32473.1", MinSerial: 10, MaxSerial: 9}},
		{{CAID: "", MinSerial: 0, MaxSerial: 9}},
		{{CAID: "32473.01", MinSerial: 0, MaxSerial: 9}},
		{{CAID: "32473.1", MinSerial: 0, MaxSerial: 9}, {CAID: "bad", MinSerial: 0, MaxSerial: 9}},
	} {
		if err := CheckMTCRevocation("32473.1", 5, ranges); err == nil || errors.Is(err, ErrMTCRevoked) {
			t.Fatalf("invalid configuration accepted: %v", err)
		}
	}
	if err := CheckMTCRevocation("bad", 1, nil); err == nil {
		t.Fatal("invalid CA ID accepted")
	}
	if err := CheckMTCRevocation("32473.1", 1, nil); err != nil {
		t.Fatal(err)
	}
	// Overlap and unsorted input are harmless; policy is the union, not first-match.
	ranges := []MTCRevokedRange{{CAID: "32473.1", MinSerial: 8, MaxSerial: 12}, {CAID: "32473.1", MinSerial: 3, MaxSerial: 9}}
	if err := CheckMTCRevocation("32473.1", 5, ranges); !errors.Is(err, ErrMTCRevoked) {
		t.Fatal(err)
	}
}
