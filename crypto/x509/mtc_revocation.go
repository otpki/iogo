package x509

import (
	"fmt"
)

// ErrMTCRevoked means the serial falls in a "caller-trusted" revoked range
var ErrMTCRevoked = fmt.Errorf("x509: MTC serial is revoked")

// MTCRevokedRange denies serial numbers for one MTC CA, across log generations.
// Both bounds are inclusive, so MaxSerial can represent 2^64-1 without overflow.
// Serial numbers are (logNumber << 48) | leafIndex, not just leaf indices.
//
// These are relying-party policy (MTC draft section 7.5), not log entries.
// Obtain them from an authenticated policy source, independently of certificate
// presenters, and enforce the source's freshness and rollback protections.
// An empty list adds no restrictions beyond the authority certificate's bounds.
// Ranges do not replace individual CRL or OCSP checks.
type MTCRevokedRange struct {
	CAID      string
	MinSerial uint64
	MaxSerial uint64
}

// CheckMTCRevocation checks the union of ranges for caID. It performs no proof,
// PKIX, or certificate-level CRL/OCSP verification and does not fetch policy.
// overlapping and unsorted ranges are accepted
func CheckMTCRevocation(caID string, serial uint64, ranges []MTCRevokedRange) error {
	if _, err := MTCCosignerID(caID); err != nil {
		return fmt.Errorf("x509: invalid MTC CA ID: %w", err)
	}
	revoked := false
	for _, r := range ranges {
		if _, err := MTCCosignerID(r.CAID); err != nil {
			return fmt.Errorf("x509: invalid revoked-range CA ID: %w", err)
		}
		if r.MinSerial > r.MaxSerial {
			return fmt.Errorf("x509: revoked-range minimum exceeds maximum")
		}
		if r.CAID == caID && serial >= r.MinSerial && serial <= r.MaxSerial {
			revoked = true
		}
	}
	if revoked {
		return fmt.Errorf("%w: CA %s, serial %d", ErrMTCRevoked, caID, serial)
	}
	return nil
}
