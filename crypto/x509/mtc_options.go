package x509

import (
	"bytes"
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"slices"

	iogoCrypto "github.com/otpki/iogo/crypto"
)

// MTCOptions identifies how the merlke tree is constructed
// A nil options pointer or nil hash selects SHA256, and an
// empty AuthorityOID selects OIDMTCAuthoritySHA256
//
// draft-ietf-plants-merkle-tree-certs-08 only defines OIDs for
// SHA256. we technically allow any hash + custom OID to adapt
// to various private configurations, or for easy adaptation
// as new hashes are officially added.
type MTCOptions struct {
	Hash         iogoCrypto.Hasher
	AuthorityOID asn1.ObjectIdentifier
}

// MTCAuthority contains the parameters parsed from a critical MTC authority
// extension. Hash is determined by that extension's OID and the caller's
// recognized OID/hash mapping, not by the authority public key's default.
// SignatureAlgorithm is the cosignature algorithm in the extension, not the
// algorithm that signed the authority's own certificate. Serial bounds are
// inclusive and include the log number and leaf index.
type MTCAuthority struct {
	Hash               iogoCrypto.Hasher
	AuthorityOID       asn1.ObjectIdentifier
	SignatureAlgorithm SignatureAlgorithm
	MinSerial          uint64
	MaxSerial          uint64
}

// asn1 repr
type mtcAuthority struct {
	SigAlg               pkix.AlgorithmIdentifier
	MinSerial, MaxSerial *big.Int
}

func mtcOptions(opts *MTCOptions) (MTCOptions, error) {
	var out MTCOptions
	if opts != nil {
		out = *opts
	}
	// defaults to sha256
	hash, err := mtcHash(out.Hash)
	if err != nil {
		return MTCOptions{}, err
	}
	out.Hash = hash
	// if no custom oid was set, we must be using sha256
	if len(out.AuthorityOID) == 0 {
		if hash != crypto.SHA256 {
			return MTCOptions{}, fmt.Errorf("x509: a non SHA-256 MTC hash requires an authority extension OID")
		}
		out.AuthorityOID = OIDMTCAuthoritySHA256
	}
	// spot check to ensure our oid matches the hash
	if out.AuthorityOID.Equal(OIDMTCAuthoritySHA256) && hash != crypto.SHA256 {
		return MTCOptions{}, fmt.Errorf("x509: the standard MTC authority extension requires SHA-256")
	}
	if _, err := OIDFromASN1OID(out.AuthorityOID); err != nil {
		return MTCOptions{}, fmt.Errorf("x509: invalid MTC authority extension OID: %w", err)
	}
	out.AuthorityOID = slices.Clone(out.AuthorityOID)
	return out, nil
}

// MTCAuthorityExtension constructs a critical MTC authority extension using
// opts. The serial bounds are inclusive
func MTCAuthorityExtension(alg SignatureAlgorithm, minSerial, maxSerial uint64, opts *MTCOptions) (pkix.Extension, error) {
	options, err := mtcOptions(opts)
	if err != nil {
		return pkix.Extension{}, err
	}
	if minSerial < 1<<48 || minSerial > maxSerial {
		return pkix.Extension{}, errMTC
	}
	var ai pkix.AlgorithmIdentifier
	for _, d := range signatureAlgorithmDetails {
		if d.algo == alg {
			if d.hash == crypto.SHA1 || d.hash == crypto.MD5 {
				return pkix.Extension{}, InsecureAlgorithmError(alg)
			}
			ai = pkix.AlgorithmIdentifier{Algorithm: d.oid, Parameters: d.params}
			break
		}
	}
	if len(ai.Algorithm) == 0 {
		return pkix.Extension{}, ErrUnsupportedAlgorithm
	}
	b, err := asn1.Marshal(mtcAuthority{ai, new(big.Int).SetUint64(minSerial), new(big.Int).SetUint64(maxSerial)})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: options.AuthorityOID, Critical: true, Value: b}, nil
}

func ParseMTCAuthorityExtension(ext pkix.Extension, opts *MTCOptions) (*MTCAuthority, error) {
	options, err := mtcOptions(opts)
	if err != nil {
		return nil, err
	}
	if !ext.Id.Equal(options.AuthorityOID) || !ext.Critical {
		return nil, errMTC
	}
	var a mtcAuthority
	rest, err := asn1.Unmarshal(ext.Value, &a)
	if err != nil || len(rest) != 0 || a.MinSerial == nil || a.MaxSerial == nil || a.MinSerial.Sign() < 0 || a.MaxSerial.Sign() < 0 || a.MinSerial.BitLen() > 64 || a.MaxSerial.BitLen() > 64 || a.MinSerial.Uint64() < 1<<48 || a.MinSerial.Cmp(a.MaxSerial) > 0 {
		return nil, errMTC
	}
	canonical, err := asn1.Marshal(a)
	if err != nil || !bytes.Equal(canonical, ext.Value) {
		return nil, errMTC
	}
	alg := getSignatureAlgorithmFromAI(a.SigAlg)
	if alg == UnknownSignatureAlgorithm || alg.hashFunc() == crypto.SHA1 || alg.hashFunc() == crypto.MD5 {
		return nil, ErrUnsupportedAlgorithm
	}
	return &MTCAuthority{
		Hash: options.Hash, AuthorityOID: options.AuthorityOID,
		SignatureAlgorithm: alg, MinSerial: a.MinSerial.Uint64(), MaxSerial: a.MaxSerial.Uint64(),
	}, nil
}

// ParseMTCAuthority reads c's critical MTC extension and validates its CA
// constraints, name, and cosigner key/algorithm pairing
func ParseMTCAuthority(c *Certificate, opts *MTCOptions) (*MTCAuthority, error) {
	options, err := mtcOptions(opts)
	if err != nil {
		return nil, err
	}
	if c == nil || !c.BasicConstraintsValid || !c.IsCA || c.KeyUsage&KeyUsageCertSign == 0 {
		return nil, errMTC
	}
	raw, err := subjectBytes(c)
	if err != nil {
		return nil, err
	}
	if _, err := mtcNameID(raw); err != nil {
		return nil, err
	}
	var authority *MTCAuthority
	for _, ext := range c.Extensions {
		if ext.Id.Equal(OIDMTCAuthoritySHA256) && !ext.Id.Equal(options.AuthorityOID) {
			return nil, fmt.Errorf("x509: MTC authority extension conflicts with the expected OID")
		}
		if !ext.Id.Equal(options.AuthorityOID) {
			continue
		}
		if authority != nil {
			return nil, fmt.Errorf("x509: duplicate MTC authority extension")
		}
		authority, err = ParseMTCAuthorityExtension(ext, &options)
		if err != nil {
			return nil, err
		}
	}
	if authority == nil {
		return nil, fmt.Errorf("x509: missing critical MTC authority extension %s", options.AuthorityOID)
	}
	if _, err := MTCSignatureAlgorithm(c.PublicKey, authority.SignatureAlgorithm); err != nil {
		return nil, err
	}
	return authority, nil
}
