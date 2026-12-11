package signer

import (
	"context"
	stdCrypto "crypto"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/otpki/iogo/crypto/x509"
)

// Implements Signer and MessageSigner
type ExtendedSigner struct {
	stdCrypto.Signer
}

func (e *ExtendedSigner) Sign(rand io.Reader, digest []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	if extendedOpts, ok := opts.(*x509.ExtendedSignerOpts); ok {
		if extendedOpts.IsExtended() {
			return extendedOpts.SignatureAlgorithm.GetSign()(e.Signer, rand, digest, opts)
		}
		return e.Signer.Sign(rand, digest, extendedOpts.SignerOpts)
	}
	return e.Signer.Sign(rand, digest, opts)
}

// Skips prehashing if opts.HashFunc or ExtendedHashFunc is crypto.Hash(0)
func (e *ExtendedSigner) SignMessage(rand io.Reader, msg []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	if extendedOpts, ok := opts.(*x509.ExtendedSignerOpts); ok {
		// Check if we skip because hash is 0
		if !extendedOpts.IsNilHash() {
			// Hash with either iogo or std, whichever is provided
			hasher := extendedOpts.GetHasher()
			if !hasher.Available() {
				return nil, fmt.Errorf("iogo-crypto: requested hash function unavailable: %s", hasher.String())
			}
			h := hasher.New()
			h.Write(msg)
			msg = h.Sum(nil)
		}
		// Sign the pre-hashed digest (or message if configured to skip)
		return e.Sign(rand, msg, opts)
	}
	return stdCrypto.SignMessage(e.Signer, rand, msg, opts)
}

// signContexter is implemented by signers that accept an operation context
// for digest input. crypto.Signer.Sign cannot carry one.
type signContexter interface {
	SignContext(ctx context.Context, digest []byte, opts stdCrypto.SignerOpts) ([]byte, error)
}

// messageSignContexter is implemented by signers that accept an operation
// context for complete-message input. crypto.MessageSigner.SignMessage cannot
// carry one.
type messageSignContexter interface {
	SignMessageContext(ctx context.Context, msg []byte, opts stdCrypto.SignerOpts) ([]byte, error)
}

// signContext delegates to the wrapped signer's SignContext when it accepts an
// operation context, otherwise it falls back to the context-free
// crypto.Signer contract like Sign.
func signContext(ctx context.Context, signer stdCrypto.Signer, digest []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	if cs, ok := signer.(signContexter); ok {
		return cs.SignContext(ctx, digest, opts)
	}
	return signer.Sign(rand.Reader, digest, opts)
}

// signMessageContext delegates to the wrapped signer's SignMessageContext when
// it accepts an operation context, otherwise it falls back to
// crypto.SignMessage like SignMessage.
func signMessageContext(ctx context.Context, signer stdCrypto.Signer, msg []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	if cs, ok := signer.(messageSignContexter); ok {
		return cs.SignMessageContext(ctx, msg, opts)
	}
	return stdCrypto.SignMessage(signer, rand.Reader, msg, opts)
}

// SignContext performs the same operation as Sign while honoring ctx when the
// wrapped signer accepts an operation context, for example for session
// acquisition or credential lookup. Signers without a context-aware Sign
// receive a context-free call exactly as Sign.
func (e *ExtendedSigner) SignContext(ctx context.Context, digest []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	if extendedOpts, ok := opts.(*x509.ExtendedSignerOpts); ok {
		if extendedOpts.IsExtended() {
			// The signFunc signature has no context parameter, so the context
			// rides a bound signer into the function's generic Sign fallback.
			return extendedOpts.SignatureAlgorithm.GetSign()(contextBound(e.Signer, ctx), rand.Reader, digest, opts)
		}
		return signContext(ctx, e.Signer, digest, extendedOpts.SignerOpts)
	}
	return signContext(ctx, e.Signer, digest, opts)
}

// SignMessageContext performs the same operation as SignMessage while
// honoring ctx when the wrapped signer accepts an operation context. Signers
// without a context-aware SignMessage receive a context-free call exactly as
// SignMessage.
// Skips prehashing if opts.HashFunc or ExtendedHashFunc is crypto.Hash(0)
func (e *ExtendedSigner) SignMessageContext(ctx context.Context, msg []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	if extendedOpts, ok := opts.(*x509.ExtendedSignerOpts); ok {
		// Check if we skip because hash is 0
		if !extendedOpts.IsNilHash() {
			// Hash with either iogo or std, whichever is provided
			hasher := extendedOpts.GetHasher()
			if !hasher.Available() {
				return nil, fmt.Errorf("iogo-crypto: requested hash function unavailable: %s", hasher.String())
			}
			h := hasher.New()
			h.Write(msg)
			msg = h.Sum(nil)
		}
		// Sign the pre-hashed digest (or message if configured to skip)
		return e.SignContext(ctx, msg, opts)
	}
	return signMessageContext(ctx, e.Signer, msg, opts)
}

// contextBoundSigner carries an operation context through context-free
// crypto.Signer and crypto.MessageSigner calls so context-aware
// implementations still receive it. SignatureAlgorithm sign functions unwrap
// it for native private key type assertions while continuing to sign through
// the wrapper.
type contextBoundSigner struct {
	stdCrypto.Signer
	ctx context.Context
}

func contextBound(signer stdCrypto.Signer, ctx context.Context) stdCrypto.Signer {
	return contextBoundSigner{Signer: signer, ctx: ctx}
}

// Unwrap returns the bound signer for native key type assertions.
func (s contextBoundSigner) Unwrap() stdCrypto.Signer { return s.Signer }

func (s contextBoundSigner) Sign(_ io.Reader, digest []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	return signContext(s.ctx, s.Signer, digest, opts)
}

func (s contextBoundSigner) SignMessage(_ io.Reader, msg []byte, opts stdCrypto.SignerOpts) ([]byte, error) {
	return signMessageContext(s.ctx, s.Signer, msg, opts)
}
