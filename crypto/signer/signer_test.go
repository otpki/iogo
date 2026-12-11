package signer_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"hash"
	"io"
	"testing"

	iogoCrypto "github.com/otpki/iogo/crypto"
	iogoRsa "github.com/otpki/iogo/crypto/rsa"
	"github.com/otpki/iogo/crypto/signer"
	"github.com/otpki/iogo/crypto/x509"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rsaMessageSigner struct {
	key *rsa.PrivateKey
}

func (ms *rsaMessageSigner) Public() crypto.PublicKey { return ms.Public() }

func (ms *rsaMessageSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
		return rsa.SignPSS(rand, ms.key, opts.HashFunc(), digest, pssOpts)
	}
	return rsa.SignPKCS1v15(rand, ms.key, opts.HashFunc(), digest)
}

func (ms *rsaMessageSigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	h := opts.HashFunc().New()
	h.Write(msg)
	tbs := h.Sum(nil)
	return rsa.SignPKCS1v15(rand, ms.key, opts.HashFunc(), tbs)
}

type ecdsaMessageSigner struct {
	key *ecdsa.PrivateKey
}

func (ms *ecdsaMessageSigner) Public() crypto.PublicKey { return ms.Public() }

func (ms *ecdsaMessageSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return ecdsa.SignASN1(rand, ms.key, digest)
}

func (ms *ecdsaMessageSigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	h := opts.HashFunc().New()
	h.Write(msg)
	tbs := h.Sum(nil)
	return ecdsa.SignASN1(rand, ms.key, tbs)
}

type mldsaMessageSigner struct {
	key *mldsa.PrivateKey
}

func (ms *mldsaMessageSigner) Public() crypto.PublicKey { return ms.Public() }

func (ms *mldsaMessageSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return nil, errors.New("unimplemented")
}

func (ms *mldsaMessageSigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return ms.key.Sign(rand, msg, opts)
}

func TestMessageSignerExtension(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	data := []byte("wow some data")
	tests := []struct {
		signer crypto.MessageSigner
		opts   crypto.SignerOpts
		data   []byte
	}{
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts:   x509.SHA256WithRSA.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts:   x509.SHA256WithRSAPSS.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.SHAKE128WithRSAPSS,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.SHAKE256WithRSAPSS,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts:   x509.ECDSAWithSHA256.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts:   x509.ECDSAWithSHA512.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.ECDSAWithSHAKE128,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.ECDSAWithSHAKE256,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: mldsaKey},
			opts:   x509.NewSignerOpts(x509.MLDSA44),
			data:   data,
		},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("TestExtendedMessageSigner:Key:%T;SignOpts:%T", tc.signer, tc.opts), func(t *testing.T) {
			t.Parallel()
			sig, err := tc.signer.SignMessage(rand.Reader, append([]byte{}, data...), tc.opts)
			require.NoError(t, err)
			assert.NotEmpty(t, sig)
		})
	}
}

func TestSignerExtension(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	data := []byte("wow some data")
	tests := []struct {
		signer crypto.Signer
		opts   crypto.SignerOpts
		data   []byte
	}{
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts:   x509.SHA256WithRSA.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts:   x509.SHA256WithRSAPSS.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.SHAKE128WithRSAPSS,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: rsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.SHAKE256WithRSAPSS,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts:   x509.ECDSAWithSHA256.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts:   x509.ECDSAWithSHA512.GetHashFunc(),
			data:   data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.ECDSAWithSHAKE128,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: ecdsaKey},
			opts: &x509.ExtendedSignerOpts{
				SignatureAlgorithm: x509.ECDSAWithSHAKE256,
			},
			data: data,
		},
		{
			signer: &signer.ExtendedSigner{Signer: mldsaKey},
			opts:   x509.NewSignerOpts(x509.MLDSA44),
			data:   data,
		},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("TestExtendedSigner:Key:%T;SignOpts:%T", tc.signer, tc.opts), func(t *testing.T) {
			t.Parallel()
			digest := hashData(tc.opts, data)
			doSign(t, tc.signer, tc.opts, digest)
		})
	}

}

func doSign(t *testing.T, signer crypto.Signer, opts crypto.SignerOpts, digest []byte) {
	t.Helper()
	sig, err := signer.Sign(rand.Reader, digest, opts)
	require.NoError(t, err)
	assert.NotEmpty(t, sig)
}

func hashData(opts crypto.SignerOpts, data []byte) []byte {
	// No opts, therefore no prehash
	if opts == nil {
		return data
	}
	var h hash.Hash
	if opts.HashFunc().Available() {
		h = opts.HashFunc().New()
	}
	if extendedOpts, ok := opts.(*x509.ExtendedSignerOpts); ok && extendedOpts.IsExtended() {
		h = extendedOpts.ExtendedHashFunc().New()
	}
	// No prehash
	if h == nil {
		return data
	}
	h.Write(data)
	return h.Sum(nil)
}

// ctxRecordingSigner records the context delivered to its context-aware
// signing methods, proving the operation context reaches the wrapped signer
// instead of being dropped at the crypto.Signer boundary.
type ctxRecordingSigner struct {
	pub  crypto.PublicKey
	ctx  context.Context
	opts crypto.SignerOpts
}

func (s *ctxRecordingSigner) Public() crypto.PublicKey { return s.pub }

func (s *ctxRecordingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("context-free Sign called")
}

func (s *ctxRecordingSigner) SignMessage(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("context-free SignMessage called")
}

func (s *ctxRecordingSigner) SignContext(ctx context.Context, _ []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.ctx, s.opts = ctx, opts
	return []byte{0x01}, nil
}

func (s *ctxRecordingSigner) SignMessageContext(ctx context.Context, _ []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.ctx, s.opts = ctx, opts
	return []byte{0x02}, nil
}

type ctxTestKey struct{}

// Context-aware wrapped signers receive the operation context from
// SignContext and SignMessageContext, including through the extended
// signature algorithm sign functions' generic Sign fallback.
func TestExtendedSignerContextPropagation(t *testing.T) {
	ctx := context.WithValue(t.Context(), ctxTestKey{}, "operation")

	t.Run("SignContext", func(t *testing.T) {
		recorder := &ctxRecordingSigner{}
		es := &signer.ExtendedSigner{Signer: recorder}
		sig, err := es.SignContext(ctx, make([]byte, 32), crypto.SHA256)
		require.NoError(t, err)
		assert.NotEmpty(t, sig)
		assert.Equal(t, "operation", recorder.ctx.Value(ctxTestKey{}))
	})

	t.Run("SignMessageContext", func(t *testing.T) {
		recorder := &ctxRecordingSigner{}
		es := &signer.ExtendedSigner{Signer: recorder}
		sig, err := es.SignMessageContext(ctx, []byte("message"), crypto.SHA256)
		require.NoError(t, err)
		assert.NotEmpty(t, sig)
		assert.Equal(t, "operation", recorder.ctx.Value(ctxTestKey{}))
	})

	t.Run("ExtendedOpts", func(t *testing.T) {
		recorder := &ctxRecordingSigner{}
		es := &signer.ExtendedSigner{Signer: recorder}
		opts := &x509.ExtendedSignerOpts{SignatureAlgorithm: x509.SHAKE256WithRSAPSS}
		sig, err := es.SignMessageContext(ctx, []byte("message"), opts)
		require.NoError(t, err)
		assert.NotEmpty(t, sig)
		assert.Equal(t, "operation", recorder.ctx.Value(ctxTestKey{}))
		gotOpts, ok := recorder.opts.(*x509.ExtendedSignerOpts)
		require.True(t, ok)
		assert.Equal(t, x509.SHAKE256WithRSAPSS, gotOpts.SignatureAlgorithm)
	})
}

// Wrapped native keys must keep their algorithm fast paths when signed
// through the context-bound adapter.
func TestExtendedSignerContextNativeKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	msg := []byte("message")

	rsaSig, err := (&signer.ExtendedSigner{Signer: rsaKey}).SignContext(t.Context(), msg,
		&x509.ExtendedSignerOpts{SignatureAlgorithm: x509.SHAKE256WithRSAPSS})
	require.NoError(t, err)
	hashed, err := iogoCrypto.DoHash(iogoCrypto.SHAKE256, msg)
	require.NoError(t, err)
	require.NoError(t, iogoRsa.VerifyPSS(&rsaKey.PublicKey, hashed, rsaSig, iogoCrypto.SHAKE256.New, 0))

	ecdsaSig, err := (&signer.ExtendedSigner{Signer: ecdsaKey}).SignContext(t.Context(), msg,
		&x509.ExtendedSignerOpts{SignatureAlgorithm: x509.ECDSAWithSHAKE256})
	require.NoError(t, err)
	require.True(t, ecdsa.VerifyASN1(&ecdsaKey.PublicKey, hashed, ecdsaSig))
}

// Signers without context-aware methods keep working through the
// context-free crypto.Signer contract.
func TestExtendedSignerContextFallback(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	sig, err := (&signer.ExtendedSigner{Signer: &rsaMessageSigner{key: rsaKey}}).SignMessageContext(
		t.Context(), []byte("message"), crypto.SHA256)
	require.NoError(t, err)
	assert.NotEmpty(t, sig)

	sig, err = (&signer.ExtendedSigner{Signer: rsaKey}).SignContext(
		t.Context(), make([]byte, 32), crypto.SHA256)
	require.NoError(t, err)
	assert.NotEmpty(t, sig)
}
