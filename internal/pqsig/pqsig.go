// Package pqsig is the only place the verifier touches an ML-DSA-65 implementation (FIPS 204, from
// github.com/cloudflare/circl). It verifies a signature under a context string; it signs only for tests that
// need a throwaway key.
package pqsig

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Sizes of an ML-DSA-65 public key, signature and key seed, in bytes.
const (
	PublicKeySize = mldsa65.PublicKeySize
	SignatureSize = mldsa65.SignatureSize
	SeedSize      = mldsa65.SeedSize
)

// Verify reports whether sig is a valid ML-DSA-65 signature of msg under ctx and the packed public key pub. A key
// or signature of the wrong length, or a context longer than 255 bytes, is not valid.
func Verify(pub, msg, ctx, sig []byte) bool {
	if len(pub) != PublicKeySize || len(sig) != SignatureSize || len(ctx) > 255 {
		return false
	}
	var packed [PublicKeySize]byte
	copy(packed[:], pub)
	var pk mldsa65.PublicKey
	pk.Unpack(&packed)
	return mldsa65.Verify(&pk, msg, ctx, sig)
}

// PrivateKey is an ML-DSA-65 private key. Only tests with throwaway seeds hold one.
type PrivateKey = mldsa65.PrivateKey

// KeyFromSeed derives a key pair from seed. A fixed seed gives the same key every time.
func KeyFromSeed(seed [SeedSize]byte) (pub []byte, priv *PrivateKey) {
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	var packed [PublicKeySize]byte
	pk.Pack(&packed)
	return packed[:], sk
}

// Sign signs msg under ctx without randomness, so the same inputs give the same signature.
func Sign(priv *PrivateKey, msg, ctx []byte) ([]byte, error) {
	sig := make([]byte, SignatureSize)
	if err := mldsa65.SignTo(priv, msg, ctx, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}
