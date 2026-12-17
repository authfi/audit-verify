// Package pqsig is the only place the verifier touches an ML-DSA-65 implementation (FIPS 204, from
// github.com/cloudflare/circl). It verifies a signature under a context string; it signs only for tests that
// need a throwaway key.
package pqsig

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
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

// Sizes of an ML-DSA-87 public key, signature and key seed, in bytes.
const (
	PublicKeySize87 = mldsa87.PublicKeySize
	SignatureSize87 = mldsa87.SignatureSize
	SeedSize87      = mldsa87.SeedSize
)

// Verify87 is Verify for ML-DSA-87.
func Verify87(pub, msg, ctx, sig []byte) bool {
	if len(pub) != PublicKeySize87 || len(sig) != SignatureSize87 || len(ctx) > 255 {
		return false
	}
	var packed [PublicKeySize87]byte
	copy(packed[:], pub)
	var pk mldsa87.PublicKey
	pk.Unpack(&packed)
	return mldsa87.Verify(&pk, msg, ctx, sig)
}

// VerifyAlg verifies under the named algorithm, ML-DSA-65 or ML-DSA-87; any other name is not valid.
func VerifyAlg(alg string, pub, msg, ctx, sig []byte) bool {
	switch alg {
	case "ML-DSA-65":
		return Verify(pub, msg, ctx, sig)
	case "ML-DSA-87":
		return Verify87(pub, msg, ctx, sig)
	}
	return false
}

// PrivateKey87 is an ML-DSA-87 private key. Only tests with throwaway seeds hold one.
type PrivateKey87 = mldsa87.PrivateKey

// KeyFromSeed87 derives an ML-DSA-87 key pair from seed.
func KeyFromSeed87(seed [SeedSize87]byte) (pub []byte, priv *PrivateKey87) {
	pk, sk := mldsa87.NewKeyFromSeed(&seed)
	var packed [PublicKeySize87]byte
	pk.Pack(&packed)
	return packed[:], sk
}

// Sign87 signs msg under ctx without randomness.
func Sign87(priv *PrivateKey87, msg, ctx []byte) ([]byte, error) {
	sig := make([]byte, SignatureSize87)
	if err := mldsa87.SignTo(priv, msg, ctx, false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}
