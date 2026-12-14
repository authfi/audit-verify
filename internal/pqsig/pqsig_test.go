package pqsig

import (
	"bytes"
	"testing"
)

func TestSignAndVerifyUnderAContext(t *testing.T) {
	pub, priv := KeyFromSeed([SeedSize]byte{1})
	msg, ctx := []byte("a message"), []byte("authfi/audit-head/v1")
	sig, err := Sign(priv, msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize || len(pub) != PublicKeySize {
		t.Fatalf("sizes %d and %d", len(sig), len(pub))
	}
	if !Verify(pub, msg, ctx, sig) {
		t.Fatal("a good signature was refused")
	}
	if Verify(pub, msg, []byte("another context"), sig) {
		t.Fatal("a signature made under one context verified under another")
	}
	if Verify(pub, []byte("another message"), ctx, sig) {
		t.Fatal("a signature verified for another message")
	}
	again, _ := Sign(priv, msg, ctx)
	if !bytes.Equal(sig, again) {
		t.Fatal("signing is not deterministic")
	}
}

func TestWrongSizesAndLongContextsAreNotValid(t *testing.T) {
	pub, priv := KeyFromSeed([SeedSize]byte{2})
	sig, _ := Sign(priv, []byte("m"), nil)
	for name, ok := range map[string]bool{
		"short key":    Verify(pub[:len(pub)-1], []byte("m"), nil, sig),
		"long key":     Verify(append(append([]byte{}, pub...), 0), []byte("m"), nil, sig),
		"short sig":    Verify(pub, []byte("m"), nil, sig[:len(sig)-1]),
		"long sig":     Verify(pub, []byte("m"), nil, append(append([]byte{}, sig...), 0)),
		"empty":        Verify(nil, nil, nil, nil),
		"long context": Verify(pub, []byte("m"), bytes.Repeat([]byte("c"), 256), sig),
	} {
		if ok {
			t.Errorf("%s verified", name)
		}
	}
}
