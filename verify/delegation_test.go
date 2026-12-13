package verify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A receipt issued inside the window, or within the skew of it, is accepted; outside that it is not.
func TestAReceiptMustFallInsideItsDelegationsWindow(t *testing.T) {
	from := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	d := delegate{from: from, to: from.Add(10 * time.Minute)}
	for _, tc := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{"at the start", from, true},
		{"inside the skew before", from.Add(-DelegationSkew), true},
		{"before the skew", from.Add(-DelegationSkew - time.Second), false},
		{"at the end", from.Add(10 * time.Minute), true},
		{"inside the skew after", from.Add(10*time.Minute + DelegationSkew), true},
		{"after the skew", from.Add(10*time.Minute + DelegationSkew + time.Second), false},
	} {
		if got := d.within(tc.at.Unix()); got != tc.want {
			t.Errorf("%s: within = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A delegated key's id is the hash of its public value, so two keys never share one and a delegation cannot be moved to another key.
func TestADelegatedKeyIDIsTheHashOfTheKey(t *testing.T) {
	a := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	b := ed25519.PublicKey(append(make([]byte, ed25519.PublicKeySize-1), 1))
	if DelegatedKeyID(a) == DelegatedKeyID(b) || len(DelegatedKeyID(a)) != 43 {
		t.Fatalf("ids = %q and %q", DelegatedKeyID(a), DelegatedKeyID(b))
	}
}

// A window whose length overflows a duration is not read as a short one: the cap is compared in seconds.
func TestAHugeDelegationWindowIsRefused(t *testing.T) {
	pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	parent := Key{Kty: "OKP", Crv: "Ed25519", Kid: "rk", X: base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)), Use: UseReceipt}
	dkid := DelegatedKeyID(pub)
	b64 := func(v any) string { raw, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(raw) }
	in := b64(map[string]any{"alg": "EdDSA", "typ": DelegationType, "kid": "rk"}) + "." + b64(map[string]any{
		"v": 1, "tid": "t", "dkid": dkid, "x": base64.RawURLEncoding.EncodeToString(pub), "nbf": 1, "exp": 1 + int64(1152921504606846977), "jti": "j"})
	compact := in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(in)))
	if _, err := checkDelegation(compact, dkid, "t", []Key{parent}, nil); err == nil || !strings.Contains(err.Error(), "window") {
		t.Fatalf("err = %v, want the window refused", err)
	}
}

// A delegation that is not a compact JWS is refused before anything is read from it.
func TestAMalformedDelegationIsRefused(t *testing.T) {
	for _, in := range []string{"", "a.b", "a.b.c.d", "!!.!!.!!"} {
		if _, err := checkDelegation(in, "k", "tenant", nil, nil); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}
