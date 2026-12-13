package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// A receipt may be signed by a short-lived key the gateway made itself, when the tenant's receipt key vouches for that key in a delegation.
// The receipt's header then names the delegated key in kid and carries the delegation, a compact JWS, in dlg:
//
//	receipt header     {"alg":"EdDSA","typ":"authfi-receipt+jwt","kid":<dkid>,"dlg":<delegation>}
//	delegation header  {"alg":"EdDSA","typ":"authfi-receipt-delegation+jwt","kid":<the tenant's receipt key>}
//	delegation payload v, tid, dkid, x, nbf, exp, jti, ins
//	signature          Ed25519 over base64url(header) "." base64url(payload), by a key whose use is "receipt"
//
// x is the delegated Ed25519 public key (base64url) and dkid is base64url(SHA-256(x)), so the receipt names the key it was signed by and the
// delegation cannot be moved to another. The delegated key signs the receipt; the tenant's receipt key, and through its certificate the AuthFI
// root, vouches for the delegated key for the window [nbf, exp]. A receipt with no dlg is checked as before.
const (
	// DelegationType is the JWS typ of a delegation. A receipt, a head or an approved configuration is refused in its place.
	DelegationType = "authfi-receipt-delegation+jwt"
	// DelegationVersion is the only delegation claim set this verifier reads.
	DelegationVersion = 1
	// DelegationMaxLife is the longest window a delegation may name. The key service issues at most 15 minutes; a longer window is not one
	// it signed for this purpose.
	DelegationMaxLife = 20 * time.Minute
	// DelegationSkew is how far outside its delegation's window a receipt's issue time may be, for the difference between the clock of the
	// signer and the clock of the key service.
	DelegationSkew = 2 * time.Minute
)

// RevokedDelegation is a delegation the key service withdrew before its end, by its jti.
type RevokedDelegation struct {
	JTI string `json:"jti"`
	At  string `json:"at,omitempty"`
}

type delegationHeader struct {
	Alg  string          `json:"alg"`
	Typ  string          `json:"typ"`
	Kid  string          `json:"kid"`
	Crit json.RawMessage `json:"crit"`
}

type delegationClaims struct {
	V    int    `json:"v"`
	TID  string `json:"tid"`
	DKID string `json:"dkid"`
	X    string `json:"x"`
	NBF  int64  `json:"nbf"`
	EXP  int64  `json:"exp"`
	JTI  string `json:"jti"`
}

// DelegatedKeyID is the kid a delegated key goes by: base64url of the SHA-256 of its raw public key.
func DelegatedKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// delegate is a checked delegation: the tenant's receipt key that vouched for it, the delegated key and the window it holds for.
type delegate struct {
	parent   Key
	pub      ed25519.PublicKey
	from, to time.Time
}

// checkDelegation checks a delegation for the receipt whose header names kid: its form, its signature under a receipt key of the bundle, its
// tenant, that it names exactly the key kid stands for, that its window is no longer than a delegation may be, and that it was not withdrawn.
func checkDelegation(compact, kid, tenant string, keys []Key, revoked []RevokedDelegation) (delegate, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return delegate{}, fmt.Errorf("its delegation is not a compact JWS")
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return delegate{}, fmt.Errorf("its delegation's header is not base64url")
	}
	var h delegationHeader
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		return delegate{}, fmt.Errorf("its delegation's header is not JSON: %w", err)
	}
	switch {
	case h.Typ != DelegationType:
		return delegate{}, fmt.Errorf("its delegation's typ is %q, a delegation is %q", h.Typ, DelegationType)
	case h.Alg != "EdDSA":
		return delegate{}, fmt.Errorf("its delegation is signed with %q; only EdDSA is accepted", h.Alg)
	case len(h.Crit) != 0:
		return delegate{}, fmt.Errorf("its delegation's header lists critical extensions this verifier does not know")
	}
	parent, err := keyFor(keys, h.Kid, UseReceipt, "a receipt delegation")
	if err != nil {
		return delegate{}, fmt.Errorf("its delegation: %w", err)
	}
	ppub, err := publicKey(parent)
	if err != nil {
		return delegate{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(ppub, []byte(parts[0]+"."+parts[1]), sig) {
		return delegate{}, fmt.Errorf("its delegation's signature does not verify under key %s", h.Kid)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return delegate{}, fmt.Errorf("its delegation's payload is not base64url")
	}
	var c delegationClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return delegate{}, fmt.Errorf("its delegation's payload is not a delegation: %w", err)
	}
	x, err := base64.RawURLEncoding.DecodeString(c.X)
	switch {
	case c.V != DelegationVersion:
		return delegate{}, fmt.Errorf("its delegation is version %d, this verifier reads version %d", c.V, DelegationVersion)
	case c.TID != tenant:
		return delegate{}, fmt.Errorf("its delegation is for tenant %q, not this bundle's tenant", c.TID)
	case err != nil || len(x) != ed25519.PublicKeySize:
		return delegate{}, fmt.Errorf("its delegation names no usable public key")
	case c.DKID != DelegatedKeyID(ed25519.PublicKey(x)):
		return delegate{}, fmt.Errorf("its delegation's key id is not the id of the key it names")
	case c.DKID != kid:
		return delegate{}, fmt.Errorf("the receipt is signed under key %s but its delegation is for key %s", kid, c.DKID)
	case c.JTI == "":
		return delegate{}, fmt.Errorf("its delegation has no id")
	case c.NBF <= 0 || c.EXP <= c.NBF || time.Duration(c.EXP-c.NBF)*time.Second > DelegationMaxLife:
		return delegate{}, fmt.Errorf("its delegation's window is not one a delegation may have")
	}
	for _, r := range revoked {
		if r.JTI == c.JTI {
			return delegate{}, fmt.Errorf("its delegation %s was withdrawn", c.JTI)
		}
	}
	return delegate{parent: parent, pub: ed25519.PublicKey(x), from: time.Unix(c.NBF, 0), to: time.Unix(c.EXP, 0)}, nil
}

// within reports whether a receipt issued at iat falls inside the delegation's window, with the skew allowed on both sides.
func (d delegate) within(iat int64) bool {
	at := time.Unix(iat, 0)
	return !at.Before(d.from.Add(-DelegationSkew)) && !at.After(d.to.Add(DelegationSkew))
}
