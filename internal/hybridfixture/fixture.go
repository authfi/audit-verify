// Package hybridfixture builds a tape whose newest heads are hybrid, for the tests and for the golden file in
// internal/hybridtest/testdata. Every key is derived from a fixed, public seed: these are throwaway keys that sign
// nothing real, and no real tenant key belongs here.
package hybridfixture

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"

	"github.com/authfi/audit-verify/internal/pqsig"
	"github.com/authfi/audit-verify/verify"
)

// Tenant is the tenant id of the fixture tape.
const Tenant = "22222222-2222-2222-2222-222222222222"

// Key ids of the fixture's keys.
const (
	HeadKid      = "fixture-head-1"
	ClassicalKid = "fixture-hybrid-ed25519-1"
	PQKid        = "fixture-hybrid-mldsa65-1"
	// Second keys of the hybrid kinds, listed in the bundle as a rotation would leave them.
	ClassicalKid2 = "fixture-hybrid-ed25519-2"
	PQKid2        = "fixture-hybrid-mldsa65-2"
	// PQKid87 is the ML-DSA-87 key of the milestone B bundle.
	PQKid87 = "fixture-hybrid-mldsa87-1"
)

// Signer holds one throwaway key pair of each kind.
type Signer struct {
	Head       ed25519.PrivateKey
	Classical  ed25519.PrivateKey
	PQPub      []byte
	PQ         *pqsig.PrivateKey
	Classical2 ed25519.PrivateKey
	PQPub2     []byte
	PQ2        *pqsig.PrivateKey
	PQPub87    []byte
	PQ87       *pqsig.PrivateKey87
}

func seed(label string) [32]byte {
	return sha256.Sum256([]byte("authfi audit-verify throwaway fixture seed: " + label))
}

// NewSigner derives the fixture's keys from fixed seeds, so every run gives the same keys.
func NewSigner() Signer {
	var s Signer
	h, c, c2 := seed("head"), seed("classical"), seed("classical-2")
	s.Head = ed25519.NewKeyFromSeed(h[:])
	s.Classical = ed25519.NewKeyFromSeed(c[:])
	s.Classical2 = ed25519.NewKeyFromSeed(c2[:])
	s.PQPub, s.PQ = pqsig.KeyFromSeed(seed("pq"))
	s.PQPub2, s.PQ2 = pqsig.KeyFromSeed(seed("pq-2"))
	s.PQPub87, s.PQ87 = pqsig.KeyFromSeed87(seed("pq-87"))
	return s
}

// Keys lists the fixture's public keys as a bundle carries them.
func (s Signer) Keys() []verify.Key {
	ed := func(kid, use string, priv ed25519.PrivateKey) verify.Key {
		return verify.Key{Kty: "OKP", Crv: "Ed25519", Kid: kid, X: b64(priv.Public().(ed25519.PublicKey)), Status: "active", Use: use}
	}
	pq := func(kid string, pub []byte) verify.Key {
		return verify.Key{Kty: "AKP", Alg: verify.AlgMLDSA65, Kid: kid, Pub: b64(pub), Status: "active", Use: verify.UseAuditHeadHybrid}
	}
	return []verify.Key{
		ed(HeadKid, verify.UseAuditHead, s.Head),
		ed(ClassicalKid, verify.UseAuditHeadHybrid, s.Classical),
		pq(PQKid, s.PQPub),
		ed(ClassicalKid2, verify.UseAuditHeadHybrid, s.Classical2),
		pq(PQKid2, s.PQPub2),
	}
}

func b64(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }

// Entries builds n linked version 1 entries from position 1.
func Entries(n int) []verify.Entry {
	out := make([]verify.Entry, 0, n)
	prev := ""
	for i := 1; i <= n; i++ {
		e := verify.Entry{Seq: int64(i), PrevHash: prev, ID: "fixture-" + strconv.Itoa(i), Actor: "user:fixture", Action: "user.login",
			Resource: "user:fixture", RecordedAt: "2026-12-01T10:00:00.000000Z", Metadata: `{"fixture":true}`}
		e.EntryHash = verify.EntryHash(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata))
		prev = e.EntryHash
		out = append(out, e)
	}
	return out
}

// ClassicalHead signs the first signature of a head at position seq, the way every head has been signed.
func (s Signer) ClassicalHead(seq int64, entryHash string) verify.Head {
	h := verify.Head{Seq: seq, EntryHash: entryHash, KeyID: HeadKid, Algorithm: "Ed25519", SignedAt: "2026-12-01T10:00:00Z"}
	h.Signature = b64(ed25519.Sign(s.Head, verify.HeadMessage(Tenant, seq, entryHash)))
	return h
}

// Options say how SignHybrid departs from the format. The zero value is the format.
type Options struct {
	// PQContext replaces the ML-DSA-65 context when not empty.
	PQContext string
	// MLDSA87 signs the third signature with the ML-DSA-87 key and names it, unless Algs is given.
	MLDSA87 bool
	// Algs replaces the algorithm list when not nil. The signatures are made over the list given.
	Algs []verify.HybridAlg
}

// Hybrid returns h with its hybrid part added: since is the position of the chain's first hybrid head.
func (s Signer) Hybrid(h verify.Head, since int64, o Options) (verify.Head, error) {
	algs := o.Algs
	if algs == nil && o.MLDSA87 {
		algs = verify.ExpectedHybridAlgsFor(ClassicalKid, verify.AlgMLDSA87, PQKid87)
	}
	if algs == nil {
		algs = verify.ExpectedHybridAlgs(ClassicalKid, PQKid)
	}
	msg, err := verify.HybridMessage(Tenant, h, since, algs)
	if err != nil {
		return h, err
	}
	ctx := verify.HybridPQContext
	if o.PQContext != "" {
		ctx = o.PQContext
	}
	var sig3 []byte
	if o.MLDSA87 {
		sig3, err = pqsig.Sign87(s.PQ87, msg, []byte(ctx))
	} else {
		sig3, err = pqsig.Sign(s.PQ, msg, []byte(ctx))
	}
	if err != nil {
		return h, err
	}
	h.Hybrid = &verify.Hybrid{V: verify.HybridVersion, Since: since, Algs: algs,
		ClassicalSignature: b64(ed25519.Sign(s.Classical, msg)), PQSignature: b64(sig3)}
	return h, nil
}

// Bundle is a six entry tape. Its head at 3 is classical only, from the head at 4 on the heads are hybrid, so the
// chain turned hybrid at position 4.
func (s Signer) Bundle() (verify.Bundle, error) {
	es := Entries(6)
	b := verify.Bundle{Format: verify.Format, TenantID: Tenant, GeneratedAt: "2026-12-01T11:00:00Z", Entries: es, Keys: s.Keys()}
	b.Heads = append(b.Heads, s.ClassicalHead(3, es[2].EntryHash))
	for _, seq := range []int64{4, 6} {
		h, err := s.Hybrid(s.ClassicalHead(seq, es[seq-1].EntryHash), 4, Options{})
		if err != nil {
			return b, err
		}
		b.Heads = append(b.Heads, h)
	}
	return b, nil
}

// Keys87 is Keys with the ML-DSA-87 key added.
func (s Signer) Keys87() []verify.Key {
	return append(s.Keys(), verify.Key{Kty: "AKP", Alg: verify.AlgMLDSA87, Kid: PQKid87, Pub: b64(s.PQPub87), Status: "active", Use: verify.UseAuditHeadHybrid})
}

// Bundle87 is Bundle with the hybrid heads written under ML-DSA-87.
func (s Signer) Bundle87() (verify.Bundle, error) {
	b, err := s.Bundle()
	if err != nil {
		return b, err
	}
	b.Keys = s.Keys87()
	for i, h := range b.Heads {
		if h.Hybrid == nil {
			continue
		}
		plain := h
		plain.Hybrid = nil
		b.Heads[i], err = s.Hybrid(plain, 4, Options{MLDSA87: true})
		if err != nil {
			return b, err
		}
	}
	return b, nil
}

// ClassicalBundle is the same tape with classical heads only.
func (s Signer) ClassicalBundle() verify.Bundle {
	es := Entries(6)
	b := verify.Bundle{Format: verify.Format, TenantID: Tenant, GeneratedAt: "2026-12-01T11:00:00Z", Entries: es, Keys: s.Keys()}
	for _, seq := range []int64{3, 4, 6} {
		b.Heads = append(b.Heads, s.ClassicalHead(seq, es[seq-1].EntryHash))
	}
	return b
}

// Encode is the bytes of the golden file for b.
func Encode(b verify.Bundle) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
