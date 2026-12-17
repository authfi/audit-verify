package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// A hybrid chain head carries three signatures over one position of the tape. The first is the head's own
// signature, unchanged, so a verifier that predates hybrid heads checks it and ignores the rest. The other two are
// made over the same bytes, one with an Ed25519 key and one with an ML-DSA-65 key, and a structure signed by both
// binds the first signature, the algorithms and the keys together.
//
// On the wire a hybrid head is an ordinary head with one more member, "hybrid":
//
//	{"seq":4,"entry_hash":"...","key_id":"head-k1","algorithm":"Ed25519","signature":"<base64url>","signed_at":"...",
//	 "hybrid":{"v":"authfi-hybrid-v1","hybrid_since":4,
//	           "algs":[{"role":"classical","alg":"Ed25519","kid":"..."},{"role":"pq","alg":"ML-DSA-65","kid":"..."}],
//	           "classical_signature":"<base64url>","pq_signature":"<base64url>"}}
//
// The structure S that both signatures cover is canonical JSON (RFC 8785):
//
//	{"algs":[{"alg":"Ed25519","kid":K2,"role":"classical"},{"alg":"ML-DSA-65","kid":K3,"role":"pq"}],
//	 "hybrid_since":N,"legacy_sig_sha256":hex(sha256(signature 1)),"payload_sha256":hex(sha256(bytes signature 1 covers)),
//	 "purpose":"audit-head","v":"authfi-hybrid-v1"}
//
// and the bytes signed are "authfi-hybrid-v1" 0x00 "audit-head" 0x00 S, with the ML-DSA-65 context
// "authfi/audit-head/v1". The two extra keys are keys of their own: a bundle lists them with use "audit_head_hybrid",
// the Ed25519 one as an OKP JWK and the ML-DSA-65 one as an AKP JWK (alg "ML-DSA-65", public key in "pub").
//
// What each key is trusted by: with a root pinned, the Ed25519 keys (the head key and the classical hybrid key) must
// chain to it. The ML-DSA-65 key is trusted as a key listed in the bundle, resolved by kid and bound into S by its kid;
// the structure does not carry a certificate for it, so pinning a root does not by itself say who holds that key.
//
// hybrid_since is the position of the tenant's first hybrid head. Every hybrid head repeats it, it is inside S, and it
// never changes: once a chain has a hybrid head, a later head without valid hybrid signatures is refused.

// The names the hybrid structure uses.
const (
	// HybridVersion names the structure and is part of every byte signed.
	HybridVersion = "authfi-hybrid-v1"
	// HybridPurpose says what the hybrid signatures vouch for.
	HybridPurpose = "audit-head"
	// HybridPQContext is the ML-DSA-65 context string the third signature is made under.
	HybridPQContext = "authfi/audit-head/v1"
	// UseAuditHeadHybrid is the use of the two keys that sign the hybrid part of a head.
	UseAuditHeadHybrid = "audit_head_hybrid"

	// AlgEd25519 and AlgMLDSA65 are the two algorithms of a hybrid head, in that order.
	AlgEd25519 = "Ed25519"
	AlgMLDSA65 = "ML-DSA-65"
	// AlgMLDSA87 is the algorithm heads are written with from milestone B on; ML-DSA-65 stays readable.
	AlgMLDSA87 = "ML-DSA-87"
	// RoleClassical and RolePQ name the two places in the algorithm list.
	RoleClassical = "classical"
	RolePQ        = "pq"

	ed25519SigSize     = ed25519.SignatureSize
	mldsa65SigSize     = 3309
	mldsa65PublicSize  = 1952
	mldsa87SigSize     = 4627
	mldsa87PublicSize  = 2592
	maxSafeJSONInteger = 1<<53 - 1
)

// HybridAlg is one entry of a hybrid head's algorithm list: which algorithm signed in that place, and with which key.
type HybridAlg struct {
	Role string `json:"role"`
	Alg  string `json:"alg"`
	Kid  string `json:"kid"`
}

// Hybrid is the part of a head that holds its second and third signatures. Both are base64url without padding.
type Hybrid struct {
	V                  string      `json:"v"`
	Since              int64       `json:"hybrid_since"`
	Algs               []HybridAlg `json:"algs"`
	ClassicalSignature string      `json:"classical_signature"`
	PQSignature        string      `json:"pq_signature"`
}

// PQVerify checks an ML-DSA-65 signature of msg under the context ctx and the packed public key pub.
type PQVerify func(pub, msg, ctx, sig []byte) bool

// PQAlgVerify checks a signature of the named ML-DSA algorithm (ML-DSA-65 or ML-DSA-87) of msg under ctx and the packed
// public key pub.
type PQAlgVerify func(alg string, pub, msg, ctx, sig []byte) bool

// pqSizes is the packed public key and signature size of each ML-DSA algorithm a hybrid head may name.
func pqSizes(alg string) (pub, sig int, ok bool) {
	switch alg {
	case AlgMLDSA65:
		return mldsa65PublicSize, mldsa65SigSize, true
	case AlgMLDSA87:
		return mldsa87PublicSize, mldsa87SigSize, true
	}
	return 0, 0, false
}

// pqVerifierFor picks the verifier for alg: PQAlg when given, else PQ for ML-DSA-65. nil means the signature is read
// but not verified.
func pqVerifierFor(o Options, alg string) PQVerify {
	if o.PQAlg != nil {
		return func(pub, msg, ctx, sig []byte) bool { return o.PQAlg(alg, pub, msg, ctx, sig) }
	}
	if alg == AlgMLDSA65 {
		return o.PQ
	}
	return nil
}

// ExpectedHybridAlgs is the algorithm list of a hybrid head with the given key ids: the classical key first.
func ExpectedHybridAlgs(classicalKid, pqKid string) []HybridAlg {
	return ExpectedHybridAlgsFor(classicalKid, AlgMLDSA65, pqKid)
}

// ExpectedHybridAlgsFor is ExpectedHybridAlgs with the ML-DSA algorithm named: ML-DSA-65 or ML-DSA-87.
func ExpectedHybridAlgsFor(classicalKid, pqAlg, pqKid string) []HybridAlg {
	return []HybridAlg{
		{Role: RoleClassical, Alg: AlgEd25519, Kid: classicalKid},
		{Role: RolePQ, Alg: pqAlg, Kid: pqKid},
	}
}

// HybridMessage is the exact bytes the second and third signatures cover for head h (whose Signature and entry are
// already set), the hybrid_since it carries and the key ids it names. tenant is the bundle's tenant.
func HybridMessage(tenant string, h Head, since int64, algs []HybridAlg) ([]byte, error) {
	sig1, err := base64.RawURLEncoding.DecodeString(h.Signature)
	if err != nil {
		return nil, fmt.Errorf("the head's own signature is not base64url")
	}
	if since < 1 || since > maxSafeJSONInteger {
		return nil, fmt.Errorf("hybrid_since %d is out of range", since)
	}
	if len(algs) != 2 {
		return nil, fmt.Errorf("the algorithm list holds %d entries, not 2", len(algs))
	}
	signed := HeadMessage(tenant, h.Seq, h.EntryHash)
	if h.Backfilled {
		signed = BackfillHeadMessage(tenant, h.Seq, h.EntryHash)
	}
	payload := sha256.Sum256(signed)
	legacy := sha256.Sum256(sig1)

	var s bytes.Buffer
	s.WriteString(`{"algs":[`)
	for i, a := range algs {
		if i > 0 {
			s.WriteByte(',')
		}
		s.WriteString(`{"alg":` + jcsString(a.Alg) + `,"kid":` + jcsString(a.Kid) + `,"role":` + jcsString(a.Role) + `}`)
	}
	s.WriteString(`],"hybrid_since":` + strconv.FormatInt(since, 10))
	s.WriteString(`,"legacy_sig_sha256":"` + hex.EncodeToString(legacy[:]) + `"`)
	s.WriteString(`,"payload_sha256":"` + hex.EncodeToString(payload[:]) + `"`)
	s.WriteString(`,"purpose":` + jcsString(HybridPurpose) + `,"v":` + jcsString(HybridVersion) + `}`)

	out := []byte(HybridVersion)
	out = append(out, 0)
	out = append(out, HybridPurpose...)
	out = append(out, 0)
	return append(out, s.Bytes()...), nil
}

// jcsString writes a JSON string the way RFC 8785 requires: only the quote, the backslash and the control characters
// are escaped, and everything else is written as UTF-8.
func jcsString(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// decodeSig reads a base64url signature of exactly want bytes. It looks at the length before it decodes, so an
// oversize value is refused without being read.
func decodeSig(name, v string, want int) ([]byte, error) {
	if len(v) > base64.RawURLEncoding.EncodedLen(want) {
		return nil, fmt.Errorf("the %s signature is too long", name)
	}
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("the %s signature is not base64url", name)
	}
	if len(raw) != want {
		return nil, fmt.Errorf("the %s signature is %d bytes, not %d: truncated or padded", name, len(raw), want)
	}
	return raw, nil
}

// hybridResult is what a good hybrid head leaves behind.
type hybridResult struct {
	classical Key
	// pqChecked is false when no verifier of the head's ML-DSA algorithm was given, so the third signature was read
	// but not verified.
	pqChecked bool
	// pq is the pair's ML-DSA key.
	pq Key
	// pqAlg is the ML-DSA algorithm the head names.
	pqAlg string
}

// checkHybrid checks the second and third signatures of head h, whose first signature already verified under head.
func checkHybrid(tenant string, h Head, head Key, keys []Key, o Options) (hybridResult, error) {
	hy := h.Hybrid
	if hy.V != HybridVersion {
		return hybridResult{}, fmt.Errorf("the hybrid part is version %q, this verifier reads %q", hy.V, HybridVersion)
	}
	if hy.Since < 1 || hy.Since > h.Seq {
		return hybridResult{}, fmt.Errorf("hybrid_since is %d, outside 1 to the head's own position %d", hy.Since, h.Seq)
	}
	if len(hy.Algs) != 2 || hy.Algs[0].Role != RoleClassical || hy.Algs[0].Alg != AlgEd25519 ||
		hy.Algs[1].Role != RolePQ || (hy.Algs[1].Alg != AlgMLDSA65 && hy.Algs[1].Alg != AlgMLDSA87) {
		return hybridResult{}, fmt.Errorf("the algorithm list is not exactly [%s %s, %s %s or %s], in that order", RoleClassical, AlgEd25519, RolePQ, AlgMLDSA65, AlgMLDSA87)
	}
	pqAlg := hy.Algs[1].Alg
	pqPubSize, pqSigSize, _ := pqSizes(pqAlg)
	classical, err := keyFor(keys, hy.Algs[0].Kid, UseAuditHeadHybrid, "a hybrid head")
	if err != nil {
		return hybridResult{}, err
	}
	pqKey, err := keyFor(keys, hy.Algs[1].Kid, UseAuditHeadHybrid, "a hybrid head")
	if err != nil {
		return hybridResult{}, err
	}
	pub, err := publicKey(classical)
	if err != nil {
		return hybridResult{}, err
	}
	if classical.Kid == head.Kid || classical.X == head.X {
		return hybridResult{}, fmt.Errorf("key %s is the head's own key: the hybrid signatures need keys of their own", classical.Kid)
	}
	if pqKey.Kty != "AKP" || pqKey.Alg != pqAlg {
		return hybridResult{}, fmt.Errorf("key %s is not an %s key", pqKey.Kid, pqAlg)
	}
	pqPub, err := base64.RawURLEncoding.DecodeString(pqKey.Pub)
	if err != nil || len(pqPub) != pqPubSize {
		return hybridResult{}, fmt.Errorf("key %s has no usable public value", pqKey.Kid)
	}
	sig2, err := decodeSig("classical", hy.ClassicalSignature, ed25519SigSize)
	if err != nil {
		return hybridResult{}, err
	}
	sig3, err := decodeSig(pqAlg, hy.PQSignature, pqSigSize)
	if err != nil {
		return hybridResult{}, err
	}
	msg, err := HybridMessage(tenant, h, hy.Since, hy.Algs)
	if err != nil {
		return hybridResult{}, err
	}
	if !ed25519.Verify(pub, msg, sig2) {
		return hybridResult{}, fmt.Errorf("the classical hybrid signature does not verify under key %s", classical.Kid)
	}
	res := hybridResult{classical: classical, pq: pqKey, pqAlg: pqAlg}
	if pq := pqVerifierFor(o, pqAlg); pq != nil {
		if !pq(pqPub, msg, []byte(HybridPQContext), sig3) {
			return hybridResult{}, fmt.Errorf("the %s signature does not verify under key %s", pqAlg, pqKey.Kid)
		}
		res.pqChecked = true
	}
	return res, nil
}

// checkHybridChain applies what a chain's heads say about each other. Every hybrid head names the same hybrid_since,
// and the newest head must be hybrid once any head is: a chain that ends classical is a downgrade (stripped, or the
// feature was switched off and not resumed). A classical head at or after hybrid_since that a later hybrid head follows
// is not: that later head vouches for every entry the earlier one did, so a PQ-leg gap or a switch turned off and on
// again leaves a tape that still verifies.
// attempted counts the heads that carry a hybrid part at all. unchecked names the ML-DSA algorithms whose signatures
// were read but not verified for want of a verifier.
func checkHybridChain(heads []Head, attempted []Head, require bool, unchecked []string, r *Report, fail func(string, ...any)) {
	if len(attempted) == 0 {
		if require {
			fail("a hybrid signature is required, and no head carries one")
		}
		return
	}
	since := attempted[0].Hybrid.Since
	for _, h := range attempted[1:] {
		if h.Hybrid.Since != since {
			fail("hybrid_since is %d at position %d and %d at position %d: it is recorded once and never changes", since, attempted[0].Seq, h.Hybrid.Since, h.Seq)
		}
	}
	for _, h := range attempted {
		if h.Hybrid.Since < since {
			since = h.Hybrid.Since
		}
	}
	r.HybridSince = since
	var newest *Head
	for i := range heads {
		if newest == nil || heads[i].Seq > newest.Seq {
			newest = &heads[i]
		}
	}
	if newest != nil && newest.Hybrid == nil && newest.Seq >= since {
		fail("the newest head, at position %d, has no hybrid signatures, but this chain has had hybrid heads since position %d: a downgrade", newest.Seq, since)
	}
	if require && len(unchecked) > 0 {
		fail("a hybrid signature is required, and no %s verifier was given to check it", strings.Join(unchecked, " or "))
	}
}
