// Package verify checks a proof bundle of an AuthFI audit tape, without AuthFI.
//
// It holds no secret, calls nothing and imports only the standard library, so anyone can read it, run
// it and rewrite it from this description of the format:
//
//	entry_hash  = hex(sha256(prev_hash US id US actor US action US resource US recorded_at US metadata))                     version 1
//	entry_hash  = hex(sha256("v2" US prev_hash US id US actor US action US resource US recorded_at US metadata US outcome))  version 2
//	entry_hash  = hex(sha384("v3" US prev_hash US id US actor US action US resource US recorded_at US metadata US outcome))  version 3
//	head signed = "authfi.audit.chain-head.v1" LF tenant LF seq LF entry_hash, with Ed25519
//	receipt     = JWS compact, typ "authfi-receipt+jwt", Ed25519 over base64url(header) "." base64url(payload)
//
// US is the byte 0x1F, LF is 0x0A. recorded_at, metadata and outcome are the exact strings in the bundle; outcome is
// empty when the event has none. An entry names its hash version in hash_version (absent means 1). Versions never
// decrease along a tape: version 1 entries come first, then version 2, then version 3, and an entry of a lower version
// after a higher one is refused. Version 3 is version 2 under SHA-384, so its entry_hash is 96 hex digits. Version 2 covers the outcome (success, denied, refused, failed, observed); a version 1
// entry's outcome is not covered by its hash, and the report says how many entries are of each version. The
// receipt checks are in receipt.go.
//
// What a passing result means: the entries in the bundle link to each other, each says what was hashed,
// and a key signed the position it claims. Pin the AuthFI root to know whose key that was. Keep the heads
// your log stream receives to know the tape was not rewritten as a whole: a head you saved earlier
// disagrees with any later rewrite, even one made with the signing key.
//
// A key's certificate is judged at the head's signed_at, as the bundle states it, because a retired key's
// certificate expires and what it signed while valid still stands. A certificate issued after that time
// still names the key, so only one that had already expired counts against it.
//
// What it cannot say: that an entry was true when it was written, or anything about entries outside the
// bundle.
package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Format names this bundle shape and is versioned with it. A bundle with any hash version 2 entry says FormatV2; one
// with only version 1 entries says Format, so a verifier that predates version 2 still reads it.
const Format = "authfi.audit.proof.v1"

// FormatV2 names a bundle that holds at least one hash version 2 entry and none of version 3.
const FormatV2 = "authfi.audit.proof.v2"

// FormatV3 names a bundle that holds at least one hash version 3 entry. A verifier that predates version 3 refuses it by
// its format and never reads a hash it cannot recompute.
const FormatV3 = "authfi.audit.proof.v3"

// The hash versions of a chain entry.
const (
	// HashV1 hashes the event's id, actor, action, resource, time and metadata.
	HashV1 = 1
	// HashV2 also hashes the event's outcome.
	HashV2 = 2
	// HashV3 is HashV2 under SHA-384 and the "v3" tag.
	HashV3 = 3
)

// HeadPrefix names what a signed chain head says, and versions it. The message has newlines, so it can
// never be read as a JWS signing input.
const HeadPrefix = "authfi.audit.chain-head.v1"

// BackfillHeadPrefix names a head signed after the fact: the tape already held later signed heads when this one was
// signed, and the signer says so inside the signed bytes. It is a different message from HeadPrefix, so a head
// cannot be passed off as one kind or the other without breaking its signature.
const BackfillHeadPrefix = "authfi.audit.chain-head.backfill.v1"

const keyRevoked = "disabled"

// Entry is one chain entry and the audit event it attests.
type Entry struct {
	Seq        int64  `json:"seq"`
	PrevHash   string `json:"prev_hash"`
	EntryHash  string `json:"entry_hash"`
	ID         string `json:"id"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	Resource   string `json:"resource"`
	RecordedAt string `json:"recorded_at"`
	Metadata   string `json:"metadata,omitempty"`
	// HashVersion is how EntryHash was made: HashV1, HashV2 or HashV3. Absent means HashV1.
	HashVersion int `json:"hash_version,omitempty"`
	// Outcome is what happened to the event (success, denied, refused, failed, observed), empty when it has none. It is
	// covered by the hash of a HashV2 or HashV3 entry only.
	Outcome string `json:"outcome,omitempty"`
}

// version is the entry's hash version, with the absent value read as HashV1.
func (e Entry) version() int {
	if e.HashVersion == 0 {
		return HashV1
	}
	return e.HashVersion
}

// Head is a signed chain head. Signature is base64url without padding.
type Head struct {
	Seq       int64  `json:"seq"`
	EntryHash string `json:"entry_hash"`
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Signature string `json:"signature"`
	SignedAt  string `json:"signed_at,omitempty"`
	// Backfilled marks a head signed after the fact over a stretch that had no signed head. It attests the chain hash at
	// Seq, signed when SignedAt says, not when the entry was recorded. SignedAt is the signer database's stamp and is not part of the
	// signature; the mark is inside
	// the signed bytes (BackfillHeadPrefix), so clearing or setting it fails the signature.
	Backfilled bool `json:"backfilled,omitempty"`
	// Hybrid holds the second and third signatures of a hybrid head: see hybrid.go. Absent on a head that has only
	// the first signature.
	Hybrid *Hybrid `json:"hybrid,omitempty"`
}

// What a key may sign. A head verifies only under an audit_head key and a receipt only under a receipt key,
// so the keeper of the tape and the gateway cannot forge each other's statements.
const (
	UseAuditHead = "audit_head"
	UseReceipt   = "receipt"
)

// Key is a public key that may have signed a head or a receipt, as a JWK. X5C is the custody certificate and
// its issuers, standard base64 DER, leaf first; empty when the key is not certified. Use says what the key
// may sign; a bundle made before receipts existed leaves it empty, which means audit_head.
type Key struct {
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv"`
	Kid    string   `json:"kid"`
	X      string   `json:"x"`
	X5C    []string `json:"x5c,omitempty"`
	Status string   `json:"status,omitempty"`
	Use    string   `json:"use,omitempty"`
	// Alg and Pub are the algorithm and the packed public key (base64url) of an AKP key, the JWK type of an ML-DSA key.
	Alg string `json:"alg,omitempty"`
	Pub string `json:"pub,omitempty"`
}

// use is what the key may sign, with the empty value read as audit_head.
func (k Key) use() string {
	if k.Use == "" {
		return UseAuditHead
	}
	return k.Use
}

// Bundle is a window of a tenant's tape with what vouches for it.
type Bundle struct {
	Format      string `json:"format"`
	TenantID    string `json:"tenant_id"`
	GeneratedAt string `json:"generated_at,omitempty"`
	// RequestedToSeq is the position this bundle was asked to reach; 0 when it was asked for the newest.
	RequestedToSeq int64   `json:"requested_to_seq,omitempty"`
	Entries        []Entry `json:"entries"`
	Heads          []Head  `json:"heads"`
	Keys           []Key   `json:"keys"`
	// RevokedDelegations are the receipt delegations the key service withdrew before their end. A receipt under one is refused. Like a key's
	// status, the list is part of the bundle and carries the bundle's trust: it names what to refuse, it cannot make a refused receipt valid.
	RevokedDelegations []RevokedDelegation `json:"revoked_delegations,omitempty"`
	// Notes are what the maker of the bundle could not include, such as a key set it failed to read. Verify
	// repeats them in its report so the person checking sees why a key is missing.
	Notes []string `json:"notes,omitempty"`
}

// Options are what the person checking brings. Both are optional, and each adds a check.
type Options struct {
	// Root is the pinned trust anchor. When set, every key that signed a head in the bundle must chain to it.
	Root *x509.CertPool
	// Saved are heads kept outside AuthFI, such as those a log stream delivered.
	Saved []Head
	// PQ checks an ML-DSA-65 signature. The verify package imports only the standard library, so the caller brings the
	// implementation. With none, the ML-DSA-65 signature of a hybrid head is read but not verified, and the report says so.
	PQ PQVerify
	// PQAlg checks a signature of either ML-DSA algorithm a hybrid head may name (ML-DSA-65, ML-DSA-87). When set it is
	// used for both and PQ is ignored; PQ alone covers ML-DSA-65 only, so an ML-DSA-87 head is then read but not verified.
	PQAlg PQAlgVerify
	// RequirePQ demands that the chain carries hybrid heads, that the newest head is hybrid, and that the ML-DSA
	// signatures were verified. A classical-only tape fails.
	RequirePQ bool
}

// Report is the outcome. OK is false once anything in Failures is set.
type Report struct {
	OK bool
	// FromSeq and ToSeq bound the entries checked; 0 when there were none.
	FromSeq, ToSeq int64
	Entries        int
	// SignedTo is the highest position in the bundle a good signature covers; 0 when none does.
	SignedTo int64
	// Backfilled is how many of the bundle's verified heads were signed after the fact. They vouch for the chain as of
	// their signing time, not as of the time the entries were recorded.
	Backfilled int
	// Unsigned is how many entries come after SignedTo. They are linked but nothing vouches for them yet.
	Unsigned int64
	// V1Entries, V2Entries and V3Entries are how many entries use each hash version. A version 1 hash does not cover the
	// entry's outcome, so an outcome on a version 1 entry is as the bundle's maker stated it and no check vouches for it.
	V1Entries, V2Entries, V3Entries int
	// ChainStartsAtGenesis is true when the first entry has no predecessor. When false, older entries were
	// removed by retention or are outside this window.
	ChainStartsAtGenesis bool
	// Certified is true when a root was given and every signing key chained to it.
	Certified bool
	// SavedChecked is how many saved heads fell in the window and matched.
	SavedChecked int
	// Receipts is how many distinct decision receipts passed every check: signature, key, tenant and place.
	Receipts int
	// Calls is how many governed calls (mcp.tool.call entries) are in the window.
	Calls int
	// ReceiptsMissing is how many of those calls have no verified decision receipt although they should.
	ReceiptsMissing int
	// CallsBeforeReceipts is how many carry no receipt because they were made before receipts began.
	CallsBeforeReceipts int
	// DecisionsWithoutCall is how many allowed decisions, older than DecisionSettle before the end of the window, no
	// call entry names. It is a note: the call may not have completed.
	DecisionsWithoutCall int
	// RefusedForWantOfReceipt is how many calls the gateway refused because it could not sign their receipt, and
	// which therefore have none.
	RefusedForWantOfReceipt int
	// CallsAtEdge is how many carry a receipt id whose receipt is not in the window, near its edge, where
	// the receipt may be recorded just outside it. A wider window settles them.
	CallsAtEdge int
	// HybridHeads is how many heads carry a hybrid part that was checked. HybridSince is the position from which the
	// chain's heads are hybrid; 0 when no head carries a hybrid part.
	HybridHeads int
	HybridSince int64
	Failures    []string
	Notes       []string
}

// EntryHash is the chain's hash of one event, over the hash before it.
func EntryHash(prev, id, actor, action, resource, recordedAt string, metadata []byte) string {
	const us = "\x1f"
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte(us + id))
	h.Write([]byte(us + actor))
	h.Write([]byte(us + action))
	h.Write([]byte(us + resource))
	h.Write([]byte(us + recordedAt))
	h.Write([]byte(us))
	h.Write(metadata)
	return hex.EncodeToString(h.Sum(nil))
}

// EntryHashV3 is the chain's hash of one event under hash version 3: the fields of EntryHashV2 under the tag "v3", hashed
// with SHA-384 and written as 96 hex digits. The unit separator keeps the fields apart exactly as in version 2.
func EntryHashV3(prev, id, actor, action, resource, recordedAt string, metadata []byte, outcome string) string {
	const us = "\x1f"
	h := sha512.New384()
	h.Write([]byte("v3"))
	h.Write([]byte(us + prev))
	h.Write([]byte(us + id))
	h.Write([]byte(us + actor))
	h.Write([]byte(us + action))
	h.Write([]byte(us + resource))
	h.Write([]byte(us + recordedAt))
	h.Write([]byte(us))
	h.Write(metadata)
	h.Write([]byte(us + outcome))
	return hex.EncodeToString(h.Sum(nil))
}

// EntryHashV2 is the chain's hash of one event under hash version 2: the version tag, then the fields of EntryHash in
// the same order, then the outcome ("" when the event has none). Metadata is JSON, which cannot hold a raw US byte, and
// the outcome is lowercase letters and underscores, so the last US separates them without ambiguity.
func EntryHashV2(prev, id, actor, action, resource, recordedAt string, metadata []byte, outcome string) string {
	const us = "\x1f"
	h := sha256.New()
	h.Write([]byte("v2"))
	h.Write([]byte(us + prev))
	h.Write([]byte(us + id))
	h.Write([]byte(us + actor))
	h.Write([]byte(us + action))
	h.Write([]byte(us + resource))
	h.Write([]byte(us + recordedAt))
	h.Write([]byte(us))
	h.Write(metadata)
	h.Write([]byte(us + outcome))
	return hex.EncodeToString(h.Sum(nil))
}

// HeadMessage is the exact bytes signed for a tenant's chain head at seq.
func HeadMessage(tenant string, seq int64, entryHash string) []byte {
	return headMessage(HeadPrefix, tenant, seq, entryHash)
}

// BackfillHeadMessage is the exact bytes signed for a backfilled head.
func BackfillHeadMessage(tenant string, seq int64, entryHash string) []byte {
	return headMessage(BackfillHeadPrefix, tenant, seq, entryHash)
}

func headMessage(prefix, tenant string, seq int64, entryHash string) []byte {
	return []byte(prefix + "\n" + tenant + "\n" + strconv.FormatInt(seq, 10) + "\n" + entryHash)
}

// Verify checks b.
func Verify(b Bundle, o Options) Report {
	r := Report{Entries: len(b.Entries)}
	fail := func(format string, args ...any) { r.Failures = append(r.Failures, fmt.Sprintf(format, args...)) }
	for _, n := range b.Notes {
		r.Notes = append(r.Notes, "the maker of this bundle says: "+n)
	}

	if b.Format != Format && b.Format != FormatV2 && b.Format != FormatV3 {
		fail("the bundle's format is %q, this verifier reads %q, %q and %q", b.Format, Format, FormatV2, FormatV3)
	}
	if b.TenantID == "" {
		fail("the bundle names no tenant")
	}

	bySeq := make(map[int64]string, len(b.Entries))
	sw := hashSwitch{} // the newest hash version seen so far and where it began
	for i, e := range b.Entries {
		if i == 0 {
			r.FromSeq = e.Seq
			r.ChainStartsAtGenesis = e.PrevHash == ""
		} else {
			before := b.Entries[i-1]
			if e.Seq != before.Seq+1 {
				fail("entries jump from position %d to %d: entries are missing", before.Seq, e.Seq)
			}
			if e.PrevHash != before.EntryHash {
				fail("position %d does not link to the one before it", e.Seq)
			}
		}
		checkEntryHash(e, b.Format, &sw, &r, fail)
		bySeq[e.Seq] = e.EntryHash
		r.ToSeq = e.Seq
	}

	// The newest time each key is said to have signed: a certificate is judged at that moment, because a
	// retired key's certificate expires and its old signatures still stand.
	used := usedKeys{}
	var hybridHeads []Head
	uncheckedSet := map[string]bool{}
	pqUsed := map[string]time.Time{}
	pqKeys := map[string]Key{}
	for _, h := range b.Heads {
		k, err := checkHead(b.TenantID, h, b.Keys)
		if err != nil {
			fail("the head at position %d: %v", h.Seq, err)
			continue
		}
		at, _ := time.Parse(time.RFC3339, h.SignedAt)
		used.note(k, at)
		if h.Hybrid != nil {
			hybridHeads = append(hybridHeads, h)
			res, err := checkHybrid(b.TenantID, h, k, b.Keys, o)
			if err != nil {
				fail("the head at position %d, hybrid part: %v", h.Seq, err)
				continue
			}
			used.note(res.classical, at)
			if !res.pqChecked {
				uncheckedSet[res.pqAlg] = true
			}
			if t, ok := pqUsed[res.pq.Kid]; !ok || at.After(t) {
				pqUsed[res.pq.Kid] = at
			}
			pqKeys[res.pq.Kid] = res.pq
			r.HybridHeads++
		}
		hash, inWindow := bySeq[h.Seq]
		if !inWindow {
			continue
		}
		if hash != h.EntryHash {
			fail("the entry at position %d is not the one that was signed: the tape was rewritten after signing", h.Seq)
			continue
		}
		if h.Backfilled {
			r.Backfilled++
		}
		if h.Seq > r.SignedTo {
			r.SignedTo = h.Seq
		}
	}
	var unchecked []string
	for _, alg := range []string{AlgMLDSA65, AlgMLDSA87} {
		if uncheckedSet[alg] {
			unchecked = append(unchecked, alg)
		}
	}
	checkHybridChain(b.Heads, hybridHeads, o.RequirePQ, unchecked, &r, fail)
	if len(unchecked) > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("hybrid heads were found, but no %s verifier was given, so their %s signatures were not checked",
			strings.Join(unchecked, " or "), strings.Join(unchecked, " or ")))
	}
	if r.SignedTo == 0 {
		r.Notes = append(r.Notes, "no signed head covers these entries, so only the links between them were checked")
	} else {
		r.Unsigned = r.ToSeq - r.SignedTo
	}
	if r.V1Entries > 0 && r.V2Entries+r.V3Entries > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d entries use hash version 1 and %d use a later version: an outcome is covered by the hash only from position %d", r.V1Entries, r.V2Entries+r.V3Entries, sw.outcomeFrom))
	} else if r.V1Entries > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d entries use hash version 1, which does not cover an entry's outcome", r.V1Entries))
	}
	if r.Backfilled > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d signed heads were signed after the fact: each vouches for the chain as it stands at the time it was signed, not as it stood when its entry was recorded", r.Backfilled))
	}
	if !r.ChainStartsAtGenesis && len(b.Entries) > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("entries before position %d are not in this bundle", r.FromSeq))
	}

	checkReceipts(b, &r, fail, used)

	if o.Root != nil {
		r.Certified = len(used) > 0
		for _, u := range used {
			if err := checkCertified(u.key, o.Root, u.at); err != nil {
				r.Certified = false
				fail("%s key %s: %v", u.key.use(), u.key.Kid, err)
			}
		}
		checkPQCertified(pqKeys, pqUsed, o.Root, &r, fail)
	} else if len(used) > 0 || len(pqKeys) > 0 {
		r.Notes = append(r.Notes, "no root was given, so the signatures were checked but not who holds the key")
	}

	for _, s := range o.Saved {
		if s.Seq > r.ToSeq {
			if !shouldReach(b, s) {
				r.Notes = append(r.Notes, fmt.Sprintf("the head you saved at position %d is past this bundle, which ends at %d: download a newer bundle to check it", s.Seq, r.ToSeq))
				continue
			}
			fail("you hold a head at position %d, past the end of this bundle at %d: entries were removed from the end", s.Seq, r.ToSeq)
			continue
		}
		hash, inWindow := bySeq[s.Seq]
		if !inWindow {
			r.Notes = append(r.Notes, fmt.Sprintf("the head you saved at position %d is outside this bundle", s.Seq))
			continue
		}
		if hash != s.EntryHash {
			fail("the head you saved at position %d disagrees with this bundle: the tape was rewritten", s.Seq)
			continue
		}
		r.SavedChecked++
	}

	r.OK = len(r.Failures) == 0
	return r
}

// hashSwitch tracks the newest hash version seen along a chain, where it began, and where the outcome began to be covered.
type hashSwitch struct {
	version     int
	at          int64
	outcomeFrom int64
}

// checkEntryHash recomputes one entry's hash under the version it names. Versions never decrease: the first entry of a
// higher version is the switch, and an entry of a lower version after it is a downgrade. A bundle in the version 1 format
// holds no version 2 or 3 entry, and one in the version 2 format holds no version 3 entry.
func checkEntryHash(e Entry, format string, sw *hashSwitch, r *Report, fail func(string, ...any)) {
	if err := hashInputsAreUnambiguous(e); err != nil {
		fail("position %d: %v", e.Seq, err)
		return
	}
	v := e.version()
	if v < HashV1 || v > HashV3 {
		fail("position %d names hash version %d, which this verifier does not know", e.Seq, e.HashVersion)
		return
	}
	if v < sw.version {
		fail("position %d uses hash version %d after version %d began at position %d: a downgrade", e.Seq, v, sw.version, sw.at)
		return
	}
	if v > sw.version {
		sw.version, sw.at = v, e.Seq
		if v >= HashV2 && sw.outcomeFrom == 0 {
			sw.outcomeFrom = e.Seq
		}
	}
	switch v {
	case HashV1:
		r.V1Entries++
		if got := EntryHash(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata)); got != e.EntryHash {
			fail("position %d says something other than what was hashed: the entry was changed", e.Seq)
		}
	case HashV2:
		r.V2Entries++
		if format != FormatV2 && format != FormatV3 {
			fail("position %d is hash version 2, but the bundle's format is %q, not %q", e.Seq, format, FormatV2)
			return
		}
		if got := EntryHashV2(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata), e.Outcome); got != e.EntryHash {
			fail("position %d: the entry or its outcome was altered after it was hashed (hash version 2)", e.Seq)
		}
	case HashV3:
		r.V3Entries++
		if format != FormatV3 {
			fail("position %d is hash version 3, but the bundle's format is %q, not %q", e.Seq, format, FormatV3)
			return
		}
		if got := EntryHashV3(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata), e.Outcome); got != e.EntryHash {
			fail("position %d: the entry or its outcome was altered after it was hashed (hash version 3)", e.Seq)
		}
	}
}

// hashInputsAreUnambiguous refuses an entry whose fields could be read as other fields once joined by the unit separator:
// a field, the previous hash included, holding the separator byte, or an outcome outside lowercase letters and
// underscores. Without it, a version 2 entry's bytes could be presented as a version 1 entry with the version tag and
// the outcome moved into other fields.
func hashInputsAreUnambiguous(e Entry) error {
	for name, v := range map[string]string{"previous hash": e.PrevHash, "id": e.ID, "actor": e.Actor, "action": e.Action,
		"resource": e.Resource, "recorded_at": e.RecordedAt, "metadata": e.Metadata, "outcome": e.Outcome} {
		if strings.ContainsRune(v, 0x1f) {
			return fmt.Errorf("the %s holds the unit separator byte, which the hash uses between fields", name)
		}
	}
	for _, c := range e.Outcome {
		if (c < 'a' || c > 'z') && c != '_' {
			return fmt.Errorf("the outcome is not lowercase letters and underscores")
		}
	}
	return nil
}

// shouldReach reports whether b should contain the saved head: it was asked to reach that position, or it
// was asked for the newest and the head was signed before b was made. An older bundle or a narrower window
// ending short of a head says nothing about the tape.
func shouldReach(b Bundle, s Head) bool {
	if b.RequestedToSeq != 0 {
		return b.RequestedToSeq >= s.Seq
	}
	signed, err := time.Parse(time.RFC3339, s.SignedAt)
	if err != nil {
		return true
	}
	made, err := time.Parse(time.RFC3339, b.GeneratedAt)
	if err != nil {
		return true
	}
	return !signed.After(made)
}

// usedKey is a key that signed something checked, with the newest time it is said to have signed.
type usedKey struct {
	key Key
	at  time.Time
}

type usedKeys map[string]usedKey

// note records that k signed something at the given time, keeping the newest.
func (u usedKeys) note(k Key, at time.Time) {
	id := k.use() + "/" + k.Kid
	if prev, ok := u[id]; !ok || at.After(prev.at) || prev.at.IsZero() {
		u[id] = usedKey{key: k, at: at}
	}
}

// keyFor finds the key kid for a signature of the given use. A key of another use is named as such: it
// signs other statements, and its signature here is the cross-use forgery the separate keys exist to stop.
func keyFor(keys []Key, kid, use, signs string) (Key, error) {
	var other string
	for _, k := range keys {
		if k.Kid != kid {
			continue
		}
		if k.use() == use {
			if k.Status == keyRevoked {
				return Key{}, fmt.Errorf("key %s was revoked, so its signature cannot be relied on", kid)
			}
			return k, nil
		}
		other = k.use()
	}
	if other != "" {
		return Key{}, fmt.Errorf("key %s is a %s key and may not sign %s", kid, other, signs)
	}
	return Key{}, fmt.Errorf("key %s is not in the bundle", kid)
}

// publicKey is the Ed25519 public value of an Ed25519 JWK.
func publicKey(k Key) (ed25519.PublicKey, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return nil, fmt.Errorf("key %s is not an Ed25519 key", k.Kid)
	}
	pub, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key %s has no usable public value", k.Kid)
	}
	return ed25519.PublicKey(pub), nil
}

// checkHead checks one head's signature under the audit_head key it names.
func checkHead(tenant string, h Head, keys []Key) (Key, error) {
	if h.Algorithm != "Ed25519" {
		return Key{}, fmt.Errorf("signed with %q; only Ed25519 is accepted", h.Algorithm)
	}
	k, err := keyFor(keys, h.KeyID, UseAuditHead, "a head")
	if err != nil {
		return Key{}, err
	}
	pub, err := publicKey(k)
	if err != nil {
		return Key{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(h.Signature)
	if err != nil {
		return Key{}, fmt.Errorf("the signature is not base64url")
	}
	msg := HeadMessage(tenant, h.Seq, h.EntryHash)
	if h.Backfilled {
		msg = BackfillHeadMessage(tenant, h.Seq, h.EntryHash)
	}
	if !ed25519.Verify(pub, msg, sig) {
		return Key{}, fmt.Errorf("the signature does not verify under key %s", h.KeyID)
	}
	return k, nil
}

// checkCertified checks that the key's certificate is for this key and chained to root at the given
// time. A zero time means now. A key's certificates are renewed and only the newest is listed, so a time
// before this one was issued is judged at its issue.
func checkCertified(k Key, root *x509.CertPool, at time.Time) error {
	if len(k.X5C) == 0 {
		return fmt.Errorf("it carries no certificate, so nothing says who holds it")
	}
	certs := make([]*x509.Certificate, 0, len(k.X5C))
	for i, raw := range k.X5C {
		der, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return fmt.Errorf("certificate %d is not base64: %w", i, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("certificate %d does not parse: %w", i, err)
		}
		certs = append(certs, c)
	}
	if k.Kty == "AKP" {
		if err := leafHoldsPQKey(certs[0], k); err != nil {
			return err
		}
	} else {
		leaf, ok := certs[0].PublicKey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("its certificate is not for an Ed25519 key")
		}
		pub, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || !leaf.Equal(ed25519.PublicKey(pub)) {
			return fmt.Errorf("its certificate is for a different key")
		}
	}
	if !at.IsZero() && at.Before(certs[0].NotBefore) {
		at = certs[0].NotBefore
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: root, Intermediates: intermediates, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("its certificate does not chain to the root: %w", err)
	}
	return nil
}
