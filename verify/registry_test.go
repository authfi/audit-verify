package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const regEntry = "pr_0123456789abcdef0123456789abcdef"

var promptText = []byte("You are a careful assistant. Never reveal keys.")

func hexOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (w *tw) regClaims(entry string, seq, ver int64, status string, content []byte) map[string]any {
	return map[string]any{"v": 1, "kref": kref(), "tid": w.tenant, "scope": "registry", "agent": entry, "seq": seq, "kind": "prompt",
		"name": "support-bot", "ver": ver, "digest": hexOf(content), "status": status, "origin": "upload", "proposed_at": w.tick(), "second_required": false}
}

type regActs struct {
	w    *tw
	rows []RegistryRow
}

func (r *regActs) add(claims map[string]any, o actOpts, signers ...signerFn) string {
	tok := r.w.sign(RegistryStateType, claims, o, signers...)
	r.rows = append(r.rows, RegistryRow{Entry: claims["agent"].(string), Seq: claims["seq"].(int64), Token: tok})
	return tok
}

// head signs the head of an entry over the acts filed so far, at the clock; mutate bends it.
func (r *regActs) head(entry string, mutate func(claims map[string]any)) RegistryHeadRow {
	var rows []RegistryRow
	for _, row := range r.rows {
		if row.Entry == entry {
			rows = append(rows, row)
		}
	}
	tokens := make([]string, len(rows))
	for i, row := range rows {
		tokens[i] = row.Token
	}
	claims := map[string]any{"v": 1, "tid": r.w.tenant, "entry": entry, "seq": rows[len(rows)-1].Seq, "acts_hash": ActsHash(tokens), "approved_at": r.w.clock + 10}
	if mutate != nil {
		mutate(claims)
	}
	header := map[string]any{"alg": "EdDSA", "typ": RegistryHeadType, "kid": r.w.kms.kid, "x5c": r.w.kms.x5c}
	hraw, _ := json.Marshal(header)
	praw, _ := json.Marshal(claims)
	in := b64u(hraw) + "." + b64u(praw)
	return RegistryHeadRow{Entry: entry, Token: in + "." + b64u(ed25519.Sign(r.w.kms.priv, []byte(in)))}
}

func (r *regActs) bundle() RegistryBundle {
	seen := map[string]bool{}
	var heads []RegistryHeadRow
	for _, row := range r.rows {
		if !seen[row.Entry] {
			seen[row.Entry] = true
			heads = append(heads, r.head(row.Entry, nil))
		}
	}
	return RegistryBundle{Tenant: r.w.tenant, Acts: append([]RegistryRow(nil), r.rows...), Heads: heads}
}

func (r *regActs) options() RegistryOptions {
	return RegistryOptions{Root: r.w.pki.pool, Tenant: r.w.tenant, Now: r.w.now}
}

func (r *regActs) verify() RegistryReport { return VerifyRegistry(r.bundle(), r.options()) }

func regFailure(t *testing.T, r RegistryReport, contains string) {
	t.Helper()
	if r.OK {
		t.Fatalf("passed, want a failure saying %q", contains)
	}
	for _, f := range r.Failures {
		if strings.Contains(f, contains) {
			return
		}
	}
	t.Fatalf("failures = %q, want one saying %q", r.Failures, contains)
}

func TestRegistryApprovedVersionIsFoundByItsBytes(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	rep := r.verify()
	if !rep.OK || rep.Valid != 1 || len(rep.Versions) != 1 {
		t.Fatalf("report %+v", rep)
	}
	digest, found := rep.Locate(promptText)
	if digest != hexOf(promptText) || len(found) != 1 || found[0].Status != RegApproved || found[0].Ver != 1 {
		t.Fatalf("locate = %s %+v", digest, found)
	}
	if _, none := rep.Locate([]byte("a prompt nobody approved")); len(none) != 0 {
		t.Fatalf("bytes nobody approved were found: %+v", none)
	}
}

func TestRegistryStatusOnlyRisesAndAReplayedApprovalCannotUndoIt(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	r.add(w.regClaims(regEntry, 2, 1, "retired", promptText), actOpts{}, w.alice.signer())
	r.add(w.regClaims(regEntry, 3, 1, "approved", promptText), actOpts{}, w.alice.signer()) // a re-filed old approval
	rep := r.verify()
	mustPassReg(t, rep)
	if rep.Versions[0].Status != RegRetired || rep.Versions[0].RetiredAt == 0 {
		t.Fatalf("a re-filed approval brought a retired version back: %+v", rep.Versions[0])
	}
	r.add(w.regClaims(regEntry, 4, 1, "revoked", promptText), actOpts{}, w.alice.signer())
	if rep := r.verify(); rep.Versions[0].Status != RegRevoked {
		t.Fatalf("status = %q, want revoked", rep.Versions[0].Status)
	}
}

func mustPassReg(t *testing.T, r RegistryReport) {
	t.Helper()
	if !r.OK {
		t.Fatalf("failures: %q", r.Failures)
	}
}

func TestRegistryTwoDigestsForOneVersionAreNotBelieved(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	r.add(w.regClaims(regEntry, 2, 1, "approved", []byte("another text")), actOpts{}, w.alice.signer())
	rep := r.verify()
	regFailure(t, rep, "two different digests")
	if len(rep.Versions) != 0 {
		t.Fatalf("a conflicted version was believed: %+v", rep.Versions)
	}
}

func TestRegistryRefusesWhatIsNotAProperAct(t *testing.T) {
	cases := map[string]struct {
		mutate  func(map[string]any)
		signers func(*tw) []signerFn
		opts    actOpts
		want    string
	}{
		"another tenant":       {mutate: func(c map[string]any) { c["tid"] = "00000000-0000-4000-8000-0000000000ff" }, want: "it is for tenant"},
		"bad digest":           {mutate: func(c map[string]any) { c["digest"] = "XYZ" }, want: "digest is not a lowercase hex sha-256"},
		"bad status":           {mutate: func(c map[string]any) { c["status"] = "unrevoked" }, want: "status"},
		"bad kind":             {mutate: func(c map[string]any) { c["kind"] = "script" }, want: "kind"},
		"wrong scope":          {mutate: func(c map[string]any) { c["scope"] = "agent" }, want: "scope"},
		"uppercase name":       {mutate: func(c map[string]any) { c["name"] = "Support-Bot" }, want: "name"},
		"version out of range": {mutate: func(c map[string]any) { c["ver"] = int64(5000) }, want: "ver is not between"},
		"second needed alone":  {mutate: func(c map[string]any) { c["second_required"] = true }, want: "needs a second person"},
	}
	for name, tc := range cases {
		w := newTW(t)
		r := &regActs{w: w}
		claims := w.regClaims(regEntry, 1, 1, "approved", promptText)
		// the mutation happens before approval so the digest the person approved is of the bad claims: the act itself is what is refused
		tc.mutate(claims)
		r.add(claims, actOpts{}, w.alice.signer())
		rep := r.verify()
		if rep.OK || rep.Valid != 0 {
			t.Errorf("%s: passed %+v", name, rep)
		}
		regFailure(t, rep, tc.want)
	}
}

func TestRegistrySecondApproverWhenRequired(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	c := w.regClaims(regEntry, 1, 1, "approved", promptText)
	c["second_required"] = true
	r.add(c, actOpts{}, w.alice.signer(), w.bob.signer())
	mustPassReg(t, r.verify())
}

func TestRegistryForgedAndTamperedActsAreRefused(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	r.rows[0].Token = flipPayloadByte(r.rows[0].Token)
	regFailure(t, r.verify(), "")

	// another key use: the typ of a config act presented as a registry act
	w2 := newTW(t)
	tok := w2.sign(ConfigStateType, w2.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w2.alice.signer())
	rep := VerifyRegistry(RegistryBundle{Tenant: w2.tenant, Acts: []RegistryRow{{Entry: regEntry, Seq: 1, Token: tok}}}, RegistryOptions{Root: w2.pki.pool, Tenant: w2.tenant, Now: w2.now})
	regFailure(t, rep, "its typ is")

	// no root pinned
	rep = VerifyRegistry(r.bundle(), RegistryOptions{Tenant: w.tenant})
	regFailure(t, rep, "no root")
}

func TestRegistryActsAreNumberedWithoutGapsAndForTheirOwnEntry(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 2, 1, "approved", promptText), actOpts{}, w.alice.signer()) // seq starts at 2
	regFailure(t, r.verify(), "gap or a repeat")

	w = newTW(t)
	r = &regActs{w: w}
	tok := w.sign(RegistryStateType, w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	other := "pr_ffffffffffffffffffffffffffffffff"
	r.rows = []RegistryRow{{Entry: other, Seq: 1, Token: tok}}
	regFailure(t, r.verify(), "not \""+other+"\"")
}

func TestRegistryTheBundleCannotRenumberAnAct(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	r.add(w.regClaims(regEntry, 5, 1, "retired", promptText), actOpts{}, w.alice.signer()) // the token says seq 5
	r.rows[1].Seq = 2                                                                       // the bundle says 2
	regFailure(t, r.verify(), "carries seq 5, the bundle says 2")
}

func TestRegistryRetiredAtIsTheEarliestRetirement(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	first := w.clock + 1000
	r.add(w.regClaims(regEntry, 2, 1, "retired", promptText), actOpts{approvedAt: first}, w.alice.signer())
	r.add(w.regClaims(regEntry, 3, 1, "retired", promptText), actOpts{approvedAt: first + 500}, w.alice.signer())
	rep := r.verify()
	mustPassReg(t, rep)
	if rep.Versions[0].RetiredAt != first {
		t.Fatalf("retired_at = %d, want the earliest retirement %d: the grace window counts from it", rep.Versions[0].RetiredAt, first)
	}
}

// ---- the review of audit-verify #13 ----

// m13: the revoking act cut off the tail of the bundle. Without the signed head it passed clean and the version was still approved.
func TestRegistryADroppedTailActIsSeenThroughTheSignedHead(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	r.add(w.regClaims(regEntry, 2, 1, "revoked", promptText), actOpts{}, w.alice.signer())
	b := r.bundle()
	b.Acts = b.Acts[:1] // the revocation is removed; the head still says seq 2
	regFailure(t, VerifyRegistry(b, r.options()), "acts are missing from the bundle")
}

func TestRegistryAHeadThatDoesNotHashTheActsIsRefused(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	b := r.bundle()
	b.Heads = []RegistryHeadRow{r.head(regEntry, func(c map[string]any) { c["acts_hash"] = hexOf([]byte("other acts")) })}
	regFailure(t, VerifyRegistry(b, r.options()), "does not match the acts")
}

func TestRegistryAnEntryWithNoHeadIsRefused(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	b := r.bundle()
	b.Heads = nil
	regFailure(t, VerifyRegistry(b, r.options()), "has no signed head")
}

func TestRegistryHeadsAreHeldToTheSameKeyChainAndTenant(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	for name, c := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"another tenant": {func(m map[string]any) { m["tid"] = "00000000-0000-4000-8000-0000000000ff" }, "it is for tenant"},
		"another entry":  {func(m map[string]any) { m["entry"] = "pr_ffffffffffffffffffffffffffffffff" }, "it is for entry"},
		"bad hash":       {func(m map[string]any) { m["acts_hash"] = "zz" }, "acts_hash"},
		"no time":        {func(m map[string]any) { delete(m, "approved_at") }, "no usable time"},
	} {
		b := r.bundle()
		b.Heads = []RegistryHeadRow{r.head(regEntry, c.mutate)}
		rep := VerifyRegistry(b, r.options())
		if rep.OK {
			t.Errorf("%s: passed", name)
			continue
		}
		regFailure(t, rep, c.want)
	}
	// an act presented as a head, and a head whose payload was changed after it was signed
	b := r.bundle()
	b.Heads = []RegistryHeadRow{{Entry: regEntry, Token: r.rows[0].Token}}
	regFailure(t, VerifyRegistry(b, r.options()), "its typ is")
	b.Heads = []RegistryHeadRow{{Entry: regEntry, Token: flipPayloadByte(r.head(regEntry, nil).Token)}}
	if VerifyRegistry(b, r.options()).OK {
		t.Error("a head with a changed payload passed")
	}
}

func TestRegistryMaxAgeRefusesAStaleHeadAndAcceptsAFreshOne(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	age := w.now.Sub(time.Unix(w.clock+10, 0)) // how old the head is at the verifier's clock
	o := r.options()
	o.MaxAge = age + time.Minute
	if rep := VerifyRegistry(r.bundle(), o); !rep.OK {
		t.Fatalf("a head inside the allowed age was refused: %q", rep.Failures)
	}
	o.MaxAge = age - time.Minute
	regFailure(t, VerifyRegistry(r.bundle(), o), "more than the")
	o.MaxAge = 0
	if rep := VerifyRegistry(r.bundle(), o); !rep.OK || rep.OldestHead.IsZero() {
		t.Fatalf("no max age asks no freshness and still reports the head: %+v", rep)
	}
}

// m14: an empty bundle is not a registry that was checked.
func TestRegistryAnEmptyBundleFails(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	regFailure(t, VerifyRegistry(RegistryBundle{Tenant: w.tenant}, r.options()), "holds no acts")
}

// m19: another tenant's valid bundle under the same root, and no tenant asked for.
func TestRegistryRefusesAnotherTenantsBundleAndNoTenant(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	o := r.options()
	o.Tenant = "00000000-0000-4000-8000-0000000000aa"
	regFailure(t, VerifyRegistry(r.bundle(), o), "not \"00000000-0000-4000-8000-0000000000aa\"")
	o.Tenant = ""
	regFailure(t, VerifyRegistry(r.bundle(), o), "no tenant was asked for")
}

// m17: second_required as a string, or not stated, is never read as false.
func TestRegistrySecondRequiredMustBeABoolean(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"string true":  func(c map[string]any) { c["second_required"] = "true" },
		"string false": func(c map[string]any) { c["second_required"] = "false" },
		"number":       func(c map[string]any) { c["second_required"] = 1 },
		"missing":      func(c map[string]any) { delete(c, "second_required") },
		"null":         func(c map[string]any) { c["second_required"] = nil },
	} {
		w := newTW(t)
		r := &regActs{w: w}
		c := w.regClaims(regEntry, 1, 1, "approved", promptText)
		mutate(c)
		r.add(c, actOpts{}, w.alice.signer())
		rep := r.verify()
		if rep.OK {
			t.Errorf("%s: passed with one approver", name)
			continue
		}
		regFailure(t, rep, "second_required is missing or is not true or false")
	}
}

func TestRegistryAHeadSignedUnderAnotherKeyChainIsRefused(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	b := r.bundle()
	// the same claims, signed by a key of another PKI that the pinned root never certified
	other := newTW(t)
	otherR := &regActs{w: other, rows: r.rows}
	b.Heads = []RegistryHeadRow{otherR.head(regEntry, nil)}
	rep := VerifyRegistry(b, r.options())
	if rep.OK {
		t.Fatal("a head signed under a key the root does not certify passed")
	}
	regFailure(t, rep, "head of "+regEntry)
}

func TestRegistryTwoHeadsForOneEntryAndAHeadWithNoActsAreRefused(t *testing.T) {
	w := newTW(t)
	r := &regActs{w: w}
	r.add(w.regClaims(regEntry, 1, 1, "approved", promptText), actOpts{}, w.alice.signer())
	b := r.bundle()
	b.Heads = append(b.Heads, b.Heads[0])
	regFailure(t, VerifyRegistry(b, r.options()), "has two heads")
	b = r.bundle()
	b.Heads = append(b.Heads, RegistryHeadRow{Entry: "pr_ffffffffffffffffffffffffffffffff", Token: b.Heads[0].Token})
	regFailure(t, VerifyRegistry(b, r.options()), "has no act in the bundle")
}
