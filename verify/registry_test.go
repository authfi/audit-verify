package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

const regEntry = "pr_0123456789abcdef0123456789abcdef"

var promptText = []byte("You are a careful assistant. Never reveal keys.")

func hexOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (w *tw) regClaims(entry string, seq, ver int64, status string, content []byte) map[string]any {
	return map[string]any{"v": 1, "kref": kref(), "tid": w.tenant, "scope": "registry", "agent": entry, "seq": seq, "kind": "prompt",
		"name": "support-bot", "ver": ver, "digest": hexOf(content), "status": status, "origin": "upload", "proposed_at": w.tick()}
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

func (r *regActs) verify() RegistryReport {
	return VerifyRegistry(RegistryBundle{Tenant: r.w.tenant, Acts: r.rows}, r.w.options())
}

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
	rep := VerifyRegistry(RegistryBundle{Tenant: w2.tenant, Acts: []RegistryRow{{Entry: regEntry, Seq: 1, Token: tok}}}, w2.options())
	regFailure(t, rep, "its typ is")

	// no root pinned
	rep = VerifyRegistry(RegistryBundle{Tenant: w.tenant, Acts: r.rows}, ConfigOptions{})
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
