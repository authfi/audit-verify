package hybridtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/authfi/audit-verify/internal/hybridfixture"
	"github.com/authfi/audit-verify/internal/legacyverify"
	"github.com/authfi/audit-verify/internal/pqsig"
	"github.com/authfi/audit-verify/verify"
)

const goldenPath = "testdata/hybrid-bundle.json"

func signer() hybridfixture.Signer { return hybridfixture.NewSigner() }

func golden(t *testing.T) verify.Bundle {
	t.Helper()
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var b verify.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// run verifies b with the ML-DSA-65 implementation, as the command does.
func run(b verify.Bundle, requirePQ bool) verify.Report {
	return verify.Verify(b, verify.Options{PQ: pqsig.Verify, RequirePQ: requirePQ})
}

// mutated copies the golden bundle, lets edit change the copy, and verifies it.
func mutated(t *testing.T, requirePQ bool, edit func(b *verify.Bundle)) verify.Report {
	t.Helper()
	raw, _ := json.Marshal(golden(t))
	var b verify.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	edit(&b)
	return run(b, requirePQ)
}

// refused asserts the report fails and that one failure says want.
func refused(t *testing.T, r verify.Report, want string) {
	t.Helper()
	if r.OK {
		t.Fatalf("passed, want a failure containing %q", want)
	}
	for _, f := range r.Failures {
		if strings.Contains(f, want) {
			return
		}
	}
	t.Fatalf("failures %q do not contain %q", r.Failures, want)
}

func head(b *verify.Bundle, seq int64) *verify.Head {
	for i := range b.Heads {
		if b.Heads[i].Seq == seq {
			return &b.Heads[i]
		}
	}
	panic("no head")
}

func flip(v string) string {
	raw, _ := base64.RawURLEncoding.DecodeString(v)
	raw[len(raw)/2] ^= 0x01
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestTheGoldenFileIsWhatTheGeneratorWrites(t *testing.T) {
	b, err := signer().Bundle()
	if err != nil {
		t.Fatal(err)
	}
	want, err := hybridfixture.Encode(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("testdata/hybrid-bundle.json differs from what `go run ./tools/mkhybrid` writes")
	}
}

func TestAHybridTapePasses(t *testing.T) {
	r := run(golden(t), false)
	if !r.OK {
		t.Fatalf("failed: %q", r.Failures)
	}
	if r.HybridHeads != 2 || r.HybridSince != 4 || r.SignedTo != 6 {
		t.Fatalf("hybrid heads %d since %d signed to %d, want 2, 4, 6", r.HybridHeads, r.HybridSince, r.SignedTo)
	}
	if r := run(golden(t), true); !r.OK {
		t.Fatalf("--require-pq failed: %q", r.Failures)
	}
}

// The structure S and the bytes signed, written out by hand from the format description and not taken from the
// package's own helper, so a drift in the helper cannot also drift the test.
func TestTheBytesSignedAreTheFormat(t *testing.T) {
	b := golden(t)
	h := head(&b, 4)
	sig1, _ := base64.RawURLEncoding.DecodeString(h.Signature)
	legacy := sha256.Sum256(sig1)
	payload := sha256.Sum256([]byte("authfi.audit.chain-head.v1\n" + b.TenantID + "\n4\n" + h.EntryHash))
	want := "authfi-hybrid-v1\x00audit-head\x00" +
		`{"algs":[{"alg":"Ed25519","kid":"fixture-hybrid-ed25519-1","role":"classical"},{"alg":"ML-DSA-65","kid":"fixture-hybrid-mldsa65-1","role":"pq"}],` +
		`"hybrid_since":4,"legacy_sig_sha256":"` + hex.EncodeToString(legacy[:]) + `","payload_sha256":"` + hex.EncodeToString(payload[:]) + `",` +
		`"purpose":"audit-head","v":"authfi-hybrid-v1"}`
	got, err := verify.HybridMessage(b.TenantID, *h, 4, h.Hybrid.Algs)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("bytes signed\n got %q\nwant %q", got, want)
	}
	if verify.HybridPQContext != "authfi/audit-head/v1" {
		t.Fatalf("context %q", verify.HybridPQContext)
	}
}

func TestTheHeadObjectCarriesTheMembersTheDocumentationSays(t *testing.T) {
	raw, _ := os.ReadFile(goldenPath)
	var doc struct {
		Heads []map[string]json.RawMessage `json:"heads"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var hy map[string]json.RawMessage
	if err := json.Unmarshal(doc.Heads[1]["hybrid"], &hy); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"v", "hybrid_since", "algs", "classical_signature", "pq_signature"} {
		if _, ok := hy[k]; !ok {
			t.Errorf("hybrid member %q missing", k)
		}
	}
	for _, k := range []string{"seq", "entry_hash", "key_id", "algorithm", "signature"} {
		if _, ok := doc.Heads[1][k]; !ok {
			t.Errorf("head member %q missing", k)
		}
	}
	if string(doc.Heads[0]["hybrid"]) != "" {
		t.Error("the classical head at 3 carries a hybrid member")
	}
}

// A verifier built from the previous release (v1.4.0, frozen in internal/legacyverify) passes a hybrid tape: it
// checks signature 1 and ignores the extra members.
func TestAVerifierFromThePreviousReleasePassesAHybridTape(t *testing.T) {
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var old legacyverify.Bundle
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	r := legacyverify.Verify(old, legacyverify.Options{})
	if !r.OK || r.SignedTo != 6 || len(r.Failures) != 0 {
		t.Fatalf("the previous release fails the hybrid tape: ok %v signed to %d %q", r.OK, r.SignedTo, r.Failures)
	}
}

// The compatibility test above would pass for any verifier that ignored signatures, so show that the frozen one still
// checks signature 1 on the same tape.
func TestThePreviousReleaseStillChecksTheFirstSignature(t *testing.T) {
	raw, _ := os.ReadFile(goldenPath)
	var old legacyverify.Bundle
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	old.Heads[2].Signature = flip(old.Heads[2].Signature)
	if r := legacyverify.Verify(old, legacyverify.Options{}); r.OK {
		t.Fatal("the previous release passed a tape whose first signature was changed")
	}
}

func TestStripSignature2(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.ClassicalSignature = "" })
	refused(t, r, "classical signature is 0 bytes")
}

func TestStripSignature3(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.PQSignature = "" })
	refused(t, r, "ML-DSA-65 signature is 0 bytes")
}

func TestStripTheWholeHybridPartOfALaterHead(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid = nil })
	refused(t, r, "a downgrade")
}

func TestSwapTheTwoSignatures(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		hy := head(b, 6).Hybrid
		hy.ClassicalSignature, hy.PQSignature = hy.PQSignature, hy.ClassicalSignature
	})
	refused(t, r, "classical signature is too long")
}

func TestAChangedClassicalSignatureIsRefused(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { hy := head(b, 6).Hybrid; hy.ClassicalSignature = flip(hy.ClassicalSignature) })
	refused(t, r, "classical hybrid signature does not verify")
}

func TestAChangedMLDSASignatureIsRefused(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { hy := head(b, 6).Hybrid; hy.PQSignature = flip(hy.PQSignature) })
	refused(t, r, "ML-DSA-65 signature does not verify")
}

func TestReorderTheAlgorithmList(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		a := head(b, 6).Hybrid.Algs
		a[0], a[1] = a[1], a[0]
	})
	refused(t, r, "the algorithm list is not exactly")
}

func TestAnAlgorithmListOfTheWrongLength(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { hy := head(b, 6).Hybrid; hy.Algs = hy.Algs[:1] })
	refused(t, r, "the algorithm list is not exactly")
}

func TestAnotherAlgorithmInThePlaceOfML_DSA65(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[1].Alg = "ML-DSA-44" })
	refused(t, r, "the algorithm list is not exactly")
}

// A kid changed to another key that is in the bundle and of the right kind: the signatures were made under the
// first key, so they do not verify under the second.
func TestChangeTheClassicalKid(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[0].Kid = hybridfixture.ClassicalKid2 })
	refused(t, r, "does not verify under key "+hybridfixture.ClassicalKid2)
}

func TestChangeTheMLDSAKid(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[1].Kid = hybridfixture.PQKid2 })
	// The kid is inside S, so the classical signature, made over the original S, no longer verifies.
	refused(t, r, "classical hybrid signature does not verify")
}

func TestAKidThatIsNotInTheBundle(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[0].Kid = "nobody" })
	refused(t, r, "key nobody is not in the bundle")
}

// A key of the wrong use: the head's own key named as the classical hybrid key.
func TestTheHeadKeyCannotSignTheHybridPart(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[0].Kid = hybridfixture.HeadKid })
	refused(t, r, "is a audit_head key and may not sign a hybrid head")
}

// The same public key listed under a second kid with the hybrid use: still not a key of its own.
func TestTheHeadKeyListedAgainUnderAHybridKidIsRefused(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		var headKey verify.Key
		for _, k := range b.Keys {
			if k.Kid == hybridfixture.HeadKid {
				headKey = k
			}
		}
		headKey.Kid, headKey.Use = "alias", verify.UseAuditHeadHybrid
		b.Keys = append(b.Keys, headKey)
		head(b, 6).Hybrid.Algs[0].Kid = "alias"
	})
	refused(t, r, "keys of their own")
}

func TestARevokedHybridKeyIsRefused(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		for i := range b.Keys {
			if b.Keys[i].Kid == hybridfixture.PQKid {
				b.Keys[i].Status = "disabled"
			}
		}
	})
	refused(t, r, "was revoked")
}

func TestAHybridSignatureFromAnotherHead(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		// Both extra signatures of the head at 4 put on the head at 6.
		src, dst := head(b, 4).Hybrid, head(b, 6).Hybrid
		dst.ClassicalSignature, dst.PQSignature = src.ClassicalSignature, src.PQSignature
	})
	refused(t, r, "does not verify")
}

func TestOnlyTheMLDSASignatureFromAnotherHead(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.PQSignature = head(b, 4).Hybrid.PQSignature })
	refused(t, r, "ML-DSA-65 signature does not verify")
}

// A head whose first signature was replaced: S binds the first signature, so the hybrid part breaks too.
func TestTheHybridPartIsBoundToTheFirstSignature(t *testing.T) {
	s := signer()
	b, err := s.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	h := b.Heads[2]
	// Hybrid signatures made over a different first signature (another position's) and put on this head.
	other := s.ClassicalHead(6, b.Entries[5].EntryHash)
	other.Signature = b.Heads[0].Signature // the first signature of the head at 3
	forged, err := s.Hybrid(other, 4, hybridfixture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	h.Hybrid = forged.Hybrid
	b.Heads[2] = h
	refused(t, run(b, false), "does not verify")
}

func TestHybridSinceCannotBeLowered(t *testing.T) {
	// Properly signed, so only the rule about hybrid_since can refuse it: the head at 6 says the chain turned hybrid at 3.
	s := signer()
	b, _ := s.Bundle()
	lowered, err := s.Hybrid(s.ClassicalHead(6, b.Entries[5].EntryHash), 3, hybridfixture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b.Heads[2] = lowered
	r := run(b, false)
	refused(t, r, "it is recorded once and never changes")
}

func TestHybridSinceCannotBeRaised(t *testing.T) {
	s := signer()
	b, _ := s.Bundle()
	raised, err := s.Hybrid(s.ClassicalHead(6, b.Entries[5].EntryHash), 5, hybridfixture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b.Heads[2] = raised
	refused(t, run(b, false), "it is recorded once and never changes")
}

func TestHybridSinceEditedWithoutResigning(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Since = 3 })
	refused(t, r, "does not verify")
}

func TestHybridSinceBeyondTheHeadItself(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 4).Hybrid.Since = 5 })
	refused(t, r, "outside 1 to the head's own position")
}

func TestAWrongContext(t *testing.T) {
	s := signer()
	b, _ := s.Bundle()
	h, err := s.Hybrid(s.ClassicalHead(6, b.Entries[5].EntryHash), 4, hybridfixture.Options{PQContext: "authfi/audit-head/v2"})
	if err != nil {
		t.Fatal(err)
	}
	b.Heads[2] = h
	refused(t, run(b, false), "ML-DSA-65 signature does not verify")
}

func TestNoContext(t *testing.T) {
	s := signer()
	b, _ := s.Bundle()
	h, err := s.Hybrid(s.ClassicalHead(6, b.Entries[5].EntryHash), 4, hybridfixture.Options{PQContext: "x"})
	if err != nil {
		t.Fatal(err)
	}
	b.Heads[2] = h
	refused(t, run(b, false), "ML-DSA-65 signature does not verify")
}

func TestTruncatedSignatures(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		hy := head(b, 6).Hybrid
		hy.PQSignature = hy.PQSignature[:len(hy.PQSignature)-8]
	})
	refused(t, r, "truncated or padded")
	r = mutated(t, false, func(b *verify.Bundle) { hy := head(b, 6).Hybrid; hy.ClassicalSignature = hy.ClassicalSignature[:40] })
	refused(t, r, "truncated or padded")
}

func TestOversizeSignatures(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { hy := head(b, 6).Hybrid; hy.PQSignature += "AAAA" })
	refused(t, r, "ML-DSA-65 signature is too long")
	r = mutated(t, false, func(b *verify.Bundle) { hy := head(b, 6).Hybrid; hy.ClassicalSignature += "AAAA" })
	refused(t, r, "classical signature is too long")
	r = mutated(t, false, func(b *verify.Bundle) {
		head(b, 6).Hybrid.PQSignature = strings.Repeat("A", 1<<20)
	})
	refused(t, r, "ML-DSA-65 signature is too long")
}

func TestAnUnknownHybridVersion(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.V = "authfi-hybrid-v2" })
	refused(t, r, "this verifier reads")
}

func TestAClassicalOnlyHeadBetweenHybridHeadsPasses(t *testing.T) {
	// A head at 5 signed classically only, between the two hybrid heads' positions: the head at 6 vouches for what it
	// vouched for, so the tape is not a downgrade (the newest head decides).
	s := signer()
	b, _ := s.Bundle()
	b.Heads = append(b.Heads, s.ClassicalHead(5, b.Entries[4].EntryHash))
	if r := run(b, false); !r.OK {
		t.Fatalf("refused: %q", r.Failures)
	}
}

func TestAHeadBeforeHybridSinceMayBeClassical(t *testing.T) {
	if r := run(golden(t), false); !r.OK {
		t.Fatalf("the classical head at 3, before position 4, was refused: %q", r.Failures)
	}
}

func TestRequirePQOnAClassicalOnlyTape(t *testing.T) {
	b := signer().ClassicalBundle()
	if r := run(b, false); !r.OK {
		t.Fatalf("a classical-only tape fails without --require-pq: %q", r.Failures)
	}
	refused(t, run(b, true), "no head carries one")
}

func TestRequirePQWithNoHeadAtAll(t *testing.T) {
	r := mutated(t, true, func(b *verify.Bundle) { b.Heads = nil })
	refused(t, r, "no head carries one")
}

func TestRequirePQNeedsAnMLDSAVerifier(t *testing.T) {
	r := verify.Verify(golden(t), verify.Options{RequirePQ: true})
	refused(t, r, "no ML-DSA-65 verifier was given")
	r = verify.Verify(golden(t), verify.Options{})
	if !r.OK || len(r.Notes) == 0 {
		t.Fatalf("without a verifier the first signature still passes and the report says the third was not checked: ok %v %q", r.OK, r.Notes)
	}
	found := false
	for _, n := range r.Notes {
		found = found || strings.Contains(n, "were not checked")
	}
	if !found {
		t.Fatalf("no note about the unchecked ML-DSA-65 signatures: %q", r.Notes)
	}
}

// Key ids are written the way RFC 8785 writes strings: the quote, the backslash and control characters escaped,
// everything else as UTF-8 (so no escaping of <, > or non-ASCII).
func TestKeyIdsAreWrittenAsCanonicalJSON(t *testing.T) {
	b := golden(t)
	h := head(&b, 4)
	kid := "a\"b\\c\n\u0001<\u00e9>"
	algs := verify.ExpectedHybridAlgs(kid, "pq")
	msg, err := verify.HybridMessage(b.TenantID, *h, 4, algs)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"alg":"Ed25519","kid":"a\"b\\c\n\u0001<` + "\u00e9" + `>","role":"classical"}`
	if !strings.Contains(string(msg), want) {
		t.Fatalf("got %q, want it to contain %s", msg, want)
	}
}

func TestTheFirstHybridHeadStrippedIsCoveredByTheNewestOne(t *testing.T) {
	// The head at 4 is where the chain turned hybrid. Stripped, it is a classical head followed by the hybrid head at 6,
	// which still names hybrid_since 4 and vouches for every entry head 4 did: the newest head decides, so it passes.
	r := mutated(t, false, func(b *verify.Bundle) { head(b, 4).Hybrid = nil })
	if !r.OK {
		t.Fatalf("refused: %q", r.Failures)
	}
	// And stripping the newest as well leaves nothing hybrid, which is a classical tape.
	r = mutated(t, false, func(b *verify.Bundle) { head(b, 4).Hybrid = nil; head(b, 6).Hybrid = nil })
	if !r.OK || r.HybridHeads != 0 {
		t.Fatalf("a tape with no hybrid head at all is a classical tape: ok %v heads %d", r.OK, r.HybridHeads)
	}
}

func TestTheMLDSAKeyMustBeAnMLDSA65Key(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		for i := range b.Keys {
			if b.Keys[i].Kid == hybridfixture.PQKid {
				b.Keys[i].Alg = "ML-DSA-44"
			}
		}
	})
	refused(t, r, "is not an ML-DSA-65 key")
}

func TestTheMLDSAPublicKeyMustBeWholeAndOfTheRightSize(t *testing.T) {
	r := mutated(t, false, func(b *verify.Bundle) {
		for i := range b.Keys {
			if b.Keys[i].Kid == hybridfixture.PQKid {
				b.Keys[i].Pub = b.Keys[i].Pub[:100]
			}
		}
	})
	refused(t, r, "has no usable public value")
}

// With a root given, the keys that signed must chain to it, and the classical hybrid key is one of them.
func TestWithARootTheClassicalHybridKeyMustBeCertified(t *testing.T) {
	r := verify.Verify(golden(t), verify.Options{PQ: pqsig.Verify, Root: x509.NewCertPool()})
	refused(t, r, "audit_head_hybrid key "+hybridfixture.ClassicalKid)
}

func TestABackfilledHeadCanBeHybridAndBindsItsOwnBytes(t *testing.T) {
	s := signer()
	b, _ := s.Bundle()
	h := s.ClassicalHead(6, b.Entries[5].EntryHash)
	h.Backfilled = true
	h.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.Head, verify.BackfillHeadMessage(hybridfixture.Tenant, 6, h.EntryHash)))
	h, err := s.Hybrid(h, 4, hybridfixture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	b.Heads[2] = h
	if r := run(b, true); !r.OK || r.Backfilled != 1 {
		t.Fatalf("a hybrid backfilled head failed: %q", r.Failures)
	}
	payload := sha256.Sum256([]byte("authfi.audit.chain-head.backfill.v1\n" + b.TenantID + "\n6\n" + h.EntryHash))
	msg, _ := verify.HybridMessage(b.TenantID, h, 4, h.Hybrid.Algs)
	if !strings.Contains(string(msg), `"payload_sha256":"`+hex.EncodeToString(payload[:])+`"`) {
		t.Fatalf("a backfilled head's payload is not the backfill message: %q", msg)
	}
	// The mark is inside the bytes signature 1 covers, so clearing it breaks the head.
	b.Heads[2].Backfilled = false
	refused(t, run(b, false), "the head at position 6")
}

func TestHybridSinceIsAPositivePositionInJSONRange(t *testing.T) {
	b := golden(t)
	h := *head(&b, 4)
	for _, since := range []int64{0, -1, 1 << 53} {
		if _, err := verify.HybridMessage(b.TenantID, h, since, h.Hybrid.Algs); err == nil {
			t.Errorf("hybrid_since %d was accepted", since)
		}
	}
}

func TestABackfilledClassicalOnlyHeadAfterHybridSinceIsRefusedWhenItIsTheNewest(t *testing.T) {
	s := signer()
	b, _ := s.Bundle()
	b.Heads = b.Heads[:2] // 3 classical, 4 hybrid
	h := s.ClassicalHead(5, b.Entries[4].EntryHash)
	h.Backfilled = true
	h.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.Head, verify.BackfillHeadMessage(hybridfixture.Tenant, 5, h.EntryHash)))
	b.Heads = append(b.Heads, h)
	refused(t, run(b, false), "the newest head, at position 5, has no hybrid signatures")
}
