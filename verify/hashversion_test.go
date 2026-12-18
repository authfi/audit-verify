package verify

import (
	"strconv"
	"strings"
	"testing"
)

// chainOf builds a chain whose entries use the given hash versions, in order, linked to each other. A version 2 entry carries
// an outcome from outcomes, cycled.
func chainOf(versions ...int) []Entry {
	words := []string{"success", "refused", "denied", "failed", "observed"}
	prev := ""
	out := make([]Entry, 0, len(versions))
	for i, v := range versions {
		seq := int64(i + 1)
		e := Entry{Seq: seq, PrevHash: prev, ID: "id-" + strconv.FormatInt(seq, 10), Actor: "alice", Action: "access.refused",
			Resource: "user:alice", RecordedAt: "2026-10-30T10:00:00.123456Z", Metadata: `{"ip": "10.0.0.1"}`}
		if v == HashV3 {
			e.HashVersion, e.Outcome = HashV3, words[i%len(words)]
			e.EntryHash = EntryHashV3(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata), e.Outcome)
		} else if v == HashV2 {
			e.HashVersion, e.Outcome = HashV2, words[i%len(words)]
			e.EntryHash = EntryHashV2(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata), e.Outcome)
		} else {
			e.EntryHash = EntryHash(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata))
		}
		prev = e.EntryHash
		out = append(out, e)
	}
	return out
}

func bundleOf(t *testing.T, format string, entries []Entry) Bundle {
	t.Helper()
	s := newSigner(t)
	last := entries[len(entries)-1]
	return Bundle{Format: format, TenantID: testTenant, Entries: entries, Heads: []Head{s.head(testTenant, last.Seq, last.EntryHash)}, Keys: []Key{s.key()}}
}

func TestAVersion2ChainVerifiesAndCountsItsEntries(t *testing.T) {
	r := Verify(bundleOf(t, FormatV2, chainOf(2, 2, 2, 2)), Options{})
	if !r.OK || r.V2Entries != 4 || r.V1Entries != 0 {
		t.Fatalf("report = %+v", r)
	}
}

func TestAMixedChainVerifiesAndSaysWhereTheOutcomeStartsToCount(t *testing.T) {
	r := Verify(bundleOf(t, FormatV2, chainOf(1, 1, 2, 2, 2)), Options{})
	if !r.OK || r.V1Entries != 2 || r.V2Entries != 3 {
		t.Fatalf("report = %+v", r)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "covered by the hash only from position 3") {
		t.Errorf("notes = %q, want the switch position", r.Notes)
	}
}

func TestAVersion1ChainStillVerifiesAndSaysItsOutcomeIsNotCovered(t *testing.T) {
	r := Verify(bundleOf(t, Format, chainOf(1, 1, 1)), Options{})
	if !r.OK || r.V1Entries != 3 || !strings.Contains(strings.Join(r.Notes, "\n"), "does not cover an entry's outcome") {
		t.Fatalf("report = %+v", r)
	}
}

// The outcome of a version 2 entry is in its hash: changing it is found, and so is changing it on a mixed chain.
func TestChangingAVersion2OutcomeIsFound(t *testing.T) {
	for name, versions := range map[string][]int{"all v2": {2, 2, 2, 2}, "mixed": {1, 2, 2, 2}} {
		b := bundleOf(t, FormatV2, chainOf(versions...))
		b.Entries[2].Outcome = "success"
		wantFailure(t, Verify(b, Options{}), "the entry or its outcome was altered")
		_ = name
	}
}

// Removing the outcome, or giving a version 1 entry one, does not pass a version 2 hash.
func TestAVersion2EntryWithoutItsOutcomeFails(t *testing.T) {
	b := bundleOf(t, FormatV2, chainOf(2, 2, 2))
	b.Entries[1].Outcome = ""
	wantFailure(t, Verify(b, Options{}), "the entry or its outcome was altered")
}

// A version 1 entry after the switch is a downgrade, even when it is correctly hashed and linked.
func TestAVersion1EntryAfterTheSwitchIsRefused(t *testing.T) {
	wantFailure(t, Verify(bundleOf(t, FormatV2, chainOf(1, 2, 1)), Options{}), "uses hash version 1 after version 2 began at position 2")
}

// Relabelling a version 2 entry as version 1 does not hide an edit: the version 1 recompute differs from its stored hash.
func TestRelabellingAVersion2EntryAsVersion1IsFound(t *testing.T) {
	b := bundleOf(t, FormatV2, chainOf(1, 2, 2))
	b.Entries[1].HashVersion = 0
	wantFailure(t, Verify(b, Options{}), "the entry was changed")
}

func TestAnUnknownHashVersionIsRefused(t *testing.T) {
	b := bundleOf(t, FormatV2, chainOf(2, 2))
	b.Entries[1].HashVersion = 4
	wantFailure(t, Verify(b, Options{}), "names hash version 4")
}

func TestAVersion2EntryInAVersion1BundleIsRefused(t *testing.T) {
	wantFailure(t, Verify(bundleOf(t, Format, chainOf(2, 2)), Options{}), "but the bundle's format is")
}

func TestTheVersionTagSeparatesTheTwoHashes(t *testing.T) {
	a := EntryHash("p", "i", "a", "b", "c", "t", []byte("{}"))
	b := EntryHashV2("p", "i", "a", "b", "c", "t", []byte("{}"), "")
	if a == b {
		t.Fatal("a version 1 and a version 2 hash of the same fields are equal")
	}
	if EntryHashV2("p", "i", "a", "b", "c", "t", []byte("{}"), "refused") == b {
		t.Fatal("the outcome is not in the version 2 hash")
	}
}

// A version 2 entry's hashed bytes cannot be re-presented as a version 1 entry: the version tag moved into the previous
// hash, and the outcome into the metadata, would hash the same, so the fields that could carry them are refused.
func TestAVersion2EntryCannotBePresentedAsVersion1(t *testing.T) {
	v2 := chainOf(2)[0]
	forged := Entry{Seq: 1, ID: v2.ID, Actor: v2.Actor, Action: v2.Action, Resource: v2.Resource, RecordedAt: v2.RecordedAt,
		PrevHash: "v2", Metadata: v2.Metadata + "" + "success", EntryHash: v2.EntryHash}
	if EntryHash(forged.PrevHash, forged.ID, forged.Actor, forged.Action, forged.Resource, forged.RecordedAt, []byte(forged.Metadata)) != v2.EntryHash {
		t.Fatal("the premise failed: the two readings no longer hash alike")
	}
	b := bundleOf(t, Format, []Entry{forged})
	wantFailure(t, Verify(b, Options{}), "holds the unit separator byte")
}

func TestFieldsThatCouldBeReadAsOthersAreRefused(t *testing.T) {
	for name, edit := range map[string]func(*Entry){
		"separator in actor":    func(e *Entry) { e.Actor = "ab" },
		"separator in resource": func(e *Entry) { e.Resource = "r" },
		"separator in metadata": func(e *Entry) { e.Metadata = "{}x" },
		"separator in previous": func(e *Entry) { e.PrevHash = "v2" + e.PrevHash },
		"outcome with a digit":  func(e *Entry) { e.Outcome = "refused1" },
	} {
		b := bundleOf(t, FormatV2, chainOf(2, 2))
		edit(&b.Entries[1])
		r := Verify(b, Options{})
		if r.OK {
			t.Errorf("%s: passed", name)
		}
	}
}

// Each hashed field is checked for the separator byte on its own: dropping the check for any one of them lets that field carry
// the version tag or the outcome of another reading. The edit is made to an entry whose hash was computed over the edited
// bytes, so the hash alone would pass it.
func TestEveryHashedFieldRefusesTheSeparatorByte(t *testing.T) {
	const sep = ""
	for name, edit := range map[string]func(*Entry){
		"previous hash": func(e *Entry) { e.PrevHash = "v2" + sep + e.PrevHash },
		"id":            func(e *Entry) { e.ID += sep + "x" },
		"actor":         func(e *Entry) { e.Actor += sep },
		"action":        func(e *Entry) { e.Action += sep },
		"resource":      func(e *Entry) { e.Resource += sep + "r" },
		"recorded_at":   func(e *Entry) { e.RecordedAt += sep },
		"metadata":      func(e *Entry) { e.Metadata += sep + "success" },
	} {
		for _, version := range []int{1, 2} {
			chain := chainOf(version)
			e := chain[0]
			edit(&e)
			if version == 2 {
				e.EntryHash = EntryHashV2(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata), e.Outcome)
			} else {
				e.EntryHash = EntryHash(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata))
			}
			format := Format
			if version == 2 {
				format = FormatV2
			}
			r := Verify(bundleOf(t, format, []Entry{e}), Options{})
			if r.OK {
				t.Errorf("%s (version %d): an entry holding the separator byte passed", name, version)
				continue
			}
			wantFailure(t, r, "holds the unit separator byte")
		}
	}
}

// An outcome outside lowercase letters and underscores is refused even when its hash was computed over it.
func TestAnOutcomeOutsideItsCharsetIsRefused(t *testing.T) {
	for _, outcome := range []string{"Refused", "refused1", "re fused", "refused-", "é", "refused\n"} {
		e := chainOf(2)[0]
		e.Outcome = outcome
		e.EntryHash = EntryHashV2(e.PrevHash, e.ID, e.Actor, e.Action, e.Resource, e.RecordedAt, []byte(e.Metadata), e.Outcome)
		wantFailure(t, Verify(bundleOf(t, FormatV2, []Entry{e}), Options{}), "outcome is not lowercase letters and underscores")
	}
}
