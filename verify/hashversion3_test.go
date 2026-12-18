package verify

import (
	"strings"
	"testing"
)

// The hash of a fixed entry under version 3, computed outside this package with SHA-384 over the documented bytes. A
// second implementation must produce this value.
func TestVersion3HashMatchesAKnownAnswer(t *testing.T) {
	got := EntryHashV3("", "id-1", "alice", "access.refused", "user:alice", "2026-10-30T10:00:00.123456Z", []byte(`{"ip": "10.0.0.1"}`), "refused")
	const want = "be1b074d7ca3faa6b754c4fe7a9846672ba70bdba4d6344261000ed882386613226f0bb5bca79d4351a0626951003b7c"
	if got != want {
		t.Fatalf("EntryHashV3 = %s, want %s", got, want)
	}
	if len(got) != 96 {
		t.Fatalf("a version 3 hash is %d hex digits, want 96", len(got))
	}
}

func TestTheVersion3TagAndAlgorithmSeparateItFromVersion2(t *testing.T) {
	v2 := EntryHashV2("p", "i", "a", "b", "c", "t", []byte("{}"), "refused")
	v3 := EntryHashV3("p", "i", "a", "b", "c", "t", []byte("{}"), "refused")
	if v2 == v3 || strings.HasPrefix(v3, v2) {
		t.Fatal("a version 2 and a version 3 hash of the same fields are alike")
	}
	if EntryHashV3("p", "i", "a", "b", "c", "t", []byte("{}"), "success") == v3 {
		t.Fatal("the outcome is not in the version 3 hash")
	}
}

func TestAVersion3ChainVerifiesAndCountsItsEntries(t *testing.T) {
	r := Verify(bundleOf(t, FormatV3, chainOf(3, 3, 3)), Options{})
	if !r.OK || r.V3Entries != 3 || r.V2Entries != 0 || r.V1Entries != 0 {
		t.Fatalf("report = %+v", r)
	}
}

// Old tapes keep verifying across the switch: a chain that runs 1, 2 and 3 in order verifies, in a version 3 bundle.
func TestAChainThatCrossesEveryVersionVerifies(t *testing.T) {
	r := Verify(bundleOf(t, FormatV3, chainOf(1, 1, 2, 2, 3, 3)), Options{})
	if !r.OK || r.V1Entries != 2 || r.V2Entries != 2 || r.V3Entries != 2 {
		t.Fatalf("report = %+v", r)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "covered by the hash only from position 3") {
		t.Errorf("notes = %q, want the position the outcome starts to count", r.Notes)
	}
}

func TestOldBundleFormatsStillVerify(t *testing.T) {
	if r := Verify(bundleOf(t, Format, chainOf(1, 1)), Options{}); !r.OK {
		t.Fatalf("version 1 bundle: %+v", r)
	}
	if r := Verify(bundleOf(t, FormatV2, chainOf(1, 2, 2)), Options{}); !r.OK {
		t.Fatalf("version 2 bundle: %+v", r)
	}
}

func TestAVersion3EntryInAnOlderFormatBundleIsRefused(t *testing.T) {
	wantFailure(t, Verify(bundleOf(t, FormatV2, chainOf(2, 3)), Options{}), "hash version 3, but the bundle's format is")
	wantFailure(t, Verify(bundleOf(t, Format, chainOf(3)), Options{}), "hash version 3, but the bundle's format is")
}

func TestAnEntryOfALowerVersionAfterVersion3IsADowngrade(t *testing.T) {
	wantFailure(t, Verify(bundleOf(t, FormatV3, chainOf(1, 3, 2)), Options{}), "uses hash version 2 after version 3 began at position 2")
	wantFailure(t, Verify(bundleOf(t, FormatV3, chainOf(2, 3, 1)), Options{}), "uses hash version 1 after version 3 began at position 2")
}

func TestChangingAVersion3EntryIsFound(t *testing.T) {
	b := bundleOf(t, FormatV3, chainOf(3, 3, 3))
	b.Entries[1].Outcome = "success"
	wantFailure(t, Verify(b, Options{}), "(hash version 3)")
	b = bundleOf(t, FormatV3, chainOf(3, 3, 3))
	b.Entries[1].Metadata = `{"ip": "10.9.9.9"}`
	wantFailure(t, Verify(b, Options{}), "(hash version 3)")
}

// Relabelling a version 3 entry as version 2 does not pass: the SHA-256 recompute differs from the stored SHA-384 value.
func TestRelabellingAVersion3EntryAsVersion2IsFound(t *testing.T) {
	b := bundleOf(t, FormatV3, chainOf(2, 3, 3))
	b.Entries[1].HashVersion = HashV2
	wantFailure(t, Verify(b, Options{}), "(hash version 2)")
}

// A signed head over a 96-digit hash verifies, and a saved head that disagrees with it still finds a rewrite.
func TestAHeadOverAVersion3HashVerifiesAndASavedHeadChecks(t *testing.T) {
	b := bundleOf(t, FormatV3, chainOf(3, 3))
	r := Verify(b, Options{})
	if !r.OK || r.SignedTo != 2 {
		t.Fatalf("report = %+v", r)
	}
	r = Verify(b, Options{Saved: []Head{{Seq: 2, EntryHash: strings.Repeat("0", 96)}}})
	wantFailure(t, r, "the tape was rewritten")
}

// A hash over a non-empty previous hash, computed outside this package. A chain is only a chain if prev is in the hash.
func TestVersion3HashCoversThePreviousHash(t *testing.T) {
	prev := strings.Repeat("ab", 48)
	got := EntryHashV3(prev, "id-2", "bob", "access.granted", "user:bob", "2026-10-30T10:00:01.000000Z", []byte("{}"), "success")
	const want = "0cf4a900aaf6661d806f77f4a97b8792f330a3f4702888b6abc225afaf36421279cb0cfbd2bbdcd51c5cbd812b7e49a2"
	if got != want {
		t.Fatalf("EntryHashV3 = %s, want %s", got, want)
	}
	if EntryHashV3(strings.Repeat("cd", 48), "id-2", "bob", "access.granted", "user:bob", "2026-10-30T10:00:01.000000Z", []byte("{}"), "success") == got {
		t.Fatal("the previous hash is not in the version 3 hash")
	}
}

// Re-pointing an entry at a different previous hash breaks the chain even when its own hash is recomputed by nobody.
func TestChangingAVersion3PreviousHashIsFound(t *testing.T) {
	b := bundleOf(t, FormatV3, chainOf(3, 3, 3))
	b.Entries[2].PrevHash = strings.Repeat("0", 96)
	r := Verify(b, Options{})
	if r.OK {
		t.Fatalf("a version 3 entry with a foreign previous hash verified: %+v", r)
	}
}
