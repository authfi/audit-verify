package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authfi/audit-verify/internal/hybridfixture"
)

const hybridGolden = "../../internal/hybridtest/testdata/hybrid-bundle.json"

func TestRequirePQPassesAHybridTape(t *testing.T) {
	r, err := run(hybridGolden, "", "", true)
	if err != nil || !r.OK {
		t.Fatalf("err %v failures %q", err, r.Failures)
	}
	if r.HybridHeads != 2 || r.HybridSince != 4 {
		t.Fatalf("hybrid heads %d since %d", r.HybridHeads, r.HybridSince)
	}
}

func TestRequirePQRefusesAClassicalOnlyTape(t *testing.T) {
	raw, _ := json.Marshal(hybridfixture.NewSigner().ClassicalBundle())
	path := filepath.Join(t.TempDir(), "classical.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := run(path, "", "", false); err != nil || !r.OK {
		t.Fatalf("a classical tape without --require-pq: err %v failures %q", err, r.Failures)
	}
	r, err := run(path, "", "", true)
	if err != nil || r.OK || !strings.Contains(strings.Join(r.Failures, "\n"), "no head carries one") {
		t.Fatalf("--require-pq on a classical tape: err %v ok %v failures %q", err, r.OK, r.Failures)
	}
}

func TestAHybridTapeWithoutTheFlagStillChecksTheThirdSignature(t *testing.T) {
	raw, _ := os.ReadFile(hybridGolden)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	heads := m["heads"].([]any)
	hy := heads[2].(map[string]any)["hybrid"].(map[string]any)
	hy["pq_signature"] = strings.Repeat("A", len(hy["pq_signature"].(string)))
	raw, _ = json.Marshal(m)
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := run(path, "", "", false); err != nil || r.OK {
		t.Fatalf("a changed ML-DSA-65 signature passed: err %v", err)
	}
}
