package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/authfi/audit-verify/verify"
)

func versionOf(status string) verify.RegistryVersion {
	return verify.RegistryVersion{Entry: "pr_0", Kind: "prompt", Name: "support-bot", Ver: 1, Digest: sumHex("text"), Status: status}
}

func sumHex(s string) string {
	d, _ := verify.RegistryReport{}.Locate([]byte(s))
	return d
}

func reportWith(vs ...verify.RegistryVersion) verify.RegistryReport {
	return verify.RegistryReport{OK: true, Versions: vs}
}

// The exit code of a file lookup: approved 0, retired with no approved version 3, revoked 1, unknown 1.
func TestLookupFileExitCodes(t *testing.T) {
	text := []byte("text")
	for name, tc := range map[string]struct {
		report verify.RegistryReport
		want   int
	}{
		"approved":                   {reportWith(versionOf("approved")), exitOK},
		"retired, none approved":     {reportWith(versionOf("retired")), exitRetired},
		"revoked":                    {reportWith(versionOf("revoked")), exitFail},
		"unknown bytes":              {reportWith(), exitFail},
		"other bytes only":           {reportWith(verify.RegistryVersion{Digest: sumHex("another"), Status: "approved"}), exitFail},
		"retired and approved":       {reportWith(versionOf("retired"), withVer(versionOf("approved"), 2)), exitOK},
		"revoked beats approved":     {reportWith(versionOf("revoked"), withVer(versionOf("approved"), 2)), exitFail},
		"retired beats nothing at 0": {reportWith(versionOf("retired"), withVer(versionOf("retired"), 2)), exitRetired},
	} {
		var out bytes.Buffer
		if got := lookupFile(&out, tc.report, text); got != tc.want {
			t.Errorf("%s: exit %d, want %d (%s)", name, got, tc.want, out.String())
		}
	}
}

func withVer(v verify.RegistryVersion, n int64) verify.RegistryVersion { v.Ver = n; return v }

func TestWorseKeepsTheMoreSeriousExit(t *testing.T) {
	for _, tc := range []struct{ a, b, want int }{
		{exitOK, exitRetired, exitRetired}, {exitRetired, exitOK, exitRetired}, {exitRetired, exitFail, exitFail}, {exitFail, exitRetired, exitFail}, {exitOK, exitOK, exitOK}, {exitFail, exitOK, exitFail},
	} {
		if got := worse(tc.a, tc.b); got != tc.want {
			t.Errorf("worse(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestRegistryCommandCouldNotRunIsExit2(t *testing.T) {
	dir := t.TempDir()
	notJSON := filepath.Join(dir, "b.json")
	if err := os.WriteFile(notJSON, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no flags":      {},
		"no root":       {"--bundle", notJSON, "--tenant", "t"},
		"no tenant":     {"--bundle", notJSON, "--root", notJSON},
		"missing files": {"--bundle", filepath.Join(dir, "none.json"), "--root", filepath.Join(dir, "none.pem"), "--tenant", "t"},
		"not json":      {"--bundle", notJSON, "--root", notJSON, "--tenant", "t"},
		"unknown flag":  {"--nope"},
		"empty file":    {"--bundle", notJSON, "--root", notJSON, "--tenant", "t", "--file", ""},
		"negative age":  {"--bundle", notJSON, "--root", notJSON, "--tenant", "t", "--max-age", "-1h"},
	} {
		var out, errb bytes.Buffer
		if code := runRegistryCommand(args, &out, &errb); code != exitUsage {
			t.Errorf("%s: exit %d, want 2 (stdout %q)", name, code, out.String())
		}
	}
}

// --file "" is a usage error (a variable that was never set), not a run with no lookup that passes.
func TestRegistryCommandEmptyFileIsAUsageErrorWithItsOwnMessage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runRegistryCommand([]string{"--file", ""}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--file is empty") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

func TestRegistryCommandWithATenantAskedForIsRequiredBeforeAnythingIsRead(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runRegistryCommand([]string{"--bundle", "x", "--root", "y"}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--tenant is required") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

func TestRegistryCommandWithARootThatIsNotACertificateIsExit2(t *testing.T) {
	dir := t.TempDir()
	b, r := filepath.Join(dir, "b.json"), filepath.Join(dir, "r.pem")
	_ = os.WriteFile(b, []byte(`{"tenant":"t","acts":[]}`), 0o600)
	_ = os.WriteFile(r, []byte("not a certificate"), 0o600)
	var out, errb bytes.Buffer
	if code := runRegistryCommand([]string{"--bundle", b, "--root", r, "--tenant", "t"}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "holds no certificate") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

// The exit codes are fixed numbers a script depends on.
func TestRegistryExitCodesAreStable(t *testing.T) {
	if exitOK != 0 || exitFail != 1 || exitUsage != 2 || exitRetired != 3 {
		t.Fatalf("exit codes changed: %d %d %d %d", exitOK, exitFail, exitUsage, exitRetired)
	}
}

// A registry that failed is exit 1 whatever the lookup says, and the lookup never lowers it.
func TestFinishExitCodes(t *testing.T) {
	text := []byte("text")
	bad := verify.RegistryReport{OK: false, Failures: []string{"x"}, Versions: []verify.RegistryVersion{versionOf("approved")}}
	good := reportWith(versionOf("approved"))
	retired := reportWith(versionOf("retired"))
	for name, tc := range map[string]struct {
		report  verify.RegistryReport
		fileSet bool
		want    int
	}{
		"failed registry, no file":        {bad, false, exitFail},
		"failed registry, approved file":  {bad, true, exitFail},
		"good registry, no file":          {good, false, exitOK},
		"good registry, approved file":    {good, true, exitOK},
		"good registry, retired file":     {retired, true, exitRetired},
		"good registry, retired, no file": {retired, false, exitOK},
		"good registry, unknown file":     {reportWith(), true, exitFail},
	} {
		var out bytes.Buffer
		if got := finish(&out, tc.report, text, tc.fileSet); got != tc.want {
			t.Errorf("%s: exit %d, want %d", name, got, tc.want)
		}
		if tc.want == exitOK && !strings.Contains(out.String(), "result: PASS") {
			t.Errorf("%s: no PASS line", name)
		}
		if tc.want != exitOK && strings.Contains(out.String(), "result: PASS") {
			t.Errorf("%s: PASS printed with exit %d", name, tc.want)
		}
	}
}

// A negative --max-age is refused before any file is read, with its own message (a flag such as -1h typed by mistake would otherwise read as "no limit").
func TestRegistryCommandNegativeMaxAgeIsAUsageError(t *testing.T) {
	var out, errb bytes.Buffer
	code := runRegistryCommand([]string{"--bundle", "b.json", "--root", "r.pem", "--tenant", "t", "--max-age", "-1h"}, &out, &errb)
	if code != exitUsage || !strings.Contains(errb.String(), "--max-age cannot be negative") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}
