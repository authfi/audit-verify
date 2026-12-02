package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegistryCommandCouldNotRunIsExit2(t *testing.T) {
	dir := t.TempDir()
	notJSON := filepath.Join(dir, "b.json")
	if err := os.WriteFile(notJSON, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no flags":      {},
		"no root":       {"--bundle", notJSON},
		"missing files": {"--bundle", filepath.Join(dir, "none.json"), "--root", filepath.Join(dir, "none.pem")},
		"not json":      {"--bundle", notJSON, "--root", notJSON},
		"unknown flag":  {"--nope"},
	} {
		var out, errb bytes.Buffer
		if code := runRegistryCommand(args, &out, &errb); code != 2 {
			t.Errorf("%s: exit %d, want 2 (stdout %q)", name, code, out.String())
		}
	}
}

func TestRegistryCommandWithARootThatIsNotACertificateIsExit2(t *testing.T) {
	dir := t.TempDir()
	b, r := filepath.Join(dir, "b.json"), filepath.Join(dir, "r.pem")
	_ = os.WriteFile(b, []byte(`{"tenant":"t","acts":[]}`), 0o600)
	_ = os.WriteFile(r, []byte("not a certificate"), 0o600)
	var out, errb bytes.Buffer
	if code := runRegistryCommand([]string{"--bundle", b, "--root", r}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "holds no certificate") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}
