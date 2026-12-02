package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/authfi/audit-verify/verify"
)

// Exit codes of `authfi-audit-verify registry`.
const (
	// exitOK: the registry verified, and with --file the bytes are an approved version.
	exitOK = 0
	// exitFail: a check failed, or with --file the bytes are not in the registry or name a revoked version.
	exitFail = 1
	// exitUsage: the command could not run (a bad or missing flag, an unreadable file).
	exitUsage = 2
	// exitRetired: the registry verified and --file names a retired version and no approved one. It is not approved now:
	// a script that reads 0 as "usable" must not be told so about a retired prompt.
	exitRetired = 3
)

// runRegistryCommand is `authfi-audit-verify registry`: it checks a tenant's signed prompt registry against the pinned root and, with --file, says
// which version holds that file's bytes and whether it stands. Exit codes: 0 verified (and approved), 1 failed or revoked or not in the registry,
// 2 could not run, 3 retired (verified, not approved now).
func runRegistryCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("registry", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "the registry bundle: the tenant's registry acts and signed heads")
	rootPath := fs.String("root", "", "the AuthFI root certificate (PEM) to pin")
	tenant := fs.String("tenant", "", "the tenant the bundle must be for; required")
	filePath := fs.String("file", "", "a prompt, skill or tool file to look up by its sha-256; optional")
	maxAge := fs.Duration("max-age", 0, "refuse a bundle whose oldest signed head is older than this, such as 24h; optional")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	fileSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "file" {
			fileSet = true
		}
	})
	if fileSet && *filePath == "" {
		fmt.Fprintln(stderr, "could not check the registry: --file is empty (is a variable unset?)")
		return exitUsage
	}
	report, content, err := runRegistry(*bundlePath, *rootPath, *tenant, *filePath, *maxAge)
	if err != nil {
		fmt.Fprintln(stderr, "could not check the registry:", err)
		return exitUsage
	}
	return finish(stdout, report, content, fileSet)
}

// finish prints the report and returns the exit code: a failed registry is 1 whatever the lookup says, and with --file the worse of that and the
// lookup's.
func finish(stdout io.Writer, report verify.RegistryReport, content []byte, fileSet bool) int {
	printRegistry(stdout, report)
	code := exitOK
	if !report.OK {
		code = exitFail
	}
	if fileSet {
		code = worse(code, lookupFile(stdout, report, content))
	}
	if code == exitOK {
		fmt.Fprintln(stdout, "result: PASS")
	}
	return code
}

// worse picks the more serious of two exit codes: 1 over 3 over 0.
func worse(a, b int) int {
	rank := func(c int) int {
		switch c {
		case exitFail:
			return 2
		case exitRetired:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// lookupFile says which versions hold the file's bytes and returns the exit code that says what that means: revoked or unknown is 1, retired with no
// approved version is 3, approved is 0.
func lookupFile(w io.Writer, report verify.RegistryReport, content []byte) int {
	digest, found := report.Locate(content)
	fmt.Fprintf(w, "file sha-256:    %s\n", digest)
	if len(found) == 0 {
		fmt.Fprintln(w, "file:            not in the registry: no valid act names these bytes")
		return exitFail
	}
	approved, retired, revoked := false, false, false
	for _, v := range found {
		fmt.Fprintf(w, "file:            %s %s version %d is %s\n", v.Kind, v.Name, v.Ver, v.Status)
		switch v.Status {
		case verify.RegApproved:
			approved = true
		case verify.RegRetired:
			retired = true
		case verify.RegRevoked:
			revoked = true
		}
	}
	switch {
	case revoked:
		return exitFail
	case approved:
		return exitOK
	case retired:
		return exitRetired
	}
	return exitFail
}

func runRegistry(bundlePath, rootPath, tenant, filePath string, maxAge time.Duration) (verify.RegistryReport, []byte, error) {
	if bundlePath == "" || rootPath == "" {
		return verify.RegistryReport{}, nil, errors.New("--bundle and --root are required")
	}
	if tenant == "" {
		return verify.RegistryReport{}, nil, errors.New("--tenant is required: without it the bundle of any tenant would pass")
	}
	if maxAge < 0 {
		return verify.RegistryReport{}, nil, errors.New("--max-age cannot be negative")
	}
	var b verify.RegistryBundle
	if err := readJSON(bundlePath, &b); err != nil {
		return verify.RegistryReport{}, nil, err
	}
	pem, err := os.ReadFile(rootPath)
	if err != nil {
		return verify.RegistryReport{}, nil, err
	}
	o := verify.RegistryOptions{Root: x509.NewCertPool(), Tenant: tenant, MaxAge: maxAge}
	if !o.Root.AppendCertsFromPEM(pem) {
		return verify.RegistryReport{}, nil, fmt.Errorf("%s holds no certificate", rootPath)
	}
	var content []byte
	if filePath != "" {
		if content, err = os.ReadFile(filePath); err != nil {
			return verify.RegistryReport{}, nil, err
		}
	}
	return verify.VerifyRegistry(b, o), content, nil
}

func printRegistry(w io.Writer, r verify.RegistryReport) {
	fmt.Fprintf(w, "tenant:          %s\n", r.Tenant)
	fmt.Fprintf(w, "acts:            %d read, %d valid\n", r.Acts, r.Valid)
	if !r.OldestHead.IsZero() {
		fmt.Fprintf(w, "oldest head:     signed %s\n", r.OldestHead.UTC().Format(time.RFC3339))
	}
	for _, v := range r.Versions {
		fmt.Fprintf(w, "%s %s version %d: %s (digest %s)\n", v.Kind, v.Name, v.Ver, v.Status, v.Digest[:12])
	}
	for _, n := range r.Notes {
		fmt.Fprintln(w, "note:", n)
	}
	for _, f := range r.Failures {
		fmt.Fprintln(w, "FAILED:", f)
	}
}
