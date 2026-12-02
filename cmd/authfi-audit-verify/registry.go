package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/authfi/audit-verify/verify"
)

// runRegistryCommand is `authfi-audit-verify registry`: it checks a tenant's signed prompt registry against the pinned root and, with --file, says
// which approved version holds that file's bytes and whether it still stands. It returns the exit code (0 pass, 1 fail, 2 could not run).
func runRegistryCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("registry", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "the registry bundle: the tenant's registry acts with their tokens")
	rootPath := fs.String("root", "", "the AuthFI root certificate (PEM) to pin")
	filePath := fs.String("file", "", "a prompt, skill or tool file to look up by its sha-256; optional")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	report, content, err := runRegistry(*bundlePath, *rootPath, *filePath)
	if err != nil {
		fmt.Fprintln(stderr, "could not check the registry:", err)
		return 2
	}
	printRegistry(stdout, report)
	code := 0
	if !report.OK {
		code = 1
	}
	if *filePath != "" {
		digest, found := report.Locate(content)
		fmt.Fprintf(stdout, "file sha-256:    %s\n", digest)
		if len(found) == 0 {
			fmt.Fprintln(stdout, "file:            not in the registry: no valid act names these bytes")
			code = 1
		}
		for _, v := range found {
			fmt.Fprintf(stdout, "file:            %s %s version %d is %s\n", v.Kind, v.Name, v.Ver, v.Status)
			if v.Status == verify.RegRevoked {
				code = 1
			}
		}
	}
	if code == 0 {
		fmt.Fprintln(stdout, "result: PASS")
	}
	return code
}

func runRegistry(bundlePath, rootPath, filePath string) (verify.RegistryReport, []byte, error) {
	if bundlePath == "" || rootPath == "" {
		return verify.RegistryReport{}, nil, errors.New("--bundle and --root are required")
	}
	var b verify.RegistryBundle
	if err := readJSON(bundlePath, &b); err != nil {
		return verify.RegistryReport{}, nil, err
	}
	pem, err := os.ReadFile(rootPath)
	if err != nil {
		return verify.RegistryReport{}, nil, err
	}
	o := verify.ConfigOptions{Root: x509.NewCertPool()}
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
