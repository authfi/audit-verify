// Command authfi-audit-verify checks a proof bundle of an AuthFI audit tape, on your own machine. It
// holds no secret and calls nothing.
//
//	authfi-audit-verify --bundle proof.json [--root authfi-root.pem] [--heads saved-heads.ndjson] [--require-pq]
//	authfi-audit-verify config --bundle config.json --root authfi-root.pem [--tape proof.json]
//	authfi-audit-verify registry --bundle registry.json --root authfi-root.pem [--file prompt.txt]
//	authfi-audit-verify access --bundle access.json [--root authfi-root.pem] [--heads saved-tree-heads.ndjson]
//
// It checks the chain, the signed heads and, when the tape carries them, the gateway's decision receipts and
// that every governed call has one. A hybrid head carries two more signatures, Ed25519 and ML-DSA-65, which are checked
// whenever they are present; --require-pq also demands that the tape carries them, so a tape with classical heads only
// fails. It exits 0 when the bundle passes, 1 when anything fails (a receipt that
// does not verify, is missing or does not belong to its call included), and 2 when it could not run.
//
// The config command checks a tenant's approved agent configuration: see verify.VerifyConfig. The access command
// checks a tenant's entries in the access transparency log: see verify.VerifyAccessLog. The registry command checks a tenant's signed
// prompt, skill and tool registry and looks a file up by its sha-256: see verify.VerifyRegistry.
package main

import (
	"bufio"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/authfi/audit-verify/internal/pqsig"
	"github.com/authfi/audit-verify/verify"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "config" {
		os.Exit(runConfigCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "registry" {
		os.Exit(runRegistryCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "access" {
		os.Exit(runAccessCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	bundlePath := flag.String("bundle", "", "the proof bundle, as downloaded")
	rootPath := flag.String("root", "", "the AuthFI root certificate (PEM) to pin; optional")
	headsPath := flag.String("heads", "", "heads you saved from a log stream, one JSON object per line; optional")
	requirePQ := flag.Bool("require-pq", false, "fail unless the heads carry valid hybrid (Ed25519 and ML-DSA-65) signatures")
	flag.Parse()

	report, err := run(*bundlePath, *rootPath, *headsPath, *requirePQ)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not check the bundle:", err)
		os.Exit(2)
	}
	fmt.Printf("entries checked: %d (positions %d to %d)\n", report.Entries, report.FromSeq, report.ToSeq)
	fmt.Printf("signed up to:    %d (%d newer entries not signed yet)\n", report.SignedTo, report.Unsigned)
	fmt.Printf("saved heads:     %d matched\n", report.SavedChecked)
	if report.HybridHeads > 0 {
		fmt.Printf("hybrid heads:    %d verified (hybrid since position %d)\n", report.HybridHeads, report.HybridSince)
	}
	if *rootPath != "" {
		fmt.Printf("key certified:   %t\n", report.Certified)
	}
	printReceipts(os.Stdout, report)
	for _, n := range report.Notes {
		fmt.Println("note:", n)
	}
	for _, f := range report.Failures {
		fmt.Println("FAILED:", f)
	}
	if !report.OK {
		os.Exit(1)
	}
	fmt.Println("result: PASS")
}

// printReceipts says what the receipt checks found. A tape with no governed call prints nothing.
func printReceipts(w io.Writer, report verify.Report) {
	if report.Calls == 0 && report.Receipts == 0 {
		return
	}
	fmt.Fprintf(w, "receipts:        %d verified, %d missing (%d governed calls, %d predate receipts, %d at the window edge)\n",
		report.Receipts, report.ReceiptsMissing, report.Calls, report.CallsBeforeReceipts, report.CallsAtEdge)
	fmt.Fprintf(w, "                 %d refused for want of a receipt, %d allowed decisions with no call record\n",
		report.RefusedForWantOfReceipt, report.DecisionsWithoutCall)
}

// savedHead reads one line of saved heads: a line exported from a log stream, or a head on its own. Other
// events on an exported file are skipped, so the file can be the export as it arrived.
func savedHead(line []byte) (verify.Head, bool, error) {
	var row struct {
		verify.Head
		Action   string       `json:"action"`
		Metadata *verify.Head `json:"metadata"`
	}
	if err := json.Unmarshal(line, &row); err != nil {
		return verify.Head{}, false, err
	}
	if row.Action == "" {
		return row.Head, true, nil
	}
	if row.Action != "audit.chain_head.signed" || row.Metadata == nil {
		return verify.Head{}, false, nil
	}
	return *row.Metadata, true, nil
}

func run(bundlePath, rootPath, headsPath string, requirePQ bool) (verify.Report, error) {
	o := verify.Options{PQAlg: pqsig.VerifyAlg, RequirePQ: requirePQ}
	if bundlePath == "" {
		return verify.Report{}, errors.New("--bundle is required")
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return verify.Report{}, err
	}
	var b verify.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return verify.Report{}, fmt.Errorf("%s: %w", bundlePath, err)
	}
	if rootPath != "" {
		pem, err := os.ReadFile(rootPath)
		if err != nil {
			return verify.Report{}, err
		}
		o.Root = x509.NewCertPool()
		if !o.Root.AppendCertsFromPEM(pem) {
			return verify.Report{}, fmt.Errorf("%s holds no certificate", rootPath)
		}
	}
	if headsPath != "" {
		f, err := os.Open(headsPath)
		if err != nil {
			return verify.Report{}, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if len(sc.Bytes()) == 0 {
				continue
			}
			h, ok, err := savedHead(sc.Bytes())
			if err != nil {
				return verify.Report{}, fmt.Errorf("%s: %w", headsPath, err)
			}
			if ok {
				o.Saved = append(o.Saved, h)
			}
		}
		if err := sc.Err(); err != nil {
			return verify.Report{}, err
		}
	}
	return verify.Verify(b, o), nil
}
