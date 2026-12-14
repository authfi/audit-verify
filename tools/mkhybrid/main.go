// Command mkhybrid writes the golden hybrid fixture to standard output: a six entry tape whose heads turn hybrid at
// position 4, signed with throwaway keys derived from fixed public seeds. It is test tooling and signs nothing real.
//
//	go run ./tools/mkhybrid > internal/hybridtest/testdata/hybrid-bundle.json
package main

import (
	"fmt"
	"os"

	"github.com/authfi/audit-verify/internal/hybridfixture"
)

func main() {
	b, err := hybridfixture.NewSigner().Bundle()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out, err := hybridfixture.Encode(b)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.Write(out)
}
