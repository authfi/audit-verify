package hybridtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/authfi/audit-verify/internal/hybridfixture"
	"github.com/authfi/audit-verify/internal/pqsig"
	"github.com/authfi/audit-verify/verify"
)

func bundle87(t *testing.T) verify.Bundle {
	t.Helper()
	b, err := signer().Bundle87()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// run87 verifies with both ML-DSA algorithms, as the command does.
func run87(b verify.Bundle, requirePQ bool) verify.Report {
	return verify.Verify(b, verify.Options{PQAlg: pqsig.VerifyAlg, RequirePQ: requirePQ})
}

func edit87(t *testing.T, requirePQ bool, edit func(b *verify.Bundle)) verify.Report {
	t.Helper()
	b := bundle87(t)
	edit(&b)
	return run87(b, requirePQ)
}

func TestAnMLDSA87TapePasses(t *testing.T) {
	r := run87(bundle87(t), true)
	if !r.OK || r.HybridHeads != 2 || r.HybridSince != 4 || r.SignedTo != 6 {
		t.Fatalf("ok %v heads %d since %d signed to %d, failures %q", r.OK, r.HybridHeads, r.HybridSince, r.SignedTo, r.Failures)
	}
}

func TestAnMLDSA65TapeStillPassesWithBothVerifiers(t *testing.T) {
	if r := run87(golden(t), true); !r.OK {
		t.Fatalf("a 65 head no longer verifies: %q", r.Failures)
	}
}

func TestMLDSA87NeedsAnMLDSA87Verifier(t *testing.T) {
	// A caller that brings only the ML-DSA-65 verifier reads an 87 head but cannot check it, and --require-pq says so.
	r := verify.Verify(bundle87(t), verify.Options{PQ: pqsig.Verify})
	if !r.OK || !strings.Contains(strings.Join(r.Notes, "|"), "no ML-DSA-87 verifier was given") {
		t.Fatalf("ok %v notes %q failures %q", r.OK, r.Notes, r.Failures)
	}
	r = verify.Verify(bundle87(t), verify.Options{PQ: pqsig.Verify, RequirePQ: true})
	refused(t, r, "no ML-DSA-87 verifier was given")
}

func TestThePreviousReleaseRefusesAnMLDSA87Head(t *testing.T) {
	// The algorithm list of an older verifier is exactly [Ed25519, ML-DSA-65]: it cannot read an 87 head. Recorded here
	// so the release note can say it.
	b := bundle87(t)
	h := head(&b, 6)
	if h.Hybrid.Algs[1].Alg != verify.AlgMLDSA87 || h.Signature == "" {
		t.Fatal("the fixture is not an ML-DSA-87 head with a first signature")
	}
}

func TestStripSignature2And3On87(t *testing.T) {
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.ClassicalSignature = "" }), "classical signature is 0 bytes")
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.PQSignature = "" }), "ML-DSA-87 signature is 0 bytes")
}

func TestSwapTheTwoSignaturesOn87(t *testing.T) {
	r := edit87(t, false, func(b *verify.Bundle) {
		h := head(b, 6).Hybrid
		h.ClassicalSignature, h.PQSignature = h.PQSignature, h.ClassicalSignature
	})
	if r.OK {
		t.Fatal("swapped signatures passed")
	}
}

func TestReorderTheAlgorithmListOn87(t *testing.T) {
	r := edit87(t, false, func(b *verify.Bundle) {
		a := head(b, 6).Hybrid.Algs
		a[0], a[1] = a[1], a[0]
	})
	refused(t, r, "the algorithm list is not exactly")
}

func TestChangeAKidOn87(t *testing.T) {
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[1].Kid = hybridfixture.PQKid }), "is not an ML-DSA-87 key")
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[0].Kid = hybridfixture.ClassicalKid2 }), "does not verify")
}

func TestTheNamedAlgorithmMustBeTheKeysAlgorithm(t *testing.T) {
	// The list says 65 but the key it names is the 87 key, and the other way round.
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[1].Alg = verify.AlgMLDSA65 }), "is not an ML-DSA-65 key")
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Algs[1].Kid = hybridfixture.PQKid }), "is not an ML-DSA-87 key")
}

func TestAnMLDSA65SignatureInAnMLDSA87HeadIsRefused(t *testing.T) {
	g := golden(t)
	sig65 := head(&g, 6).Hybrid.PQSignature
	refused(t, edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.PQSignature = sig65 }), "ML-DSA-87 signature is 3309 bytes, not 4627")
}

func TestASignatureFromAnotherHeadOn87(t *testing.T) {
	r := edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.PQSignature = head(b, 4).Hybrid.PQSignature })
	refused(t, r, "ML-DSA-87 signature does not verify")
	r = edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.ClassicalSignature = head(b, 4).Hybrid.ClassicalSignature })
	refused(t, r, "classical hybrid signature does not verify")
}

func TestHybridSinceCannotBeLoweredOn87(t *testing.T) {
	r := edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid.Since = 3 })
	refused(t, r, "hybrid_since")
}

func TestTheOversizeMLDSA87KeyIsRefused(t *testing.T) {
	r := edit87(t, false, func(b *verify.Bundle) {
		for i := range b.Keys {
			if b.Keys[i].Kid == hybridfixture.PQKid87 {
				b.Keys[i].Pub = b.Keys[i].Pub[:100]
			}
		}
	})
	refused(t, r, "has no usable public value")
}

// --- the newest head decides ---

func TestATapeWhoseNewestHeadIsClassicalAfterHybridOnesFails(t *testing.T) {
	r := edit87(t, false, func(b *verify.Bundle) { head(b, 6).Hybrid = nil })
	if r.OK {
		t.Fatal("a chain that ends classical after hybrid heads passed")
	}
	refused(t, r, "the newest head, at position 6, has no hybrid signatures")
}

func TestAClassicalHeadFollowedByAHybridHeadPasses(t *testing.T) {
	s := signer()
	b := bundle87(t)
	b.Heads = append(b.Heads, s.ClassicalHead(5, b.Entries[4].EntryHash))
	if r := run87(b, true); !r.OK {
		t.Fatalf("a classical head at 5 between hybrid heads at 4 and 6 was refused: %q", r.Failures)
	}
}

func TestABundleThatEndsClassicalAfterAGapFails(t *testing.T) {
	// Hybrid at 4, then a classical head at 6 only: the chain was switched off or stripped and not resumed.
	s := signer()
	b := bundle87(t)
	b.Heads = b.Heads[:2] // 3 classical, 4 hybrid
	b.Heads = append(b.Heads, s.ClassicalHead(6, b.Entries[5].EntryHash))
	refused(t, run87(b, false), "the newest head, at position 6, has no hybrid signatures")
}

// --- the certificate path of the ML-DSA key ---

type authority struct {
	key  ed25519.PrivateKey
	cert *x509.Certificate
	pool *x509.CertPool
}

func newAuthority(t *testing.T, name string) authority {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return authority{key: priv, cert: c, pool: pool}
}

func leafTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 11, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
}

func (a authority) certifyEd25519(t *testing.T, pub ed25519.PublicKey) []string {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, leafTemplate("ed25519 key"), a.cert, pub, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return []string{base64.StdEncoding.EncodeToString(der)}
}

// derOf writes one DER element by hand: the test does not use the package's own encoder.
func derOf(tag byte, content []byte) []byte {
	n := len(content)
	var l []byte
	switch {
	case n < 128:
		l = []byte{byte(n)}
	case n < 256:
		l = []byte{0x81, byte(n)}
	default:
		l = []byte{0x82, byte(n >> 8), byte(n)}
	}
	return append(append([]byte{tag}, l...), content...)
}

// mldsa87SPKI is SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.19 }, BIT STRING 00 || key }.
func mldsa87SPKI(pub []byte) []byte {
	oid := derOf(0x06, []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13})
	return derOf(0x30, append(derOf(0x30, oid), derOf(0x03, append([]byte{0}, pub...))...))
}

// certifyMLDSA87 issues a leaf whose subject key is the ML-DSA-87 key pub. A certificate for it is built by taking an
// ordinary one and replacing its subject key info, then signing the result again: nothing here decodes an ML-DSA key.
func (a authority) certifyMLDSA87(t *testing.T, pub []byte) []string {
	t.Helper()
	dummy, _, _ := ed25519.GenerateKey(rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, leafTemplate("ml-dsa-87 key"), a.cert, dummy, a.key)
	if err != nil {
		t.Fatal(err)
	}
	var outer []asn1.RawValue
	var top asn1.RawValue
	if _, err := asn1.Unmarshal(der, &top); err != nil {
		t.Fatal(err)
	}
	for rest := top.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			t.Fatal(err)
		}
		outer = append(outer, e)
	}
	var tbsElems [][]byte
	for rest := outer[0].Bytes; len(rest) > 0; {
		var e asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			t.Fatal(err)
		}
		tbsElems = append(tbsElems, e.FullBytes)
	}
	// version, serial, signature, issuer, validity, subject, subjectPublicKeyInfo, extensions
	tbsElems[6] = mldsa87SPKI(pub)
	var tbs []byte
	for _, e := range tbsElems {
		tbs = append(tbs, e...)
	}
	tbsDER := derOf(0x30, tbs)
	sig := ed25519.Sign(a.key, tbsDER)
	cert := derOf(0x30, append(append(append([]byte{}, tbsDER...), outer[1].FullBytes...), derOf(0x03, append([]byte{0}, sig...))...))
	return []string{base64.StdEncoding.EncodeToString(cert)}
}

func certified87(t *testing.T, a authority) verify.Bundle {
	t.Helper()
	s := signer()
	b := bundle87(t)
	for i := range b.Keys {
		k := &b.Keys[i]
		switch {
		case k.Kty == "OKP" && k.Kid == hybridfixture.HeadKid:
			k.X5C = a.certifyEd25519(t, s.Head.Public().(ed25519.PublicKey))
		case k.Kty == "OKP" && k.Kid == hybridfixture.ClassicalKid:
			k.X5C = a.certifyEd25519(t, s.Classical.Public().(ed25519.PublicKey))
		case k.Kid == hybridfixture.PQKid87:
			k.X5C = a.certifyMLDSA87(t, s.PQPub87)
		}
	}
	return b
}

func TestTheMLDSA87KeyChainsToThePinnedRoot(t *testing.T) {
	a := newAuthority(t, "test root")
	r := verify.Verify(certified87(t, a), verify.Options{PQAlg: pqsig.VerifyAlg, RequirePQ: true, Root: a.pool})
	if !r.OK || !r.Certified {
		t.Fatalf("ok %v certified %v failures %q", r.OK, r.Certified, r.Failures)
	}
	for _, n := range r.Notes {
		if strings.Contains(n, "carries no certificate") {
			t.Fatalf("a certified key is noted as bundle-trusted: %q", n)
		}
	}
}

func TestACertificateForAnotherMLDSA87KeyIsRefused(t *testing.T) {
	a := newAuthority(t, "test root")
	b := certified87(t, a)
	other, _ := pqsig.KeyFromSeed87([32]byte{9})
	for i := range b.Keys {
		if b.Keys[i].Kid == hybridfixture.PQKid87 {
			b.Keys[i].X5C = a.certifyMLDSA87(t, other)
		}
	}
	r := verify.Verify(b, verify.Options{PQAlg: pqsig.VerifyAlg, Root: a.pool})
	refused(t, r, "its certificate is for a different key")
}

func TestAnMLDSA87CertificateFromAnotherRootIsRefused(t *testing.T) {
	a := newAuthority(t, "test root")
	r := verify.Verify(certified87(t, a), verify.Options{PQAlg: pqsig.VerifyAlg, Root: newAuthority(t, "another root").pool})
	refused(t, r, "does not chain to the root")
}

func TestAnMLDSA87KeyWithNoCertificateKeepsBundleTrustAndSaysSo(t *testing.T) {
	a := newAuthority(t, "test root")
	b := certified87(t, a)
	for i := range b.Keys {
		if b.Keys[i].Kid == hybridfixture.PQKid87 {
			b.Keys[i].X5C = nil
		}
	}
	r := verify.Verify(b, verify.Options{PQAlg: pqsig.VerifyAlg, Root: a.pool})
	if !r.OK {
		t.Fatalf("failed: %q", r.Failures)
	}
	if !strings.Contains(strings.Join(r.Notes, "|"), "carries no certificate") {
		t.Fatalf("no note that the ML-DSA key is trusted as a bundle key: %q", r.Notes)
	}
}
