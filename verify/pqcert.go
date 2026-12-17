package verify

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"sort"
	"time"
)

// The public key algorithm identifiers of ML-DSA (RFC 9881): no parameters.
var (
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// pqSPKI is the DER SubjectPublicKeyInfo of an ML-DSA public key, built from the packed key a bundle carries. A
// certificate's key is compared with this, byte for byte, because this module reads certificates with a toolchain
// that cannot decode an ML-DSA subject key.
func pqSPKI(alg string, pub []byte) ([]byte, error) {
	var oid asn1.ObjectIdentifier
	switch alg {
	case AlgMLDSA65:
		oid = oidMLDSA65
	case AlgMLDSA87:
		oid = oidMLDSA87
	default:
		return nil, fmt.Errorf("%s is not an ML-DSA algorithm a hybrid head names", alg)
	}
	return asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}})
}

// leafHoldsPQKey checks that the certificate's subject key is exactly the AKP key k.
func leafHoldsPQKey(leaf *x509.Certificate, k Key) error {
	pub, err := base64.RawURLEncoding.DecodeString(k.Pub)
	if err != nil {
		return fmt.Errorf("its certificate cannot be compared: the key has no usable public value")
	}
	want, err := pqSPKI(k.Alg, pub)
	if err != nil {
		return err
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, want) {
		return fmt.Errorf("its certificate is for a different key")
	}
	return nil
}

// checkPQCertified applies the pinned root to the ML-DSA keys that signed heads. A key with a certificate must chain to
// the root and hold exactly that key. A key with none keeps the trust it always had, a key listed in the bundle, and the
// report says so: nothing then says who holds it.
func checkPQCertified(keys map[string]Key, at map[string]time.Time, root *x509.CertPool, r *Report, fail func(string, ...any)) {
	kids := make([]string, 0, len(keys))
	for kid := range keys {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	for _, kid := range kids {
		k := keys[kid]
		if len(k.X5C) == 0 {
			r.Notes = append(r.Notes, fmt.Sprintf("the %s key %s carries no certificate: it is trusted as a key listed in the bundle, and nothing says who holds it", k.Alg, kid))
			continue
		}
		if err := checkCertified(k, root, at[kid]); err != nil {
			r.Certified = false
			fail("%s key %s: %v", k.use(), kid, err)
		}
	}
}
