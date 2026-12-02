package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"time"
)

// The signed registry. A prompt, a skill or a tool is a numbered version whose content is addressed by the sha-256 of its bytes. Each version has
// acts: approved, then retired, then revoked, each a compact JWS (typ RegistryStateType) the tenant's agent_config key countersigned after people
// approved it. VerifyRegistry checks every act against the pinned root and says what each version is; Locate says which version a file is.
//
// The status of a version only goes up. A later act cannot bring a retired or revoked version back, so replaying an old approval cannot undo a
// retirement, and the status the bundle gives a version is the highest any valid act gave it.

// Registry statuses, in the order they only move.
const (
	RegApproved = "approved"
	RegRetired  = "retired"
	RegRevoked  = "revoked"

	registryScope   = "registry"
	maxRegistryVer  = 4096
	registryNameMax = 64
)

var (
	registryEntryRe  = regexp.MustCompile(`^pr_[0-9a-f]{32}$`)
	registryNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	registryDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func regRank(s string) int {
	switch s {
	case RegApproved:
		return 1
	case RegRetired:
		return 2
	case RegRevoked:
		return 3
	}
	return 0
}

// RegistryRow is one act of a bundle. Only the token is believed: Entry and Seq are what the bundle's maker says, and the token must agree.
type RegistryRow struct {
	Entry string `json:"entry"`
	Seq   int64  `json:"seq"`
	Token string `json:"token"`
}

// RegistryHeadRow is the signed head of one entry: the newest act's seq and a hash of every act of the entry, countersigned by the same key chain as
// the acts. It is what makes a dropped tail visible: a bundle with the revoking act cut off no longer reaches the head, or no longer hashes to it.
type RegistryHeadRow struct {
	Entry string `json:"entry"`
	Token string `json:"token"`
}

// RegistryBundle is every registry act a tenant holds, and a signed head for each entry.
type RegistryBundle struct {
	Tenant string            `json:"tenant"`
	Acts   []RegistryRow     `json:"acts"`
	Heads  []RegistryHeadRow `json:"heads"`
}

// RegistryOptions are what the person checking brings.
type RegistryOptions struct {
	// Root is the pinned trust anchor. Required.
	Root *x509.CertPool
	// Tenant is the tenant the bundle must be for. Required: a valid bundle of another tenant under the same root is refused.
	Tenant string
	// Now is the verifier's clock; zero means the time of the call.
	Now time.Time
	// MaxAge, when set, refuses a bundle whose oldest head was countersigned longer ago than this.
	MaxAge time.Duration
}

// RegistryHeadType is the JWS typ of a registry head. A head is signed by the tenant's agent_config key like an act.
const RegistryHeadType = "authfi-registry-head+jwt"

const registryHeadDomain = "authfi-registry-head-v1\n"

// ActsHash is the hash a head states over an entry's acts: sha-256 of the domain, then each token and a newline, in seq order.
func ActsHash(tokens []string) string {
	h := sha256.New()
	h.Write([]byte(registryHeadDomain))
	for _, t := range tokens {
		h.Write([]byte(t))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RegistryVersion is what the valid acts say of one version.
type RegistryVersion struct {
	Entry  string `json:"entry"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Ver    int64  `json:"ver"`
	Digest string `json:"digest"`
	Status string `json:"status"`
	Origin string `json:"origin,omitempty"`
	// RetiredAt is when the earliest act that retired it was countersigned (unix seconds); 0 when none did.
	RetiredAt int64 `json:"retired_at,omitempty"`
	// ApprovedAt is when the earliest valid act approving it was countersigned; 0 when none did.
	ApprovedAt int64 `json:"approved_at,omitempty"`
}

// RegistryReport is the outcome of VerifyRegistry. OK is false once anything in Failures is set.
type RegistryReport struct {
	OK     bool
	Tenant string
	// Acts is the tokens read; Valid passed every check.
	Acts, Valid int
	Versions    []RegistryVersion
	// OldestHead is when the oldest head was countersigned; zero when none verified.
	OldestHead time.Time
	Failures    []string
	Notes       []string
}

// readRegistryClaims reads the claims of a registry act into a.
func readRegistryClaims(a *act, claims map[string]any) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if sc, _ := claimString(claims, "scope"); sc != registryScope {
		add("scope %q is not registry", sc)
	}
	if !registryEntryRe.MatchString(a.agent) {
		add("the entry id %q is not pr_ and 32 hex digits", a.agent)
	}
	if s, ok := claimInt(claims, "seq"); !ok || s < 1 {
		add("seq is not a sequence number")
	} else {
		a.seq = s
	}
	a.rkind, _ = claimString(claims, "kind")
	switch a.rkind {
	case "prompt", "skill", "tool":
	default:
		add("kind %q is not prompt, skill or tool", a.rkind)
	}
	a.rname, _ = claimString(claims, "name")
	if !registryNameRe.MatchString(a.rname) {
		add("name %q is not a registry name", a.rname)
	}
	if v, ok := claimInt(claims, "ver"); !ok || v < 1 || v > maxRegistryVer {
		add("ver is not between 1 and %d", maxRegistryVer)
	} else {
		a.ver = v
	}
	a.rdigest, _ = claimString(claims, "digest")
	if !registryDigestRe.MatchString(a.rdigest) {
		add("digest is not a lowercase hex sha-256")
	}
	a.status, _ = claimString(claims, "status")
	if regRank(a.status) == 0 {
		add("status %q is not approved, retired or revoked", a.status)
	}
	a.origin, _ = claimString(claims, "origin")
	switch a.origin {
	case "", "upload", "git", "adopted_pin":
	default:
		add("origin %q is not upload, git or adopted_pin", a.origin)
	}
	if src, _ := claimString(claims, "source"); src != "" && !registryDigestRe.MatchString(src) {
		add("source is not a lowercase hex sha-256")
	}
	// second_required is always stated and always a boolean: a string, or no field at all, is never read as false.
	need, isBool := claims["second_required"].(bool)
	switch {
	case !isBool:
		add("second_required is missing or is not true or false")
	case need:
		second, _ := claimString(claims, "second_approver")
		if second == "" || a.persons() < 2 {
			add("the act says it needs a second person and does not have one")
		}
	}
	for _, ap := range a.approvals {
		if ap.Kind == kindCI {
			add("a registry act is approved by people, not by a CI key")
			break
		}
	}
	return problems
}

// VerifyRegistry checks every act of b against the pinned root and resolves what each version is.
func VerifyRegistry(b RegistryBundle, ro RegistryOptions) RegistryReport {
	o := ConfigOptions{Root: ro.Root, Now: ro.Now}
	r := RegistryReport{Tenant: b.Tenant, Acts: len(b.Acts)}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	fail := func(format string, args ...any) { r.Failures = append(r.Failures, fmt.Sprintf(format, args...)) }
	switch {
	case b.Tenant == "":
		fail("the bundle names no tenant")
	case ro.Tenant == "":
		fail("no tenant was asked for, so any tenant's bundle would pass")
	case b.Tenant != ro.Tenant:
		fail("the bundle is for tenant %q, not %q", b.Tenant, ro.Tenant)
	case o.Root == nil:
		fail("no root was given, so nothing says whose key signed")
	case len(b.Acts) == 0:
		fail("the bundle holds no acts: an empty registry is not a registry that was checked")
	default:
		verifyRegistryActs(b, o, now, &r, fail)
		verifyRegistryHeads(b, o, ro.MaxAge, now, &r, fail)
	}
	r.OK = len(r.Failures) == 0
	return r
}

func verifyRegistryActs(b RegistryBundle, o ConfigOptions, now time.Time, r *RegistryReport, fail func(string, ...any)) {
	byEntry := map[string][]RegistryRow{}
	for _, row := range b.Acts {
		byEntry[row.Entry] = append(byEntry[row.Entry], row)
	}
	type verKey struct {
		entry string
		ver   int64
	}
	versions := map[verKey]*RegistryVersion{}
	dropped := map[verKey]bool{}
	for _, entry := range sortedKeysSeen(byEntry) {
		rows := byEntry[entry]
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Seq < rows[j].Seq })
		for i, row := range rows {
			label := fmt.Sprintf("act seq %d of %s", row.Seq, entry)
			if row.Seq != int64(i)+1 {
				fail("%s: the entry's acts are numbered with a gap or a repeat (expected seq %d)", label, i+1)
				continue
			}
			a, problems := readAct(row.Token, RegistryStateType, b.Tenant, o, now)
			if a != nil && len(problems) == 0 {
				switch {
				case a.agent != entry:
					problems = []string{fmt.Sprintf("it is for entry %q, not %q", a.agent, entry)}
				case a.seq != row.Seq:
					problems = []string{fmt.Sprintf("it carries seq %d, the bundle says %d", a.seq, row.Seq)}
				}
			}
			if len(problems) > 0 {
				for _, p := range problems {
					fail("%s: %s", label, p)
				}
				continue
			}
			r.Valid++
			k := verKey{entry, a.ver}
			if dropped[k] {
				continue
			}
			cur := versions[k]
			if cur != nil && (cur.Digest != a.rdigest || cur.Kind != a.rkind || cur.Name != a.rname) {
				// Two acts name one version with different content: neither can stand in for the other.
				delete(versions, k)
				dropped[k] = true
				fail("%s: version %d of %s is named with two different digests, kinds or names; it is not believed", label, a.ver, entry)
				continue
			}
			if cur == nil {
				cur = &RegistryVersion{Entry: entry, Kind: a.rkind, Name: a.rname, Ver: a.ver, Digest: a.rdigest}
				versions[k] = cur
			}
			if regRank(a.status) > regRank(cur.Status) {
				cur.Status = a.status
			}
			if a.status == RegRetired && (cur.RetiredAt == 0 || a.approvedAt < cur.RetiredAt) {
				cur.RetiredAt = a.approvedAt
			}
			if a.status == RegApproved && (cur.ApprovedAt == 0 || a.approvedAt < cur.ApprovedAt) {
				cur.ApprovedAt = a.approvedAt
			}
			if cur.Origin == "" || a.status == RegApproved {
				cur.Origin = a.origin
			}
		}
	}
	for _, v := range versions {
		r.Versions = append(r.Versions, *v)
	}
	sort.Slice(r.Versions, func(i, j int) bool {
		if r.Versions[i].Entry != r.Versions[j].Entry {
			return r.Versions[i].Entry < r.Versions[j].Entry
		}
		return r.Versions[i].Ver < r.Versions[j].Ver
	})
}

// Locate says which versions of the report hold content with the given bytes: the sha-256 of the file, compared with the digest of every version.
// More than one is possible (the same text under two names); none means the registry has never approved these bytes.
func (r RegistryReport) Locate(content []byte) (digest string, found []RegistryVersion) {
	sum := sha256.Sum256(content)
	digest = hex.EncodeToString(sum[:])
	for _, v := range r.Versions {
		if v.Digest == digest {
			found = append(found, v)
		}
	}
	return digest, found
}

// verifyRegistryHeads checks that every entry has a signed head, that the head's key chain is the acts' and that the bundle reaches it: its newest act
// is the head's seq and the acts hash to the head's hash. Without this a bundle with its last acts cut off (the revocation) passes clean.
func verifyRegistryHeads(b RegistryBundle, o ConfigOptions, maxAge time.Duration, now time.Time, r *RegistryReport, fail func(string, ...any)) {
	byEntry := map[string][]RegistryRow{}
	for _, row := range b.Acts {
		byEntry[row.Entry] = append(byEntry[row.Entry], row)
	}
	heads := map[string]RegistryHeadRow{}
	for _, h := range b.Heads {
		if _, dup := heads[h.Entry]; dup {
			fail("entry %s has two heads", h.Entry)
			continue
		}
		heads[h.Entry] = h
	}
	for entry := range heads {
		if _, ok := byEntry[entry]; !ok {
			fail("a head names entry %s, which has no act in the bundle", entry)
		}
	}
	for _, entry := range sortedKeysSeen(byEntry) {
		h, ok := heads[entry]
		if !ok {
			fail("entry %s has no signed head, so a dropped tail cannot be seen", entry)
			continue
		}
		rows := byEntry[entry]
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Seq < rows[j].Seq })
		seq, hash, at, err := readRegistryHead(h.Token, b.Tenant, entry, o, now)
		if err != nil {
			fail("head of %s: %v", entry, err)
			continue
		}
		if newest := rows[len(rows)-1].Seq; newest != seq {
			fail("head of %s is at seq %d, the bundle's newest act is seq %d: acts are missing from the bundle", entry, seq, newest)
			continue
		}
		tokens := make([]string, len(rows))
		for i, row := range rows {
			tokens[i] = row.Token
		}
		if ActsHash(tokens) != hash {
			fail("head of %s does not match the acts in the bundle", entry)
			continue
		}
		if maxAge > 0 && now.Sub(at) > maxAge {
			fail("head of %s was countersigned %s ago, more than the %s allowed", entry, now.Sub(at).Round(time.Second), maxAge)
		}
		if r.OldestHead.IsZero() || at.Before(r.OldestHead) {
			r.OldestHead = at
		}
	}
}

// readRegistryHead reads one head after its signature holds under a key whose certificate chains to the pinned root at the time it says it was signed.
func readRegistryHead(token, tenant, entry string, o ConfigOptions, now time.Time) (seq int64, actsHash string, at time.Time, err error) {
	jws, err := splitJWS(token)
	if err != nil {
		return 0, "", time.Time{}, err
	}
	if alg, _ := claimString(jws.header, "alg"); alg != "EdDSA" {
		return 0, "", time.Time{}, fmt.Errorf("signed with %q; only EdDSA is accepted", alg)
	}
	if typ, _ := claimString(jws.header, "typ"); typ != RegistryHeadType {
		return 0, "", time.Time{}, fmt.Errorf("its typ is %q, expected %q", typ, RegistryHeadType)
	}
	if _, has := jws.header["crit"]; has {
		return 0, "", time.Time{}, fmt.Errorf("its header lists critical extensions this verifier does not know")
	}
	claims, err := strictObject(jws.payload)
	if err != nil {
		return 0, "", time.Time{}, fmt.Errorf("its payload %w", err)
	}
	signedAt, ok := claimInt(claims, "approved_at")
	if !ok || signedAt <= 0 {
		return 0, "", time.Time{}, fmt.Errorf("it says when it was signed with no usable time")
	}
	at = time.Unix(signedAt, 0)
	if at.After(now.Add(configClockSkew)) {
		return 0, "", time.Time{}, fmt.Errorf("it was signed in the future, so its key cannot be judged")
	}
	pub, err := proveActKey(jws.header, tenant, at, o.Root)
	if err != nil {
		return 0, "", time.Time{}, err
	}
	if !ed25519.Verify(pub, []byte(jws.signingInput), jws.sig) {
		return 0, "", time.Time{}, fmt.Errorf("its signature does not verify under its key")
	}
	if v, ok := claimInt(claims, "v"); !ok || v != 1 {
		return 0, "", time.Time{}, fmt.Errorf("its claims are version %v, this verifier reads version 1", claims["v"])
	}
	if tid, _ := claimString(claims, "tid"); tid != tenant {
		return 0, "", time.Time{}, fmt.Errorf("it is for tenant %q, not this bundle's tenant", tid)
	}
	if e, _ := claimString(claims, "entry"); e != entry {
		return 0, "", time.Time{}, fmt.Errorf("it is for entry %q, not %q", e, entry)
	}
	seq, ok = claimInt(claims, "seq")
	if !ok || seq < 1 {
		return 0, "", time.Time{}, fmt.Errorf("seq is not a sequence number")
	}
	actsHash, _ = claimString(claims, "acts_hash")
	if !registryDigestRe.MatchString(actsHash) {
		return 0, "", time.Time{}, fmt.Errorf("acts_hash is not a lowercase hex sha-256")
	}
	return seq, actsHash, at, nil
}
