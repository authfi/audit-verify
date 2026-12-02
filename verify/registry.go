package verify

import (
	"crypto/sha256"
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

// RegistryBundle is every registry act a tenant holds.
type RegistryBundle struct {
	Tenant string        `json:"tenant"`
	Acts   []RegistryRow `json:"acts"`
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
	if need, _ := claims["second_required"].(bool); need {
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
func VerifyRegistry(b RegistryBundle, o ConfigOptions) RegistryReport {
	r := RegistryReport{Tenant: b.Tenant, Acts: len(b.Acts)}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	fail := func(format string, args ...any) { r.Failures = append(r.Failures, fmt.Sprintf(format, args...)) }
	switch {
	case b.Tenant == "":
		fail("the bundle names no tenant")
	case o.Root == nil:
		fail("no root was given, so nothing says whose key signed")
	default:
		if len(b.Acts) == 0 {
			r.Notes = append(r.Notes, "the bundle holds no acts, so there is nothing to check")
		}
		verifyRegistryActs(b, o, now, &r, fail)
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
