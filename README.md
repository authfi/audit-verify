# audit-verify

Check an AuthFI audit record yourself, on your own machine. The verifier holds no secret and makes no network
call. Its `verify` package imports only the Go standard library, and the command adds one ML-DSA-65 implementation
(`github.com/cloudflare/circl`), so you don't have to take AuthFI's word for what it says.

## Install

```sh
go install github.com/authfi/audit-verify/cmd/authfi-audit-verify@latest
```

## Check a record

Open **Audit** in the AuthFI console and choose **Download proof**. Then run:

```sh
authfi-audit-verify --bundle proof.json
```

To also check who holds the signing key, pin the AuthFI root certificate:

```sh
authfi-audit-verify --bundle proof.json --root roots/authfi-root-ca-r1.pem
```

To check the record against the signed heads you received on a log stream, give it your export. Other events
in the file are skipped, so you can pass it as it arrived:

```sh
authfi-audit-verify --bundle proof.json --heads saved-heads.ndjson
```

To require that the heads carry hybrid signatures (Ed25519 and ML-DSA-65, see "Hybrid chain heads" below), add
`--require-pq`. The command checks the hybrid signatures of any head that has them with or without the flag; the flag
makes a tape with classical heads only fail.

```sh
authfi-audit-verify --bundle proof.json --require-pq
```

The command exits `0` when the bundle passes, `1` when it fails and `2` when it could not run. When the tape
holds governed MCP tool calls it also prints how many decision receipts verified and how many are missing, and
any receipt that fails exits `1`.

## Check a prompt, skill or tool against the signed registry

Download the registry bundle from the console, pin the root, name your tenant, and give the file you want to check:

```sh
authfi-audit-verify registry --bundle registry.json --root roots/authfi-root-ca-r1.pem --tenant <tenant id> --file prompt.txt --max-age 24h
```

It checks every registry act (signature under a key whose certificate chains to the root, the people's approvals, numbering
with no gaps, a second person where the act says one is needed), and that each entry has a **signed head** that the bundle
reaches: the head states the newest act's position and a hash of every act of the entry, so a bundle with its last acts
cut off (a revocation, say) is refused. `--max-age` also refuses a head signed longer ago than that. **`--max-age` defaults to
unlimited**: without it, an old bundle with an old head still passes, because a head proves the bundle was complete when the head was signed,
not that nothing happened since. Set it (for example `--max-age 24h`) whenever you rely on the answer. `--tenant` is required: a valid bundle
of another tenant is refused. A bundle with no acts fails.

A head covers the entries the bundle holds. **Dropping a whole entry** (its acts and its head together) is not seen from the bundle alone, because
nothing in it says which entries should exist. It is caught only when you give `--file`: a prompt that the bundle no longer names is not found and
exits `1`, instead of passing unchecked.

With `--file` it looks up the sha-256 of the file. A status only goes up (approved, retired, revoked): an old approval
filed again cannot bring a retired or revoked version back. `--file ""` is a usage error, not a run with no lookup.

| Exit | Meaning |
|---|---|
| `0` | the registry verified; with `--file`, the bytes are an approved version |
| `1` | a check failed; or with `--file` the bytes are in no valid act, or name a revoked version |
| `2` | the command could not run: a missing or empty flag, or a file that cannot be read |
| `3` | the registry verified and `--file` names a retired version and no approved one: it is not approved now |

## What each check tells you

| Check | What it catches |
|---|---|
| Entries link to each other and match their hashes | An entry was changed or removed from inside the window |
| A signed head matches the entry at its position | The record was rewritten after that position was signed |
| `--root`: the signing key's certificate chains to the root | Someone else's key signed the head |
| `--heads`: heads you saved match the bundle | The record was rewritten, even by someone holding the signing key |
| Hybrid heads: the Ed25519 and ML-DSA-65 signatures verify, and every head from `hybrid_since` on has them | A head was signed by one algorithm only, one of its signatures was removed, swapped or taken from another head, or a later head dropped the hybrid signatures |
| Each receipt verifies under a `receipt` key of the bundle | A receipt was forged, altered, signed by the wrong key, or made for another tenant |
| Each governed call names a receipt for that very call | A receipt was copied onto another call's entry, or its verdict contradicts the tape |
| Every governed call has a receipt | A receipt was left off the tape |

A head you keep outside AuthFI is the strongest of these, because no one can change your copy.

A pass says the record is intact. It can't say an entry was true when it was written, or anything about
entries outside the bundle.

## The format

The tape, head and receipt formats use only Ed25519, SHA-256 and JSON. `vectors/` holds fixed inputs with the result each must give, for testing a second implementation; none has been run against them yet, so this repository does not claim another language agrees.

```text
entry_hash  = hex(sha256(prev_hash US id US actor US action US resource US recorded_at US metadata))                     hash version 1
entry_hash  = hex(sha256("v2" US prev_hash US id US actor US action US resource US recorded_at US metadata US outcome))  hash version 2
entry_hash  = hex(sha384("v3" US prev_hash US id US actor US action US resource US recorded_at US metadata US outcome))  hash version 3
head signed = "authfi.audit.chain-head.v1" LF tenant LF seq LF entry_hash, with Ed25519
```

`US` is the byte `0x1F` and `LF` is `0x0A`. `recorded_at`, `metadata` and `outcome` are the exact strings in the
bundle; `outcome` is empty when the event has none.

An entry says how its hash was made in `hash_version` (absent means 1). Version 2 covers the event's outcome
(`success`, `denied`, `refused`, `failed` or `observed`), so changing it breaks the entry's hash. Versions never
decrease along a tape: version 1 entries come first, then version 2, then version 3, and an entry of a lower version
after a higher one is refused. Version 3 is version 2 under SHA-384, so its `entry_hash` is 96 hex digits. The report counts the entries of each version, and an outcome on a version 1 entry is
stated by the bundle's maker without a hash behind it. A bundle's `format` field is `authfi.audit.proof.v1` when
every entry is version 1, `authfi.audit.proof.v2` when any entry is version 2 and none is version 3, and
`authfi.audit.proof.v3` when any entry is version 3. A signature is base64url without
padding.

## Decision receipts

Each decision the MCP gateway makes about a tool call is a receipt: a statement signed with the tenant's
`receipt` key, which is a different key from the one that signs the tape's heads, so neither can forge the
other's. A receipt is a JWS in compact form and rides in the member `receipt` of an entry's metadata.

```text
header     {"alg":"EdDSA","typ":"authfi-receipt+jwt","kid":...}
payload    v, tid, rid, ph, req, did, pgen, pbasis, pmatch, cpv, verdict, reason, agent, obo, tool, class,
           mandate, appr, args, out, res, drid, iat
signature  Ed25519 over base64url(header) "." base64url(payload)
```

`v` is `1`, `tid` the tenant, `rid` the receipt's id, `ph` the phase (`decision`, `outcome` or `rule`), `req` the
request id, `args` and `res` digests of the arguments and the result, `drid` the decision receipt an outcome
belongs to and `iat` the issue time in unix seconds.

A decision receipt rides an `mcp.decision.receipt` entry. The call's own entry has `receipt_id` (the decision
receipt's `rid`) and `request_id` in its metadata and, for an allowed call, its outcome receipt in `receipt`. A
tool call is an `mcp.tool.call` entry (the audit service stores it as `mcp.tool.called`; both are read) with
resource `mcp_tool:<tool>`; a model call is an `mcp.model.call` entry
with resource `model:<provider>/<model>`, which is the receipt's `tool`. Both are checked the same way. A decision
nobody's call names (approval required, or an allow that was later refused) is a receipt on its own, not a failure.

The checks, with the keys the bundle lists:

1. **Each receipt.** `typ` and `alg` are exact, the key is in the bundle with `use` `receipt` and is not
   revoked, the signature verifies, the tenant is the bundle's and `v` is `1`. A head verifies only under an
   `audit_head` key (a key with no `use` is one) and a receipt only under a `receipt` key. With `--root`, every
   receipt key must chain to the root, judged at the moment the receipt was issued.
2. **Binding.** A call's `receipt_id` must be the `rid` of a decision receipt in the bundle for the same request,
   tool and agent, whose verdict is the `allow` or `deny` the tape records. An allowed call must carry an
   outcome receipt whose `drid` is that decision and whose `out` is the outcome the tape records.
3. **Completeness.** Every governed call in the window has a verified decision receipt. Calls made before
   receipts began (no `receipt_id`, and no earlier call in the window has one) are counted and noted, not
   failed. A call with a `receipt_id` whose receipt is not in the bundle fails as `receipt missing`, unless it is
   within 100 positions of the window's edge: the receipt may sit just outside, so it is noted and a wider
   window settles it.
4. **Time.** A receipt's `iat` may be at most 24 hours before the recorded time of the entry that carries it
   (a receipt is signed first, and an outage on the way to the tape can delay its record), and at most an hour
   after it (an allowance for clock difference only). Verifier v1.3.0 is the first to accept a receipt recorded
   more than an hour after it was issued; older versions refuse it with "receipt dated far from its tape position".
   The 24 hour allowance is a trade: a record written up to 24 hours after its receipt was signed now verifies, so
   this check no longer shows that an entry was recorded within an hour of the call.
5. **Uniqueness and place.** A receipt id is never two different receipts, and receipts appear only on
   `mcp.decision.receipt`, `mcp.tool.call` and `mcp.model.call` entries.

The report also counts, as notes and never failures: governed calls the gateway refused because it could not sign
their receipt (the deny entry says `receipt_unavailable`, an allow saying so fails), and allowed decisions older
than ten minutes before the end of the window that no call entry names, where the call may not have completed.

**What a pass does not say.** That the gateway decided correctly, or that the policy it named was the right
one: a receipt is the gateway's signed statement of what it decided, not proof of why. It does not cover calls
that never reached the gateway, and a call made before receipts began carries none and is only counted. Notes
in the report say what was not checked. The `agent` claim is compared with the entry's actor after the principal's type prefix,
and the other claims (`obo`, `appr`, `class`, `args`, `res`) are signed but not matched to the tape.

## Approved agent configuration

An AI agent runs only the configuration a person approved: its prompt and tool set, as a numbered version, and its
enforcement tier and floor as signed state. Each version and each state is a signed token that carries the
approvals that authorise it, so you can check what was approved, and by whom, without asking AuthFI.

```sh
authfi-audit-verify config --bundle config.json --root roots/authfi-root-ca-r1.pem
```

To also check that no approved version was taken from the end of the record, add the tenant's audit proof:

```sh
authfi-audit-verify config --bundle config.json --root roots/authfi-root-ca-r1.pem --tape proof.json
```

The bundle holds every version and state of the tenant:

```json
{"tenant": "<tenant id>",
 "versions": [{"agent": "agt_...", "ver": 3, "token": "<compact JWS>"}],
 "states":   [{"scope": "agent", "agent": "agt_...", "seq": 2, "token": "<compact JWS>"},
              {"scope": "tenant", "agent": "*", "seq": 1, "token": "<compact JWS>"}]}
```

The command prints, per agent, its newest signed state, its tier and floor, and the versions in force (a version
at or above the floor). It exits `0` on PASS, `1` on FAIL with one line per problem, and `2` when it could not run.

What it checks, with the pinned root as the only trust:

1. **The key.** The token's header carries an `x5c` chain that reaches the root as it stood when the token was
   countersigned (`approved_at`), and the leaf names this tenant and an `agent_config` key with the header's `kid`.
2. **The signature**, EdDSA over the header and payload, and the claims: tenant, claim version, and that the
   token is the `ver` or `seq` the bundle files it under, so an old state cannot stand in a newer one's place.
3. **The approvals.** The digest is `sha256(prefix || body)`, where the body is the payload without `approvals`,
   `approved_by`, `second_approver` and `approved_at`, decoded with numbers kept as written and encoded by Go's
   `encoding/json` (Go 1.22 or later string escaping: `\b` and `\f` as such, U+2028 and U+2029 as `\u2028` and
   `\u2029`, invalid UTF-8 as U+FFFD) with HTML escaping off, and the prefix is `authfi-agent-config-approval-v1:version\n` or
   `authfi-agent-config-approval-v1:state\n`. It is recomputed from the claims. Every approval is then checked over
   it:
   - a **sudo** approval is a person's "Confirm it's you" evidence, not a signature: `{kind, by: "user:<id>",
     method, auth_time, window_s, confirmed_at, sess, digest, statement}`. The verifier checks that `statement` is
     the fixed sentence, that `method` has 1 to 8 entries and at least one of `mfa`, `hwk`, `email_confirm`,
     `passkey_basic`, `pwd_confirmed`, `fed_reauth`, or one of `pwd`, `otp`, `mca` within the five minute confirm window (the console's rule for a person who holds no second factor), that `0 < window_s <= 14400`,
     that `confirmed_at` is not before `auth_time` and not more than `window_s` after it (2 s of skew), that
     `digest` is the hex of the act's recomputed digest, that `sess` is 32 hex characters, that it carries no
     `kid`, `alg`, `pub` or `sig`, and that `proposed_at <= confirmed_at <= approved_at` (2 s of skew). A
     `passkey` approval no longer verifies;
   - a **CI** approval is a signature over `authfi-agent-config-ci-approval-v1\n || digest` by a CI key that the
     tenant's newest signed settings, as of when the version was proposed, list.
4. **Who approved.** One or two approvals by different people (names compared without regard to letter case, and
   different credentials where both carry one); `approved_by` and
   `second_approver` are the approvers named by them.
5. **Who may loosen.** A state that lowers an agent's tier, lowers its floor, turns the second-approver setting
   off, or adds a CI key while that setting is on needs two people. When the tenant requires a second approver, so
   does an agent's first version and any version that adds a host tool. The numbering of each agent's states runs
   from 1 without a gap.
6. **The tape**, with `--tape`: the newest `mcp.agent_config.approved` event for each agent matches the bundle's
   newest version. A tape that is ahead of the bundle fails, and is reported as a possible rollback.

A pass says every token in the bundle was countersigned by the tenant's key under the root and carries the
approvals the rules need. It does not say a person's hardware key signed an act: a sudo approval is AuthFI's countersigned claim
that the person was inside their sudo window, and by which methods. Passing the tape says the bundle's newest version for each agent is the newest the tape
records.

## Access transparency

When access transparency is on for a project, every privileged act on it goes on its region's access transparency
log: an AuthFI staff member's support
session and everything done in it, a role or grant change, a break-glass owner, a stop pulled or lifted, a key made,
rotated or removed, a policy promoted to enforce, a person's approval, and an agent's act at or above the project's
impact class. The log is one append-only Merkle tree per region, in the form of RFC 9162, so the record of what was
done to your project can't be edited or removed later without the change showing.

Open **Logs**, then **Access transparency**, and choose **Download proof**. Then run:

```sh
authfi-audit-verify access --bundle access.json --root roots/authfi-root-ca-r1.pem
```

Keep the tree heads you download, one JSON object per line, and give them back on later checks. Every saved
head must be an earlier state of the same tree as the new one, so a log that showed you one history and someone else
another is caught:

```sh
authfi-audit-verify access --bundle access.json --heads saved-tree-heads.ndjson
```

| Check | What it catches |
|---|---|
| Each entry matches its leaf hash | An entry was changed |
| Your entries are numbered and linked one after another | One of your entries was hidden |
| Each entry's inclusion proof leads to the signed head's root | An entry the log does not hold, or holds somewhere else |
| The head verifies under an `access_transparency` key | A head was forged, or signed by a key that signs something else |
| `--root`: the key's certificate chains to the root | Someone else's key signed the head |
| `--heads`: each saved head is consistent with the new one | The log was rewritten, rolled back or forked, even by the key's holder |

The tree's leaves are salted, so a proof shows you hashes of other projects' acts and nothing about them.

```text
leaf      = "authfi.access-transparency.leaf.v1" then each field as a 4-byte big-endian length and its bytes:
            salt, log_id, tenant_id, tenant_seq, prev_leaf_hash, recorded_at, class, action, actor, resource,
            justification, tape_seq, tape_entry_hash
leaf_hash = hex(sha256(0x00 || leaf))
node      = sha256(0x01 || left || right)
tree head = "authfi.access-transparency.tree-head.v1" LF log_id LF tree_size LF root_hash LF timestamp, with Ed25519
```

`tenant_seq` and `tape_seq` are decimal, and `tape_seq` is empty when the act has no tape entry. `prev_leaf_hash` is
the leaf hash of your entry before, empty for your first. `timestamp` is RFC 3339 in UTC, to the second. A bundle's
`format` field is `authfi.access-transparency.proof.v1`.

## Verify a release download

Each GitHub Release lists SHA-256 checksums for its archives and signs that file with a keyless cosign signature
made by this repository's release workflow. Every archive also has a build provenance attestation.

```sh
cosign verify-blob --bundle authfi-audit-verify_<version>_SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/authfi/audit-verify/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  authfi-audit-verify_<version>_SHA256SUMS
sha256sum --check --ignore-missing authfi-audit-verify_<version>_SHA256SUMS
gh attestation verify <archive> --repo authfi/audit-verify
```

## Hybrid chain heads

A hybrid head is an ordinary head with one more member, `hybrid`. Its first signature (`signature`) is unchanged, so a
verifier that knows nothing of hybrid heads checks that one and ignores the rest. The other two signatures cover the
same bytes, one made with an Ed25519 key and one with an ML-DSA-65 key (FIPS 204), and a structure both sign binds the
first signature, the algorithms and the keys together:

```json
{"seq":4,"entry_hash":"...","key_id":"head-k1","algorithm":"Ed25519","signature":"<base64url>","signed_at":"...",
 "hybrid":{"v":"authfi-hybrid-v1","hybrid_since":4,
           "algs":[{"role":"classical","alg":"Ed25519","kid":"..."},{"role":"pq","alg":"ML-DSA-65","kid":"..."}],
           "classical_signature":"<base64url>","pq_signature":"<base64url>"}}
```

```text
S           = canonical JSON (RFC 8785) of
              {"algs":[{"alg":"Ed25519","kid":K2,"role":"classical"},{"alg":"ML-DSA-65","kid":K3,"role":"pq"}],
               "hybrid_since":N,"legacy_sig_sha256":hex(sha256(signature 1)),
               "payload_sha256":hex(sha256(the bytes signature 1 covers)),"purpose":"audit-head","v":"authfi-hybrid-v1"}
signed      = "authfi-hybrid-v1" 0x00 "audit-head" 0x00 S, by both extra signatures
ML-DSA-65   = context "authfi/audit-head/v1"
```

The verifier rebuilds `S` itself and requires the algorithm list to be exactly the classical Ed25519 key and then the
ML-DSA-65 key, resolved by `kid` from the bundle's keys. Those two keys have the use `audit_head_hybrid` (an Ed25519 key
as an `OKP` JWK, an ML-DSA-65 key as an `AKP` JWK with `alg` and `pub`) and are not the key of signature 1. An Ed25519
signature is 64 bytes and an ML-DSA-65 signature is 3309 bytes; any other length is refused before it is read.

`hybrid_since` is the position of the tenant's first hybrid head. Every hybrid head repeats it and it is inside `S`, so it
cannot change. Once a tape holds a hybrid head, a head at or after that position without valid hybrid signatures is
refused. Heads before it may be classical. With `--require-pq` a tape with no hybrid head fails too. As a library, set
`verify.Options.PQ` to an ML-DSA-65 verifier (the command uses `internal/pqsig`) and `verify.Options.RequirePQ`;
without a verifier the ML-DSA-65 signature is read but not checked, and the report says so.

`internal/hybridtest/testdata/hybrid-bundle.json` is a golden hybrid tape made with throwaway keys by
`go run ./tools/mkhybrid`. A copy of the verifier as released in v1.4.0 (`internal/legacyverify`) passes it, which the
tests check.

## The root certificate

`roots/authfi-root-ca-r1.pem` is AuthFI Root CA R1. Its SHA-256 fingerprint is:

```text
D9:C2:A9:C7:0A:A8:53:AC:01:D3:B2:E3:D4:50:51:28:AB:28:E2:78:18:27:79:5D:25:C9:0A:CF:1D:BA:1B:54
```

## Use it as a library

```go
report := verify.Verify(bundle, verify.Options{Root: pool, Saved: heads})
config := verify.VerifyConfig(configBundle, verify.ConfigOptions{Root: pool, Tape: &bundle})
access := verify.VerifyAccessLog(accessBundle, verify.AccessOptions{Root: pool, Saved: treeHeads})
```

Import `github.com/authfi/audit-verify/verify`. See the package documentation for the bundle's fields.

## License

Apache 2.0.
