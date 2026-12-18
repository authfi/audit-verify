# Changelog

All notable changes to this verifier. It follows [Semantic Versioning](https://semver.org).

## Unreleased

### Changed

- Hybrid heads may name ML-DSA-87 (public key 2592 bytes, signature 4627) as the post-quantum algorithm; ML-DSA-65 heads still
  verify. Milestone B writes only ML-DSA-87. A verifier older than this release (v1.4.0 and earlier) refuses an ML-DSA-87 head:
  its algorithm list is pinned to Ed25519 and ML-DSA-65. The head's own first signature is unchanged, so a verifier that does not
  know hybrid heads at all is unaffected. `verify.Options.PQAlg` takes a verifier that names the algorithm; `PQ` still means ML-DSA-65.
- The downgrade rule looks at the newest head only: a bundle that holds a hybrid head fails when its newest head has no hybrid
  part. A classical head followed by a hybrid head passes. A key that was not able to sign a position leaves the position unsigned
  instead of signed classically, so the newest head is the one that matters.
- A hybrid ML-DSA key with an `x5c` chain is checked against the pinned root: the leaf's subject key must equal the key listed,
  and the chain must reach the root. A key with no chain is trusted as a bundle key, and the report says so.

### Added

- Hash version 3, the chain under SHA-384. An entry with `hash_version` 3 hashes `"v3"`, the version 2 fields in their
  order and the outcome, with SHA-384, so its `entry_hash` is 96 hex digits. A bundle holding any version 3 entry says
  `authfi.audit.proof.v3`; version 1 and 2 bundles are unchanged and a tape that runs 1, 2 and 3 in order verifies. A
  verifier older than this one refuses a version 3 bundle by its format. Versions still never decrease, now across all
  three. The report gains `V3Entries`; `verify.EntryHashV3` is the new hash. Readers must take this release before any
  writer emits version 3.
- Hybrid chain heads (`authfi-hybrid-v1`). A head may carry a `hybrid` member holding two more signatures over the same
  position, Ed25519 and ML-DSA-65, tied to the head's own signature, the algorithm list and the keys by a canonical
  (RFC 8785) structure and signed over `"authfi-hybrid-v1" 0x00 "audit-head" 0x00 S` (ML-DSA-65 context
  `authfi/audit-head/v1`). The head's own signature is unchanged, so every earlier verifier still passes a hybrid tape;
  a test runs the v1.4.0 verifier against one. `hybrid_since` names the first hybrid position and never changes: a later head
  without valid hybrid signatures is refused. `--require-pq` (and `verify.Options.RequirePQ`) also fails a tape with no
  hybrid head. The keys are listed with use `audit_head_hybrid`; an ML-DSA-65 key is an `AKP` JWK (`alg`, `pub`). The
  report gains `HybridHeads` and `HybridSince`. ML-DSA-65 comes from `github.com/cloudflare/circl` v1.6.5, used by the
  command through `internal/pqsig`; package `verify` still imports only the standard library and takes the verifier as
  `Options.PQ`. Building needs Go 1.25.

- Receipts signed by a delegated key. A gateway may sign receipts with a short-lived key that the tenant's receipt key vouches for in a
  delegation (typ `authfi-receipt-delegation+jwt`), instead of asking the key service for every signature. The receipt's header names the key
  in `kid` and carries the delegation in `dlg`. The verifier checks the delegation under a receipt key of the bundle, that it names this
  tenant and exactly this key, that its window is at most 20 minutes, that it was not withdrawn (`revoked_delegations` in the bundle), and that
  the receipt was issued inside the window, allowing two minutes of clock difference. A receipt with no `dlg` is checked as before. Vectors R3
  to R11; the manifest's `verifier_min` is 1.5.0.
- Hash version 2, which covers an entry's outcome. An entry names its version in `hash_version` (absent is 1) and
  carries `outcome`; version 2 hashes `"v2"`, the version 1 fields in their order, then the outcome. Versions never
  decrease along a tape, so a version 1 entry after the first version 2 entry is refused, and an unknown version is
  refused. A bundle holding any version 2 entry says `authfi.audit.proof.v2`; version 1 bundles are unchanged and
  still read by every verifier. The report gains `V1Entries` and `V2Entries`. `verify.EntryHashV2` is the new hash.
  Test vectors T3 to T7: a version 2 window, a chain that switches versions, a changed outcome, a refused
  downgrade, and a version 2 entry in a version 1 bundle. The manifest's `verifier_min` is 1.4.0.
- An entry is refused when any hashed field holds the unit separator byte (0x1F), version 1 entries included, and when a
  version 2 entry's outcome is anything but lowercase letters and underscores. The hash joins fields with that byte, so a
  field holding it could be read as two fields.

- Access transparency. `authfi-audit-verify access` and `verify.VerifyAccessLog` check a project's entries in its
  region's access transparency log, an RFC 9162 Merkle tree of every privileged act. Each entry's leaf hash, the
  project's numbered chain of entries, each inclusion proof against the signed tree head, the head's
  `access_transparency` key and its certificate, and every tree head saved earlier through a consistency proof.
  `verify.VerifyInclusion` and `verify.VerifyConsistency` are RFC 9162's algorithms (sections 2.1.3.2 and 2.1.4.2),
  tested against the RFC's definitions for every tree of up to 70 leaves.

## 1.3.1

The first published release. v1.3.0 holds the same code but was tagged before this file had a section for it, so
its release check stopped and no binaries were published for it; 1.3.1 adds only these notes.

### Added

- Test vectors (`vectors/`). Fixed inputs with the result a correct checker must give, listed in `manifest.json`.
  Each has a stable id, `<kind letter><number>` (`T` tape, `H` head, `R` receipt, `C` config, `K` chain, `A` attest,
  `S` ssh, `L` revoked list), cited elsewhere as `<item>:<id>` such as `A4:R1`; an id is never reused, renumbered or
  dropped (`ids.lock`). A refused vector states a reason label and the phrase the failure must contain; no two refused vectors share a phrase, and every vector says it runs `--unpinned`. The first six
  (T1, T2, H1, H2, R1, R2) are made by `go run ./tools/mkvectors` from fixed seeds and a test fails if the committed
  files differ from a fresh run.
- Backfilled heads. A head signed after the fact, over a stretch the tape had no signed head for, is marked
  `backfilled` and signed under its own prefix (`authfi.audit.chain-head.backfill.v1`), so the mark cannot be added
  or cleared without breaking the signature. The report counts them (`Backfilled`) and says what they vouch for.
  Edits to the stretch are found exactly as for any other head. A verifier older than this version cannot check a
  backfilled head and reports it as not verifying; it is not a sign of tampering.

### Fixed

- The Release workflow now runs on the same runner as the CI workflow. It asked for a runner that does not exist, so
  the only release run (v1.2.0) waited 24 hours and was cancelled: no release was ever published. A
  `workflow_dispatch` rehearsal builds and signs a snapshot on that runner without a tag, and
  `scripts/check-release.sh` is the one gate for "the tag is a version on main and the changelog has notes for it".
  The tags v1.0.0 to v1.3.0 stay as they are and get no release; the first release is v1.3.1.

### Changed

- `receipt`: the time check is one-sided. A receipt may be dated up to 24 hours before the entry that carries it
  (`ReceiptMaxLag`), because it is signed first and an outage can delay its record by hours; a receipt dated more
  than an hour after its entry (`ReceiptSkew`, unchanged) is still refused, as is one dated years away. Before this,
  both directions were limited to an hour, so a tape whose receipt was recorded 62 minutes after it was issued
  could not be verified past that position. This is the first version that accepts such a tape; v1.3.0 is the
  minimum module version (1.3.1 the first release with binaries), and an older verifier reports it as "receipt dated far from its tape position".
- `config`: a person's approval of an agent configuration act is now sudo evidence ("Confirm it's you", the
  project's sudo window) and no longer a passkey assertion over the act's digest. The `passkey` approval kind is
  removed, with its WebAuthn, relying-party, origin, authenticator-data and signature checks; a `passkey` approval
  now fails with a clear reason. Two approvers are compared by name without regard to letter case, and by
  credential only where both carry one.
- The `passkey` kind existed only between two unreleased commits and in no tagged version, so removing it breaks
  no published verifier.
- What is no longer proven offline: that a person's hardware key signed the act's digest.
- What remains: the KMS agent-config key's countersign, chained to the pinned root; the digest recomputed from the
  act and matched to each approval; who confirmed, with which methods, when, and within which sudo window. CI
  approvals are unchanged, and so are the second-approver, loosening, numbering and tape rules.


## 1.1.0

### Added

- Verification of gateway decision receipts. Each receipt is signed by the tenant's receipt key, which is a
  different key from the one that signs the tape's heads. The report checks every receipt, binds each governed call
  to its decision, requires an outcome receipt on an allow, and counts calls with no receipt. Calls made before
  receipts began are noted, not failed.

## 1.0.1

### Fixed

- A head that was signed before its key's newest certificate was issued no longer fails the chain check. Key
  certificates are renewed and a bundle lists only the newest, so a window of older heads was reported as broken.

## 1.0.0

### Added

- `authfi-audit-verify`: checks an audit proof bundle offline. Entries link to each other and match their hashes,
  signed heads match the entries at their positions, `--root` pins the AuthFI root certificate, and `--heads`
  compares the bundle with heads you saved from a log stream.
- The `verify` package, for use as a library.
