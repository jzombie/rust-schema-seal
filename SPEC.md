# schema-seal — Spec v0.5.0

Normative wire specification for versioned, Ed25519-sealed tabular
`TableSchema` definitions (nested struct columns, homogeneous lists, homogeneous maps, and custom scalar types).
Generic core: no Arrow/Parquet dependency in the lockfile.

## 0. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC2119] [RFC8174] when, and only when, they appear in all capitals, as
shown here. Lowercase prose is explanatory and non-normative. Sections
marked "(Non-Normative)" provide rationale and rollout guidance; all other
sections define verifier behavior.

Notation: `||` is concatenation, `A[:N]` is the first N bytes of A.
"Lowercase hex" means RFC 4648 §8 base16 with `0-9a-f`.
"Standard Base64" means RFC 4648 §4 padded base64 with `+/=`.
Identifiers use the prose form `TableSchema`, `ColumnSpec`, `SealedFile`.

## 1. Terms

* **Spec**: `TableSchema { id, version, description?, order_significant, columns: Vec<ColumnSpec> }`.
* **Column**: `ColumnSpec { name, logical_type, nullable, description?, attrs }`.
  Both `description` fields are OPTIONAL (`None` omits the key from canonical
  JSON): undocumented schemas/fields stay byte-identical to v1 when unset.
* **Canonical bytes** (`schema-seal-canonical-v1`): compact UTF-8 JSON of
  `TableSchema` with struct fields in declaration order, `attrs` and
  `Custom.params` maps sorted by byte-wise UTF-8 code-point order via
  `BTreeMap`, `Vec` order preserved, no whitespace, no trailing newline.
  String escaping MUST be RFC 8259 minimal escaping (`"`, `\`,
  control characters U+0008, U+0009, U+000A, U+000C, U+000D as `\b`, `\t`,
  `\n`, `\f`, `\r`, remaining `U+0000..U+001F` as
  lowercase `\u00xx`, verbatim UTF-8 otherwise, no NFC/NFD normalization).
  This profile is NOT RFC 8785 JCS: field order follows the struct (not
  sorted keys), and map sorting uses UTF-8 bytes (not UTF-16 code units;
  the orders differ for astral characters such as U+E000 vs U+1F600).
  Tagged `canonical: "v1"` implicitly by crate version; a canonicalization
  change requires a crate major bump. Fields omitted from canonical bytes
  (see §3 omission rules) MAY appear explicitly with their default value
  on disk (e.g. `"nullable": false` on a `Map`): deserialization
  canonicalizes them (re-serialization omits them again) before
  fingerprint and signature verification, so explicit defaults
  authenticate identically to the omitted form and carry no semantic
  difference.
* **Fingerprint**: lowercase hex SHA-256 of `canonical_bytes`
  (64 ASCII characters). Verifiers MUST recompute the fingerprint directly
  from `canonical_bytes` and MUST NOT trust a stored digest.
  `version` is inside canonical bytes, so it is bound to both fingerprint
  and signature; `id` is bound via scope plus signature.
* **Seal**: `{ key_id, sealed_at, signature }`. Signers MUST compute the
  Ed25519 signature over the canonical UTF-8 JSON bytes of the envelope
  `{ schema, sealed_at, key_id }` (field order as listed). The `signature`
  wire value MUST be RFC 4648 §4 standard padded Base64 encoding exactly
  64 decoded octets; verifiers MUST reject unpadded input, non-canonical
  padding, or lengths other than 64 octets after decoding.
  `sealed_at` MUST be second-precision UTC (`YYYY-MM-DDTHH:MM:SSZ`);
  verifiers MUST reject fractional seconds and `+00:00` offsets.
  Verification MUST use strict Ed25519 (`verify_strict`: canonical `R`/`S`
  encoding, small-order public-key rejection, un-cofactored equation check)
  and MUST require `seal.key_id` to equal the derived id of the verifying key.
* **Sealed file**: `{ metadata, schema, seal }`. Only the envelope
  (schema plus timestamp plus key id) is signed.
  `metadata { supersedes?, note?, created_by?, replaces_key_id? }` is unsigned
  advisory data: it can be rewritten on disk without breaking `verify()`.
  In serialized lockfiles `metadata` appears only as an outer wrapper
  object (omitted when empty); it never enters `canonical_bytes` or the
  signed envelope, whether empty or not.
  Structural compatibility across versions is verified by `diff()` and
  `require_backward_compatible`, not by trusting `metadata.supersedes`;
  seals carry no predecessor hash and therefore prove neither lineage nor
  recency.
  Authentication boundary: the following objects MUST reject unknown fields
  (`deny_unknown_fields`): `TableSchema`, `ColumnSpec`, every `LogicalType`
  struct variant (`Decimal128`, `Decimal256`, `Custom`, `Table`, `List`, `Map`), `Seal`,
  `TrustManifest`, and `TrustedKey`. `metadata` and the top-level
  `SealedFile` wrapper MUST stay open for unsigned extensions.
  Deserializers MUST reject duplicate JSON object keys in every signed
  struct and map (`TableSchema`, `ColumnSpec`, `LogicalType` struct
  variants, `attrs`, `Custom.params`, `Seal`) as well as `TrustManifest`
  and `TrustedKey`. Duplicate `ColumnSpec.name` entries inside `columns`
  arrays are rejected at seal time (`validate_schema`) and chain-verification
  time (`verify_chain`), not during single-file signature verification.

## 2. File layout (committed)

```
schemas/
  <id>.v<version>.sealed.json      # SealedFile pretty JSON with trailing LF
trusted_keys/
  keys.json                        # TrustManifest: {"keys": [{ key_id, algorithm, scope, status, origin, pubkey_file }]}
  <key_id>.pub.hex                  # 32-byte Ed25519 pubkey, lowercase hex
```

Example `trusted_keys/keys.json`:

```json
{
  "keys": [
    {
      "key_id": "fe812c12f3ab4ce6",
      "algorithm": "ed25519",
      "scope": ["tenk_raw"],
      "status": "active",
      "origin": "Test-only key.",
      "pubkey_file": "fe812c12f3ab4ce6.pub.hex"
    }
  ]
}
```

Example: `schemas/tenk_raw.v1.sealed.json`, `trusted_keys/a1b2c3d4e5f60718.pub.hex`.

`sealed_at` (in the seal, covered by the signature) is the creation time
for posterity. No wall-clock dates in `schema` content itself, so the
fingerprint is a pure function of the logical contract.

## 3. Logical types (broad scalar base + nested tables + lists + maps)

`null | boolean | int8/16/32/64 | uint8/16/32/64 | float16/32/64 |
decimal128(p,s) | decimal256(p,s) | utf8 | large_utf8 | binary |
large_binary | date32/64 | time32_seconds/millis | time64_micros/nanos |
timestamp_seconds/millis/micros/nanos_utc | duration_seconds/millis/micros/nanos |
interval_year_month/day_time/month_day_nano | table(fields) | list(element) |
map(utf8, value) / map(utf8, value?)`

### Wire forms

| Variant | Canonical bytes |
|---|---|
| Unit (`utf8`, `int32`, …) | `"utf8"` (lowercase string) |
| `Decimal128(p, s)` | `{"decimal128":{"precision":10,"scale":2}}` |
| `Decimal256(p, s)` | `{"decimal256":{"precision":40,"scale":0}}` |
| `Custom { name }` | `{"custom":{"name":"cik"}}` |
| `Custom { name, params }` | `{"custom":{"name":"cik","params":{"digits":"10"}}}` |
| `Table { fields }` | `{"table":{"fields":[{"name":"city","logical_type":"utf8","nullable":false}]}}` |
| `List { element }` | `{"list":{"element":"utf8"}}` |
| `Map { value, nullable }` | `{"map":{"value":"uint64"}}` (`"nullable":true` added for optional values) |

A `Table` column holds exactly one struct record (single-row `Struct`
semantics, never a list of rows). A `List` column holds an ordered JSON
array whose items all share the `element` type; JSON `null` items are
rejected and element nullability is not modeled. A `Map` column holds a
JSON object whose keys are arbitrary strings — data, never column names —
and whose values all share the `value` type. By default JSON `null`
values are rejected; a map may declare optional values with
`{"map":{"value":"uint64","nullable":true}}` (the `nullable` key is
omitted when values are required), in which case `null` values are
accepted and keys stay required. Strict-mode
undeclared-field rejection never applies inside a map: arbitrary keys
pass in every validation mode while the enclosing columns stay locked.
Arrow `MapArray` validation mirrors this: null entries and keys are
always rejected, null values are rejected for required-value maps, and
duplicate keys within a single row are rejected.

### Omission rules

An empty `params` map, an empty `attrs` map, `None` descriptions, and a
`Map`'s `nullable` flag when `false` MUST be omitted from canonical bytes.

### Validation (seal time)

* `Custom` names MUST match `^[a-z0-9_]+$` (non-empty lowercase ASCII
  alphanumeric/underscore) and MUST NOT collide with any built-in scalar
  type name or tagged variant key (`custom`, `table`, `list`, `map`,
  `decimal128`, `decimal256`).
* Decimal bounds (1:1 Arrow mapping): Decimal128 precision `1..=38`, scale
  `-38..=precision`; Decimal256 precision `1..=76`, scale
  `-76..=precision` (Arrow negative scale is a power-of-10 multiplier).
* Every nested `fields` list MUST be non-empty with clean (non-empty, no
  leading/trailing whitespace) unique names per
  level, at most `MAX_NESTING_DEPTH = 16` deep; nested field order is
  significant (`Struct` semantics). `List` and `Map` levels interleave
  freely with tables and each other (`list` inside `map`, `map` inside
  `list`, `table` inside `map`, and so on), each counting as one depth
  unit. Depth 16 nests at most
  `4 + 4*16 + 3 = 71` JSON containers, below `serde_json`'s default
  recursion limit of 128, so every sealed lockfile parses back.

`Custom`/decimal bounds are seal-time-only (`validate_schema`); `diff()`
checks structure only.

### Evolution

Any difference inside nested `fields`, `list` elements, or `map` values
is a conservative `Major` reported with its exact nested path; see §4 for the
top-level rules.
Adding a variant is a crate-minor change; existing variants never change
serialization, so old seals keep verifying.
Callers map to backends (non-normative guidance; wire rules above are
authoritative): prefer `schema_seal::to_arrow_schema(&verified)` with the
`arrow` feature, else `arrow_type_name(LogicalType)`; the `DataType` string
never enters the lockfile (an arrow-rs upgrade does not look like a schema
change). CSV: `nullable=false` → required header,
`order_significant=false` → set-membership check.

## 4. Compatibility — always backward-compatible (`BACKWARD_TRANSITIVE`)

`NoChange`, `Minor`, `Major` are the `Compatibility` enum verdicts returned
by `diff()`. `Minor` never means "small" — it is the verdict
`Compatibility::Minor`: backward-compatible and accepted by `seal_next` as
the next `version`. Every `Minor` step still mints a new seal (prose/`attrs`
live inside canonical bytes) and can still be semantically breaking (e.g.
`unit: "cents" -> "dollars"`).

`Minor` means a new reader can still read every older version in the chain
(`BACKWARD_TRANSITIVE`: new readers read old rows; old readers are not
guaranteed to read new rows). Upgrade order is therefore consumers before
producers. Append-only nullable column adds are the special `Minor` case
that additionally preserves the prefix for old readers.

How to version a dataset: edit the code consts, run `diff(old, new)`,
then `NoChange` → nothing to seal (unless rotating keys via `seal_next`
at a bumped version); `Minor` → bump `version` (canonical
`^[1-9][0-9]*$`) and cut the next seal with `seal_next` (strictly newer
`sealed_at`, same `id`); `Major { breaking }` → do not bump, start a new
`id` (e.g. `tenk_raw_v2`) via `seal()`.

Classification is enforcement (`diff` returns `Major`,
`seal_next` rejects it with `BreakingChange` without override,
`verify_chain` rejects any `Major` step); upgrade order and reader
adaptation are operator guidance the crate cannot enforce at seal time
(consumers-before-producers rollout, schema-adaptation layer for
`false→true`, new `id` for semantic breaks even when `diff` reports
`Minor`).

Four sharp edges (structural `diff` limits; inside nested `Table` fields,
`List` elements, and `Map` values, every difference is `Major`):

* Top-level `nullable: false -> true` is `Minor` (backward-only, not
  forward): old readers typed as non-optional fail on new nulls, and readers
  that reject physical-vs-logical nullability mismatches require a
  schema-adaptation layer. Nested nullability changes are always `Major`.
* Every `logical_type` change is `Major`, even lossless widening
  (`int32 -> int64`): storage-agnostic contracts cannot assume readers widen.
* Columns match by name (lookup key; ordinal index pins wire position only
  when `order_significant` is true): a rename is remove plus add (`Major`).
* Top-level `description`/`attrs`-only edits are `Minor` (nested edits are
  `Major`), including semantic ones (`unit: "cents" -> "dollars"`):
  `diff` verifies structure, not meaning. Ship semantic breaks as a new
  `id`.

There is no breaking-bump path. `Major` exists only to report why evolution
was refused. `seal_next()` verifies the old seal, validates the new
schema first, requires the same `id` (mismatch returns `IdChanged`), a
strictly bumped canonical version, and a strictly newer `sealed_at`
(backdated or equal timestamps return `StaleTimestamp`), and returns
`Err(BreakingChange(_))` on any backward-incompatible evolution. See the
matrix below for the exhaustive rule set.

Versions are canonical base-10 integers in `1..=u64::MAX`
(`^[1-9][0-9]*$` with `u64` range check). Non-canonical versions on `new`
(or a legacy non-canonical `old`) return `InvalidSchema`; canonical versions
failing `new > old` (equal or downgrade) return `VersionNotBumped{old,new}`.

Structural defects (duplicate/unclean column names, unclean `id`,
non-canonical `version`, empty nested `fields`, unclean/duplicate nested
field names, or nesting deeper than `MAX_NESTING_DEPTH` on either side)
classify as `Major` in `diff()`;
`seal_next()` intercepts new-side defects earlier in `validate_schema()` as
`InvalidSchema`/`BadType` (custom/decimal bounds are seal-time-only and
enforced there, not in `diff()`).

Compatibility matrix (exhaustive; nested `table`/`list`/`map` differences
are always `Major` at any depth):

| Change | `order_significant: true` on either side | both sides `false` |
| --- | --- | --- |
| Added nullable column, no surviving column after insertion point | `Minor` | `Minor` |
| Added nullable column mid-list (surviving column shifts) | `Major` | `Minor` |
| Added non-nullable column | `Major` | `Major` |
| Reorder surviving columns | `Major` | `Minor` |
| Removed column / `logical_type` change / `nullable true→false` | `Major` | `Major` |
| `nullable false→true` (top level) | `Minor` (backward-only) | `Minor` (backward-only) |
| Top-level `description`/`attrs`-only | `Minor` | `Minor` |
| `order_significant` flip / `id` change / structural defect | `Major` | `Major` |
| `NoChange` (identical contract ignoring `version`) | seal nothing (except key rotation) | seal nothing (except key rotation) |

To introduce a breaking schema change, callers MUST start a new lineage
under a distinct `id` (for example, `tenk_raw_v2`) using `seal()`.
Implementations MUST NOT provide a bypass flag on `seal_next`.

Freshness and rollback: a single seal authenticates `{ schema, sealed_at,
key_id }` under `key_id` (integrity plus signer authenticity). It carries no
hash of any predecessor and no external timestamp authority, so it proves
neither lineage nor recency. A valid `v7` still verifies after `v10`
exists, and `sealed_at` is self-asserted. Verifier-side checks narrow that
gap: `seal_next` rejects backdated evolutions at construction time
(`StaleTimestamp`; `seal()` itself can mint any timestamp for a holder of
the signing key); `verify_pinned`, `TrustStore::verify_sealed_pinned`, and
`TrustStore::verify_matches` require the pinned expected version plus
fingerprint (or code-derived spec) and fail a stale-but-valid bundle with
`PinnedMismatch`; `verify_chain` and `TrustStore::verify_chain` check
multi-file sequence continuity at verification time (same `id`, strictly
increasing versions and timestamps, validated schemas, no `Major` step).
Binaries and tests verify against the pinned latest.

Normative `sealed_at` grammar: verifiers MUST accept exactly
`YYYY-MM-DDTHH:MM:SSZ` (20 ASCII bytes, fixed separators) and MUST reject
all other shapes. Calendar bounds MUST be Gregorian: month `01..12`, day
valid for month including the leap-year rule (`year % 4 == 0` and
`year % 100 != 0`, or `year % 400 == 0`), hour `00..23`, minute `00..59`,
second `00..59` (no `:60` leap second). Lexicographic order equals
chronological order once shape and bounds are accepted.

Format-level backward compatibility: canonical v1 is frozen. New optional
fields MUST be omitted from canonical JSON when unset so existing v1
schemas serialize to identical bytes. Unknown fields inside signed structs
(listed in §1) MUST be rejected; unknown `metadata`/top-level fields MUST
stay ignored. A v1 `.sealed.json` verifies with newer crates. Future struct
additions MUST reproduce current canonical bytes and fingerprints for
current schemas.

## 5. Workflows (Non-Normative)

### New schema
1. Build `TableSchema` from code (same consts the writer uses).
2. `SealedFile::seal(schema, &sk, metadata, sealed_at)` with
   `sealed_at = date -u +%FT%TZ` → write
   `schemas/<id>.v<version>.sealed.json`.
3. Commit lockfile + pubkey. Private key never in repo.

### Change
1. Edit code consts.
2. Re-run dump; `diff(old, new)` classifies `Compatibility::Minor` or
   `Compatibility::Major`.
3. Bump `version`, `seal_next(old, new, &sk, &vk, metadata, sealed_at)`,
   commit. CI fails if canonical bytes differ from the lock without a version bump plus
   valid seal.

### Verify (test / CI / runtime)
1. Load the trust store: `TrustStore::load("trusted_keys")` (validates
   manifest, rejects orphan anchors and symlinks/subdirectories, checks filename equals manifest equals
   derived `key_id`).
2. Load `SealedFile::from_json`, then `store.verify_sealed(&sealed)` (or
   `store.verify_into_schema(sealed)`) → checks known plus active plus in-scope
   anchor and strict Ed25519 over the envelope. For code-derived specs use
   `TrustStore::verify_matches` / `TrustStore::verify_schema_matches`.
3. Rebuild spec from code → compare `derived.canonical_bytes()` (or
   `fingerprint_hex()`) to the verified `sealed` schema bytes — or call
   `verify_pinned` / `store.verify_sealed_pinned(&sealed, version, fp)`
   directly, which fails a stale-but-valid bundle with `PinnedMismatch`.
   Accept only the pinned bundle as the latest.
4. Binaries do step 3 at startup before opening writers; tests do it in `cargo test`.

## 6. Cross-platform determinism (Non-Normative)

* Pure Rust deps only (`serde`, `serde_json`, `sha2`, `ed25519-dalek`,
  `base64`, `hex`, `thiserror`). No OpenSSL/NSS, no shell-out to `gpg`/`cosign`.
  The SPEC pins *algorithms* (SHA-256, Ed25519), not crates: all digests
  flow through one internal `hash::sha256` call site, the public API
  exposes only `[u8; 32]` / lowercase hex (no backend types leak), and
  NIST vectors plus the pinned v1 fingerprint prove any conforming SHA-256
  backend reproduces current hashes.
* `BTreeMap` for `attrs` and `Custom.params`, fixed struct field order,
  compact JSON, `\n` line endings on pretty lockfiles (canonical bytes
  themselves carry no trailing newline). CRLF checkouts must not touch
  `schemas/` (`.gitattributes` `*.sealed.json text eol=lf`).
* Fingerprint/verify fixtures are byte-exact across x86_64/aarch64,
  Win/Linux/macOS.

## 7. Future patterns (Non-Normative)

> Deferred design: the `0.5.x` series ships only the concrete `TableSchema` lockfile.
> The notes below are not implemented.

Anything implementing `canonical_bytes() -> Vec<u8>` could get the same
treatment. A future `SchemaKind` trait might introduce kinds (`EnumSchema`,
`FileSchema { header[], strict_arity }`) reusing a generic `SealedFile<T>` /
`diff` shape with per-kind rules. The current seal layer signs the concrete
`TableSchema` envelope (it does parse the payload, unlike the opaque-bytes
vision above).

## 8. Key management

* One pubkey per `key_id` in `trusted_keys/`.
  `key_id = lowercase_hex(SHA-256(raw 32-byte Ed25519 pubkey octets))[0..16]`
  (first 8 digest bytes, 16 lowercase hex characters;
  hash the raw key bytes, not the hex file text).
  Filenames are self-describing: the seal's `key_id` locates its anchor.
* `trusted_keys/keys.json` binds each anchor to what produced it:
  `{ key_id, algorithm, scope, status, origin, pubkey_file }`. `scope` lists
  the schema ids the key may sign (`"*"` = any). `status` is one of
  `"active"`, `"retired"`, `"revoked"`:
  * `"active"`: trusted for single-file verification, chain tips, and
    historical chain links.
  * `"retired"`: rotated out; rejected for single-file verification and
    chain tips, accepted only for non-tip historical links in
    `TrustStore::verify_chain` under an `"active"` tip.
  * `"revoked"`: compromised; rejected everywhere, including historical
    chain links.
  `origin` records the ceremony (who/what generated it, for what purpose)
  and MUST be non-blank. `TrustStore::load` cross-checks filename equals manifest equals derived key_id on
  every load, and `verify_sealed` requires known plus `active` plus in-scope plus
  valid signature. An anchor with no manifest entry (or a seal with no
  anchor) is rejected: every key has a recorded producer.
* `TrustStore::load` filesystem rules: entries MUST be regular files
  (symlinks and subdirectories rejected before any `read_to_string`);
  required set MUST equal `{"keys.json"} ∪ {pubkey_files}` (orphan anchors
  rejected); `algorithm` MUST be `"ed25519"`; `key_id` MUST be 16 lowercase
  hex chars; `pubkey_file` MUST equal `"<key_id>.pub.hex"`; `scope` MUST be
  a non-empty list of clean identifiers; pubkey file content (after trimming
  leading/trailing ASCII whitespace) MUST decode from hex to 32 bytes,
  parse as a non-weak Ed25519 key, and re-derive the manifest id.
* Rotation: mark the outgoing key `"retired"` in `keys.json`, add the new
  `"active"` key, and cut the next version with
  `seal_next(&old, new_schema, &new_sk, &old_vk, ...)` (recording the
  outgoing `key_id` in unsigned `metadata.replaces_key_id`). Historical
  seals stay untouched so `TrustStore::verify_chain` keeps verifying
  history under the `Active` tip. Never re-seal an existing version in
  place.
* Threshold (`2-of-3`): store `seals: Vec<Seal>` (draft uses single `seal`;
  extend to multi-sig without changing canonical bytes).
* Compromise: mark the compromised key `"revoked"` (a retired key still
  verifies historical chain links, so a compromised key MUST be revoked to
  fail everywhere), bump `version` (or re-anchor from clean code), re-seal
  with a new `"active"` key, and record the revoked `key_id` in unsigned
  `metadata.replaces_key_id` (with a `note` explaining the incident). Do
  not reuse `metadata.supersedes` for key rotation: `supersedes` names the
  prior schema `version`, and structural compatibility is verified by `diff`,
  not by trusting metadata.
* Domain separation: v1 has no protocol prefix in the signed envelope.
  Ed25519 keys used with schema-seal MUST NOT be reused for any other
  signing protocol (cross-protocol replay risk, per C2SP guidance).

## 9. Security considerations

Threat model (see `SECURITY.md` for reporting):

* Tampering, unsigned drift, scope misuse: mitigated in-protocol via strict
  Ed25519 envelope signing, canonical-byte comparison, duplicate-key
  rejection, and `TrustStore` scope checks. Callers MUST NOT rely on
  `metadata.supersedes` or `metadata.replaces_key_id` for security
  decisions (unsigned advisory data).
* Rollback and freeze: partially mitigated. A single seal carries no
  predecessor hash or repository expiry, so a valid `v7` still verifies
  after `v10` ships. Callers MUST enforce `verify_pinned` /
  `verify_matches` against pinned expectations.
* Timestamp backdating and long-term proof: `seal_next` enforces monotonic
  `sealed_at` as a skew guard, but `sealed_at` is self-asserted. Proof of
  existence prior to a UTC instant requires external RFC 3161 notarization
  or a witnessed transparency log.
* Key compromise and cross-protocol replay: lifecycle follows
  active / retired / revoked states. The `0.5.x` series uses a single key without role
  separation or thresholds and no PAE-style prefix. Private keys MUST stay
  out of repos, keys MUST NOT be reused across protocols, compromised keys
  MUST be marked `revoked`, and semantic changes (for example
  `unit: "cents" -> "dollars"`) MUST ship under a new schema `id`.

## 10. Conformance test vectors

The following worked vector is normative. A conforming implementation
MUST reproduce every byte, digest, and signature below. The signing key is
the deterministic 32-byte seed `0707…07` (32 bytes of `0x07`); the pubkey,
`key_id`, and signature follow from it.

Schema (logical):

```json
{"id": "demo", "version": "1", "order_significant": true,
 "columns": [{"name": "a", "logical_type": "utf8", "nullable": false}]}
```

Canonical bytes (`schema-seal-canonical-v1`, exact UTF-8, no whitespace):

```
{"id":"demo","version":"1","order_significant":true,"columns":[{"name":"a","logical_type":"utf8","nullable":false}]}
```

`fingerprint_hex` (SHA-256 of the bytes above):

```
0cc42a58245c36c314b59687d4db6375115817bd721fbad14bd703a6982075b7
```

Keys:

```
seed_hex    = 0707070707070707070707070707070707070707070707070707070707070707
pubkey_hex  = ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
key_id      = fe812c12f3ab4ce6
sealed_at   = 2026-01-01T00:00:00Z
```

Canonical envelope bytes (exact UTF-8 input to Ed25519):

```
{"schema":{"id":"demo","version":"1","order_significant":true,"columns":[{"name":"a","logical_type":"utf8","nullable":false}]},"sealed_at":"2026-01-01T00:00:00Z","key_id":"fe812c12f3ab4ce6"}
```

Signature (RFC 4648 §4 padded Base64, 88 chars, 64 octets):

```
jjMSEu9PkE/wwsSopVTRXFahkQWuIv/J/BKHAcOg3cpQL2fn7ukz1H2gytiEnwMpcnNpcMZK3plceFye3fLFAg==
```

Additional required coverage: canonical-byte stability including astral
Unicode map ordering (`U+E000` vs `U+1F600`) and control escapes,
duplicate-key rejection, small-order Ed25519 key rejection at load,
depth-16 acceptance vs depth-17 rejection, invalid `sealed_at` shapes,
`Retired` vs `Revoked` chain verification, and stale-bundle
`PinnedMismatch`.

## 11. Non-goals (Non-Normative)

* No keyless/Fulcio/Rekor (use the `sigstore` crate for that workflow).
* No auto-derivation from the Rust AST: callers write `spec()` by hand from
  the same consts the writer uses.
* No in-place migration engine: verify the lock, then migrate data offline.
