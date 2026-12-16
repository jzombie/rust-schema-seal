# schema-seal

[![Made with Rust](https://img.shields.io/badge/Made%20with-Rust-black?&logo=Rust)](https://www.rust-lang.org/) [![Coverage Status](https://coveralls.io/repos/github/jzombie/rust-schema-seal/badge.svg?branch=main)](https://coveralls.io/github/jzombie/rust-schema-seal?branch=main)

Schemas that cannot silently change. Lock them in code, commit the file,
break the build on drift.

A pure-Rust library for versioning and enforcing tabular data
schemas (`TableSchema`). An optional Ed25519 seal layer adds authorship
proof for repos that need it.

Pure Rust, cross-platform (Win/Linux/macOS, x86_64/aarch64). See
[SPEC.md](SPEC.md) for the wire specification.

## Installation

```toml
[dependencies]
schema-seal = "0.3"
# Optional Arrow converter (`to_arrow_schema`); core stays arrow-free by default.
# schema-seal = { version = "0.3", features = ["arrow"] }
```

Sealing needs no extra key crate: key types are re-exported as
`schema_seal::SigningKey` / `schema_seal::VerifyingKey` (same underlying
types, so no version-drift). Verification-only
callers (`TrustStore::verify_matches` against `trusted_keys/*.pub.hex`) need
only `schema-seal`.

MSRV 1.88 (pinned by `arrow-schema`/`parquet` v60 in dev-dependencies and
the optional `arrow` feature). `cargo add schema-seal` for the default
build; `--features arrow` enables the shared `LogicalType -> arrow-schema`
converter used by `examples/parquet_roundtrip.rs`.

## What it covers

Parquet/Arrow tables, CSV headers, config shapes, enum sets (via `Custom`
logical types). The core is backend-agnostic: `TableSchema { id, version,
description?, order_significant, columns }` with backend-agnostic
`LogicalType`s (plus user-defined `Custom` types). Field and schema
`description`s are optional (`None` omits the key, keeping v1 bytes
identical when unset).

## How sealing works (optional authorship layer)

Only for repos that must prove who approved a schema to someone who does
not trust their transport or history. Drift-only repos skip to the keyless
section below and never touch keys.

1. **Describe** the schema in code (same consts the writer uses).
2. **Lock + seal** it: canonical JSON → SHA-256 fingerprint → Ed25519
   signature over the envelope `{ schema, sealed_at, key_id }`, committed
   as `*.sealed.json` next to `trusted_keys/<key_id>.pub.hex`.
3. **Enforce** everywhere: tests, CI, and binaries reload the seal,
   verify it through the trust store, and compare re-derived canonical
   bytes. Drift fails the run.

![tenk_raw schema: four flat Utf8 columns, only ticker_symbol and accession_number required](assets/tenk-raw.svg)

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::*;
// SigningKey is re-exported: no `ed25519-dalek` dependency needed to seal.

// Self-contained: fixed demo key, no fixture files or extra crates needed.
// Production: load key bytes from HSM or env, never commit them.
let sk = SigningKey::from_bytes(&[7u8; 32]);
let vk = sk.verifying_key();

let schema = TableSchema {
    id: "tenk_raw".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![
        ColumnSpec::new("ticker_symbol", LogicalType::Utf8, false, "Directory ticker."),
        ColumnSpec::new("cik", LogicalType::Utf8, true, "Zero-padded CIK."),
        ColumnSpec::new("accession_number", LogicalType::Utf8, false, "Canonical accession."),
        ColumnSpec::new("raw_text", LogicalType::Utf8, false, "Filing text."),
    ],
};

let sealed = SealedFile::seal(schema.clone(), &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z")?;
sealed.verify(&vk)?;

// Pin the expected version + fingerprint; a stale-but-valid seal fails here.
let fp = schema.fingerprint_hex();
let verified = verify_pinned(&sealed, &vk, "1", &fp)?;
assert_eq!(verified.canonical_bytes(), schema.canonical_bytes());

// Evolve: clone, bump version, strictly newer timestamp, append nullable col.
let mut v2 = verified.clone();
v2.version = "2".into();
v2.columns.push(ColumnSpec::new("extra_note", LogicalType::Utf8, true, "Appended."));
let sealed_v2 = SealedFile::seal_next(&sealed, v2, &sk, &vk, SchemaMetadata::default(), "2026-02-01T00:00:00Z")?;
sealed_v2.verify(&vk)?;
# Ok(())
# }
```

New versions are cut with `seal_next` (rejects breaking changes).
Full chain: `cargo run --example seal_chain` (`examples/seal_chain.rs`).

No custom binary needed downstream. Install the CLI once and operate on
schema files or stdin:

```text
cargo install schema-seal --features cli
schema-seal keygen --secret-out sk.hex --pub-out vk.hex
schema-seal seal --schema schema.json --key sk.hex --sealed-at 2026-01-01T00:00:00Z --out v1.sealed.json
schema-seal seal-next --old v1.sealed.json --schema v2.json --key sk.hex --sealed-at 2026-02-01T00:00:00Z --out v2.sealed.json
schema-seal verify --sealed v1.sealed.json --trust-dir trusted_keys
schema-seal verify-chain --chain v1.sealed.json,v2.sealed.json --trust-dir trusted_keys
schema-seal diff --old v1.json --new v2.json
```

## Keyless drift locking (no keys, no signatures)

Code is the source of truth, `schemas/<id>.v<version>.json` is the lock.
No keys, no trust store, no signatures.

1. **Describe** the schema in code (same consts the writer uses).
2. **Dump** after editing: `SCHEMA_SEAL_DUMP=1 cargo test` writes
   `schemas/*.json` via `schema_seal::testing::dump_specs_to_dir`.
   Review the git diff and commit.
3. **Gate** every run: `assert_lockfiles_match` fails on any code versus
   file byte difference, `assert_chain_compatible` rejects breaking steps
   between versions, `assert_specs_committed` fails on uncommitted lockfiles.
   Keyless repos have no signatures, so the commit is the approval: it
   requires every lockfile to have a git commit and the lockfile
   directory to be clean, so dumped-but-uncommitted files or dirty
   lockfile edits cannot pass. Where there is no commit to bind to
   (tarballs, `cargo package` output, `.git`-less containers) it skips.

```rust
# fn main() {
use schema_seal::{ColumnSpec, LogicalType, TableSchema};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new("id", LogicalType::Utf8, false, "Row id.")],
};

let dir = std::env::temp_dir().join(format!("schema-seal-readme-{}", std::process::id()));
schema_seal::testing::dump_specs_to_dir(&[spec.clone()], &dir).expect("dump");
schema_seal::testing::assert_lockfiles_match(&[spec.clone()], &dir);
schema_seal::testing::assert_chain_compatible(&dir);

// Fingerprint pin: SHA-256 of the canonical bytes, no key involved.
assert_eq!(spec.fingerprint_hex().len(), 64);

// Compat gate: append-only nullable v2 passes, removal fails.
let mut v2 = spec.clone();
v2.version = "2".into();
v2.columns.push(ColumnSpec::new("note", LogicalType::Utf8, true, "Optional."));
schema_seal::require_backward_compatible(&spec, &v2).expect("minor passes");
let mut broken = spec.clone();
broken.version = "2".into();
broken.columns.clear();
assert!(schema_seal::require_backward_compatible(&spec, &broken).is_err());
let _ = std::fs::remove_dir_all(&dir);
# }
```

Rust repos can also mint and check locks inside `cargo test` with
`schema_seal::testing::check_lock`: normal test run verifies the lockfile
and canonical bytes, `SCHEMA_SEAL_MINT=1 cargo test` cuts `seal` or
`seal_next` in place.
Spec builder: `cargo run --example tenk_raw -- --dump <path>`, lock check:
`cargo run --example tenk_raw -- --check <path>`.
Parquet read/write through a sealed spec (Arrow schema derived from the
verified `TableSchema` via `to_arrow_schema`, never duplicated):
`cargo run --example parquet_roundtrip --features arrow`.

Rendering and inspection: `schema_to_markdown` and `schema_to_svg`
(`renderers::Render`, `renderers::Markdown`, `renderers::Svg`, `RENDERERS`)
produce docs-only output from a verified schema. See
`examples/schema_to_svg.rs` and the `docs.rs` entries for `renderers`.

## Runtime value validation

Schemas gate evolution (`diff` / `require_backward_compatible`);
`schema_seal::validate` gates data. It checks a `serde_json::Value`
against the code-derived `TableSchema`: every non-nullable column present,
JSON types matching `LogicalType`, nested `Table`s recursed, `List`
elements each checked (null elements rejected). Schemas with duplicate
column names at any level are rejected before any value is checked.

Two modes share one walker (`ValidationMode`):

- Open (`validate_json_against_schema`): readers ignore unknown keys, so
  old binaries keep parsing newer artifacts.
- Strict (`validate_json_against_schema_strict`): writers and
  struct-conformance tests reject undeclared keys, so adding a struct
  field without updating the schema fails immediately. Depth is capped at
  `MAX_NESTING_DEPTH`, matching the seal-time bound.

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::{ColumnSpec, LogicalType, TableSchema};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new("id", LogicalType::Utf8, false, "Row id.")],
};

let body = serde_json::json!({"id": "a"});
schema_seal::validate::validate_json_against_schema(&spec, &body)?;
schema_seal::validate::validate_json_against_schema_strict(&spec, &body)?;

// Readers tolerate the new key; writers fail on it.
let drifted = serde_json::json!({"id": "a", "sneaky": 1});
schema_seal::validate::validate_json_against_schema(&spec, &drifted)?;
assert!(schema_seal::validate::validate_json_against_schema_strict(&spec, &drifted).is_err());

// Struct-conformance tests get the strict check in one call (the spec
// itself is validated first, so unsealable schemas fail here too).
#[derive(serde::Serialize)]
struct Row { id: String }
schema_seal::testing::assert_struct_conforms(&spec, &Row { id: "a".into() });
# Ok(())
# }
```

The explicit-mode entry points (`validate_json_against_schema_with_mode`,
`validate_column_with_mode`, `validate_logical_type_with_mode`) take a
`ValidationMode` directly; the `validate_column*` / `validate_logical_type*`
pairs cover single columns and nested values.

## Backward-compatibility enforcement

A new reader must always read every older version in the chain
(`BACKWARD_TRANSITIVE`):

1. **API**: `seal_next` is the only evolution path. It verifies the old
   seal, requires the same `id`, a bumped `version`, and a strictly newer
   `sealed_at` (`StaleTimestamp` on backdates), diffs old vs new,
   and returns `Err(BreakingChange)` on anything a new reader reading old
   rows could not handle. There is no override flag.
2. **Tests / CI**: `require_backward_compatible(&old, &new)` gates bumps;
   committed v1→v10 fixture chains prove every step
   verifies and every old column survives intact, in order.
   Backdated `seal_next` fails, and a stale-but-valid seal fails
   pinned verification with `PinnedMismatch`.
3. **Runtime**: binaries verify the seal and fingerprint-match the
   re-derived spec before writing anything. A drifted schema fails the
   run instead of silently shipping renamed columns. Pin the expected
   code-derived spec (`TrustStore::verify_matches` /
   `TrustStore::verify_schema_matches`) or version plus fingerprint
   (`verify_pinned` / `TrustStore::verify_sealed_pinned`).
   Accept only the pinned bundle as the latest.

`NoChange`, `Minor`, `Major` are the `Compatibility` enum verdicts returned
by `diff()`. `Minor` never means "small": it is the verdict
`Compatibility::Minor`: backward-compatible, accepted by `seal_next` as the
next `version`. Every `Minor` step still mints a new seal (prose/`attrs`
live inside canonical bytes), says nothing about forward compatibility,
and can still be semantically breaking (see `unit` below).

### How to version a dataset

1. Edit the code consts (the same consts the writer uses).
2. Run `diff(&old, &new)`:
   * `NoChange` → nothing to seal (unless rotating keys via `seal_next`
     at a bumped version).
   * `Minor` → bump `version` (`1` → `2`, canonical `^[1-9][0-9]*$`),
     cut the next seal with `seal_next(&old_sealed, new, &sk, &vk, metadata,
     sealed_at)`, commit the new `*.sealed.json`.
   * `Major { breaking }` → do not bump: start a new `id` (e.g.
     `tenk_raw_v2`) with `seal()`, commit it alongside the old lineage.
3. Verifiers pin the latest (version plus fingerprint via `verify_pinned` /
   `TrustStore::verify_sealed_pinned`, code-derived spec via
   `TrustStore::verify_matches` / `TrustStore::verify_schema_matches`)
   and CI fails on canonical-byte drift without a matching seal.

What `seal_next` enforces (code rejects otherwise, no override flag) and
what operators uphold (guidance the crate cannot enforce at seal time):

* Enforced: same `id`, strictly bumped canonical `version`, strictly newer
  `sealed_at`, new schema validates, `diff` is not `Major`. Chain checks
  (`verify_chain`) additionally enforce same-`id`, increasing
  versions/timestamps, no `Major` step.
* `Minor` (top-level only; nested `Table` changes are always `Major`):
  nullable column added (at end when `order_significant`, anywhere when
  unordered), column reorder when both sides have `order_significant: false`,
  `nullable` relaxed `false→true`, and `description`/`attrs`-only edits.
* `Major` (rejected; create a new `id` like `tenk_raw_v2` instead):
  removed column, `logical_type` change, `nullable` tightened `true→false`,
  non-nullable add, mid-list insert or reorder when `order_significant`,
  `order_significant` flag change, `id` change, nested `Table` edits, or
  structural/depth defects.
* Guidance: upgrade consumers before producers (new readers read old rows;
  old readers may not read new rows); give strict columnar readers a
  schema-adaptation layer on `false→true`; ship semantic breaks
  (`unit: "cents" → "dollars"`) as a new `id` even when `diff` reports
  `Minor`, because `diff` verifies structure, not meaning.

### Sharp edges

`Minor` promises one thing: a new reader can still read every old row.
It does not mean old readers can read new rows, widened types decode
themselves, renamed columns stay linked, or prose edits are inert.
Runnable demonstrations live in `examples/sharp_edges.rs`
(`cargo run --example sharp_edges`):

* Top-level `nullable: false → true` is backward-only, not forward.
* Every `logical_type` change is `Major`, even lossless widening.
* Columns match by name; a rename is remove plus add (`Major`).
* Top-level `description`/`attrs`-only edits are `Minor` (nested is
  `Major`), including `unit: "cents" → "dollars"`. Ship semantic breaks
  as a new `id`.

## Examples and documentation map

| Example | Shows |
| --- | --- |
| `examples/seal_chain.rs` | Start a chain: `seal` v1 then `seal_next` v2 |
| `examples/tenk_raw.rs` | Spec builder (`--dump`) and lock check (`--check`) |
| `examples/parquet_roundtrip.rs` | Sealed Parquet write/read via `to_arrow_schema` (`--features arrow`) |
| `examples/sharp_edges.rs` | Runnable `diff()` rule demonstrations |
| `examples/schema_to_svg.rs` | Regenerating `assets/*.svg` (freshness-checked) |

Custom scalars (`LogicalType::custom`, `custom_with_params`) and nested
`Table` columns are specified in `examples/schema_to_svg.rs`
(`holdings_custom_spec`, `filings_spec`), with nested-`Table`
Arrow/Parquet round-tripping in `examples/parquet_roundtrip.rs`
(`--features arrow`).

![filings schema: nested Table column with embedded sub-table fields](assets/nested-tables.svg)

The rendered shapes are the SVG assets
(`assets/holdings-custom.svg`, `assets/nested-tables.svg`,
`assets/holdings-parquet.svg`).

## Security and audit status

Schema-seal guarantees: tamper-evident schemas (strict Ed25519 over the
canonical envelope), deterministic canonical bytes, backward-compatible
evolution only, and trust-anchor plus scope enforcement in `TrustStore`.
It does not provide keyless signing, external timestamping, migration, or
semantic validation. No independent external audit has been completed;
internal controls are the cryptographic audit test suite, NIST hash
vectors, and the pinned v1 fingerprint. Report vulnerabilities privately
per [SECURITY.md](SECURITY.md).

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE),
at your option.
