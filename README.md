# schema-seal

[![Made with Rust](https://img.shields.io/badge/Made%20with-Rust-black?&logo=Rust)](https://www.rust-lang.org/) [![Coverage Status](https://coveralls.io/repos/github/jzombie/rust-schema-seal/badge.svg?branch=main)](https://coveralls.io/github/jzombie/rust-schema-seal?branch=main)

A pure-Rust library for signing, versioning, and enforcing tabular data
schemas (`TableSchema`). Define your schema in Rust code, seal it into a
git-committable JSON lockfile signed with Ed25519, and verify both the
signature and the canonical bytes in tests, CI, and production startup.
Evolution via `seal_next` enforces `BACKWARD_TRANSITIVE` compatibility
(a new reader reads every older version) and rejects breaking changes.

Pure Rust, cross-platform (Win/Linux/macOS, x86_64/aarch64). See
[SPEC.md](SPEC.md) for the wire specification.

## Installation

```toml
[dependencies]
schema-seal = "0.1"
# Optional Arrow converter (`to_arrow_schema`); core stays arrow-free by default.
# schema-seal = { version = "0.1", features = ["arrow"] }
```

MSRV 1.88 (pinned by `arrow-schema`/`parquet` v60 in dev-dependencies and
the optional `arrow` feature). `cargo add schema-seal` for the default
build; `--features arrow` enables the shared `LogicalType -> arrow-schema`
converter used by `examples/parquet_roundtrip.rs`.

## What it covers

Parquet/Arrow tables, CSV headers, config shapes, enum sets (via `Custom`
logical types). The core is backend-agnostic — `TableSchema { id, version,
description?, order_significant, columns }` with backend-agnostic
`LogicalType`s (plus user-defined `Custom` types). Field and schema
`description`s are optional (`None` omits the key, keeping v1 bytes
identical when unset).

## How it works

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
use ed25519_dalek::SigningKey;

// Self-contained: ephemeral key, no fixture files needed.
let sk = SigningKey::generate(&mut rand::rng());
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
# Ok(())
# }
```

New versions are cut with `seal_next` (rejects breaking changes).
Spec builder: `cargo run --example tenk_raw -- --dump <path>`, lock check:
`cargo run --example tenk_raw -- --check <path>`.
Parquet read/write through a sealed spec (Arrow schema derived from the
verified `TableSchema` via `to_arrow_schema`, never duplicated):
`cargo run --example parquet_roundtrip --features arrow`.

Rendering and inspection: `schema_to_markdown` and `schema_to_svg`
(`renderers::Render`, `renderers::Markdown`, `renderers::Svg`, `RENDERERS`)
produce docs-only output from a verified schema. See
`examples/schema_to_svg.rs` and the `docs.rs` entries for `renderers`.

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
by `diff()`. `Minor` never means "small" — it is the verdict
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
| `examples/tenk_raw.rs` | Spec builder (`--dump`) and lock check (`--check`) |
| `examples/parquet_roundtrip.rs` | Sealed Parquet write/read via `to_arrow_schema` (`--features arrow`) |
| `examples/sharp_edges.rs` | Runnable `diff()` rule demonstrations |
| `examples/schema_to_svg.rs` | Regenerating `assets/*.svg` (freshness-checked) |

Custom scalars (`LogicalType::custom`, `custom_with_params`) and nested
`Table` columns are specified in `examples/schema_to_svg.rs`
(`holdings_custom_spec`, `filings_spec`), with nested-`Table`
Arrow/Parquet round-tripping in `examples/parquet_roundtrip.rs`
(`--features arrow`); the rendered shapes are the SVG assets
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
