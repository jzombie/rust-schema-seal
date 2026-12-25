# schema-seal

[![Made with Rust](https://img.shields.io/badge/Made%20with-Rust-black?&logo=Rust)](https://www.rust-lang.org/) [![docs.rs](https://img.shields.io/docsrs/schema-seal)](https://docs.rs/schema-seal) [![miri](https://img.shields.io/github/actions/workflow/status/jzombie/rust-schema-seal/miri.yml?branch=main&label=miri)](https://github.com/jzombie/rust-schema-seal/actions/workflows/miri.yml) [![Coverage Status](https://coveralls.io/repos/github/jzombie/rust-schema-seal/badge.svg?branch=main)](https://coveralls.io/github/jzombie/rust-schema-seal?branch=main)

Schemas that cannot silently change. Lock them in code, commit the file,
break the build on drift.

A pure-Rust library for versioning and enforcing tabular data schemas.
Every API named in this README is shown in a runnable code block below
(the Rust blocks are doctests: `cargo test --doc` runs them, and the
Arrow blocks run under `--features arrow` / `--features arrow-array`).

Pure Rust, cross-platform (Win/Linux/macOS, x86_64/aarch64). See
[SPEC.md](SPEC.md) for the wire specification.

**Contents**

- [Installation](#installation)
- [A spec in code: every column kind](#a-spec-in-code-every-column-kind)
- [Evolution: diff and require_backward_compatible](#evolution-diff-and-require_backward_compatible)
- [Keyless drift locking (no keys, no signatures)](#keyless-drift-locking-no-keys-no-signatures)
  - [Where dumping runs: downstream code, not the CLI binary](#where-dumping-runs-downstream-code-not-the-cli-binary)
- [Signing and trust stores (optional)](#signing-and-trust-stores-optional)
  - [Sealing with a raw key: seal, verify, pin, persist](#sealing-with-a-raw-key-seal-verify-pin-persist)
  - [Trust store: anchor, scope, and status enforcement](#trust-store-anchor-scope-and-status-enforcement)
- [Runtime validation](#runtime-validation)
  - [JSON and Rust structs](#json-and-rust-structs)
  - [Arrow schemas (arrow feature)](#arrow-schemas-arrow-feature)
  - [Arrow batches (arrow-array feature)](#arrow-batches-arrow-array-feature)
  - [Parquet round trip (arrow-array feature)](#parquet-round-trip-arrow-array-feature)
- [Schema rendering](#schema-rendering)
  - [SVG rendering](#svg-rendering)
  - [Markdown rendering](#markdown-rendering)
- [CLI](#cli)
- [Additional Examples](#additional-examples)
- [Security and audit status](#security-and-audit-status)
- [License](#license)

## Installation

```toml
[dependencies]
schema-seal = "0.5"
# Optional Arrow schema conversion and validation (`arrow` feature):
# schema-seal = { version = "0.5", features = ["arrow"] }
# Optional Arrow batch construction and validation (`arrow-array` feature,
# implies `arrow`):
# schema-seal = { version = "0.5", features = ["arrow-array"] }
```

Sealing needs no extra key crate: key types are re-exported as
`schema_seal::SigningKey` / `schema_seal::VerifyingKey`, as the sealing
example below shows. `cargo add schema-seal` gives the default build;
the `arrow` and `arrow-array` features are used in the Arrow sections
below.

## A spec in code: every column kind

The core contract is a `TableSchema` of `ColumnSpec`s, each with a
`LogicalType`. All column kinds in one spec:

```rust
# fn main() {
use schema_seal::{ColumnSpec, LogicalType, TableSchema};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![
        // Plain scalars.
        ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker."),
        ColumnSpec::new("shares", LogicalType::Int64, true, "Share count.")
            .with_attr("unit", "shares"),
        // Domain scalars: bare and parameterized custom types.
        ColumnSpec::new(
            "cik",
            LogicalType::custom_with_params("cik", [("digits", "10")]),
            true,
            "Zero-padded CIK.",
        ),
        ColumnSpec::new("cusip", LogicalType::custom("cusip"), true, "CUSIP."),
        // Optional description: no description at all.
        ColumnSpec::new_without_description("note", LogicalType::Utf8, true),
        // Nested table: one embedded record per row.
        ColumnSpec::new(
            "address",
            LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("street", LogicalType::Utf8, false, "Street."),
                    ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                ],
            },
            true,
            "Mailing address.",
        ),
        // Homogeneous list.
        ColumnSpec::new(
            "tags",
            LogicalType::List {
                element: Box::new(LogicalType::Utf8),
            },
            true,
            "Tags.",
        ),
        // Homogeneous map: arbitrary string keys, one shared value type.
        // `nullable: true` makes the values optional (`null` allowed);
        // omit it (or `false`) for required values.
        ColumnSpec::new(
            "languages",
            LogicalType::Map {
                value: Box::new(LogicalType::UInt64),
                nullable: true,
            },
            true,
            "Minutes by language.",
        ),
    ],
};
assert!(spec.columns[4].description.is_none());

// Canonical bytes and the SHA-256 fingerprint are pure functions of the
// spec: re-deriving them from the same code always gives the same bits.
// (Keyless lockfiles check exactly these bytes; see below.)
assert_eq!(spec.canonical_bytes(), spec.clone().canonical_bytes());
assert_eq!(spec.fingerprint_hex(), spec.clone().fingerprint_hex());
assert_eq!(spec.fingerprint_hex().len(), 64);
# }
```

## Evolution: `diff` and `require_backward_compatible`

Compatibility is the `BACKWARD_TRANSITIVE` rule: a new reader must read
every older row. `diff` returns `NoChange`, `Minor`, or `Major`;
`require_backward_compatible` turns that into a gate. Representative
verdicts are asserted in code below, including the sharp edges
(backward-only relaxation, widening as `Major`, rename as
remove-plus-add); the exhaustive case matrix lives in the test suite:

```rust
# fn main() {
// BACKWARD_TRANSITIVE: a new reader must read every older row.
use schema_seal::{
    diff, require_backward_compatible, ColumnSpec, Compatibility, LogicalType,
    TableSchema,
};

fn bumped(spec: &TableSchema) -> TableSchema {
    let mut next = spec.clone();
    next.version = "2".into();
    next
}

let v1 = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![
        ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker."),
        ColumnSpec::new("shares", LogicalType::Int32, true, "Shares."),
    ],
};

// NoChange: identical contract, ignoring the version number.
assert_eq!(diff(&v1, &bumped(&v1)), Compatibility::NoChange);

// Minor: appended nullable column at the end (ordered spec).
let mut minor = bumped(&v1);
minor
    .columns
    .push(ColumnSpec::new("note", LogicalType::Utf8, true, "Note."));
assert_eq!(diff(&v1, &minor), Compatibility::Minor);
require_backward_compatible(&v1, &minor).expect("minor passes");
assert!(Compatibility::Minor.is_backward_compatible());
assert!(!Compatibility::Minor.is_breaking());

// Minor: top-level nullable relaxation `false -> true` is
// backward-only (new readers accept old rows; old readers may not
// accept new rows).
let mut relaxed = bumped(&v1);
relaxed.columns[0].nullable = true;
assert_eq!(diff(&v1, &relaxed), Compatibility::Minor);

// Major (representative cases): removal, rename, and type change,
// even lossless widening.
let mut removed = bumped(&v1);
removed.columns.pop();
assert!(matches!(diff(&v1, &removed), Compatibility::Major { .. }));

let mut renamed = bumped(&v1);
renamed.columns[0].name = "symbol".into();
match diff(&v1, &renamed) {
    Compatibility::Major { breaking } => {
        assert!(breaking.iter().any(|m| m.contains("removed column `ticker`")));
        assert!(breaking.iter().any(|m| m.contains("added column `symbol`")));
    }
    other => panic!("rename must be Major, got {other:?}"),
}

let mut widened = bumped(&v1);
widened.columns[1].logical_type = LogicalType::Int64;
match diff(&v1, &widened) {
    Compatibility::Major { breaking } => {
        assert!(breaking.iter().any(|m| m.contains("type changed")));
    }
    other => panic!("widening must be Major, got {other:?}"),
}

// Major: a difference inside a nested table (rename here).
let nested_v1 = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new(
        "address",
        LogicalType::Table {
            fields: vec![
                ColumnSpec::new("street", LogicalType::Utf8, false, "Street."),
                ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
            ],
        },
        true,
        "Address.",
    )],
};
let mut nested_renamed = bumped(&nested_v1);
if let LogicalType::Table { fields } = &mut nested_renamed.columns[0].logical_type {
    fields[0].name = "road".into();
}
assert!(matches!(
    diff(&nested_v1, &nested_renamed),
    Compatibility::Major { .. }
));

// The gate rejects a Major case with its breaking reasons.
let reasons = require_backward_compatible(&v1, &removed).unwrap_err();
assert!(!reasons.is_empty());
assert!(Compatibility::Major { breaking: reasons }.is_breaking());
# }
```

How to version a dataset, using the verdicts shown above: `NoChange`
means seal nothing (re-seal only for key rotation, via `seal_next` at a
bumped version in the sealing example); `Minor` means bump `version`
and cut the next seal with `seal_next`; `Major` means do not bump;
start a new `id` with `seal` instead of bumping it in place.
Upgrade consumers before producers: new readers read old rows, but old
readers may not read new rows (the nullable-relaxation case), so a
`Minor` step can still need reader-side adaptation.

## Keyless drift locking (no keys, no signatures)

Code is the source of truth and `schemas/<id>.v<version>.schema.json` (or the rolling `schemas/<id>.schema.json`) is the
lock. Dump specs to lockfiles, check a compiled spec against lockfile
JSON at startup, and gate every test run:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::testing::{
    assert_chain_compatible, assert_lockfiles_match, assert_specs_committed,
};
use schema_seal::{
    ColumnSpec, LogicalType, SealError, TableSchema, dump_specs_to_dir, lockfile_path,
};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new("id", LogicalType::Utf8, false, "Row id.")],
};
let mut v2 = spec.clone();
v2.version = "2".into();
v2.columns.push(ColumnSpec::new("note", LogicalType::Utf8, true, "Optional."));

let dir = std::env::temp_dir().join(format!(
    "schema-seal-readme-keyless-{}",
    std::process::id()
));
let _ = std::fs::remove_dir_all(&dir);
dump_specs_to_dir(&[spec.clone(), v2.clone()], &dir, false).expect("dump");

// Startup check: compiled spec vs committed lockfile JSON.
let lock_text = std::fs::read_to_string(lockfile_path(&dir, &spec))?;
spec.verify_lockfile_json(&lock_text)?;
assert!(matches!(
    v2.verify_lockfile_json(&lock_text),
    Err(SealError::LockfileDrift { .. })
));
assert!(matches!(
    spec.verify_lockfile_json("{not json"),
    Err(SealError::InvalidSchema(_))
));

// Per-run gates: bytes match, chain steps stay backward-compatible, and
// lockfiles are committed. The committed check takes a repo root and the
// lockfile subdir (for example `Path::new(".")` and `"schemas"`); here
// the temp dir is not a git worktree, so it skips cleanly by design.
assert_lockfiles_match(&[spec.clone(), v2.clone()], &dir, false);
assert_chain_compatible(&dir);
assert_specs_committed(&[spec.clone()], &dir, ".", false);

let _ = std::fs::remove_dir_all(&dir);
# Ok(())
# }
```

### Where dumping runs: downstream code, not the CLI binary

A `TableSchema` is a Rust value in *your* crate's code. The
`schema-seal` CLI binary cannot compile or evaluate another
project's Rust; it operates only on serialized files already on disk
(sealing, verifying, diffing, fingerprinting). So specs are
materialized by downstream code calling `schema_seal::dump_specs_to_dir`
(crate root, not the `testing` module): the unconditional writer
for any entrypoint that intends to write — an `xtask`, an example,
or a generator binary. The `testing` helpers stay read-only gates
over the dumped files; pair the generator with
`assert_lockfiles_match` as the per-run drift gate:

```rust,ignore
// In the downstream crate's xtask / example / generator binary:
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = Path::new("schemas");
    schema_seal::dump_specs_to_dir(&[my_spec()], dir, false)?;
    Ok(())
}

#[test]
fn schema_matches_committed() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    schema_seal::testing::assert_lockfiles_match(&[my_spec()], &dir, false);
}
```

Regenerate after a spec change by re-running the generator
entrypoint, then commit the dumped file(s). The mechanisms are
distinct: crate-root `dump_specs_to_dir` writes unsigned keyless
spec JSON from in-memory downstream values; crate-root
`mint_lock` cuts signed `.sealed.json` lockfiles from a generator
entrypoint (see below);
the `schema-seal` CLI binary seals and verifies already-serialized
files on disk. No environment variables are involved in any of
them — writing happens exactly when a generator entrypoint runs.

**Rolling dumps.** Pass `rolling: true` to the dump and to both
gates. That keeps one stable file, `schemas/<id>.schema.json`,
instead of one file per version. A version bump then edits that
file in place. Old versioned files are deleted on dump. The gates
fail if one is left behind. Paths come from
`schema_seal::spec_lockfile_path`.

> [!WARNING]
> Do not pair rolling with `assert_chain_compatible`. That gate
> diffs versioned files, so it belongs to accumulate mode. If you
> call it on a rolling directory, the test run fails: the gate
> panics on a rolling file and names it in the message. It does not
> skip rolling files and pass. In rolling mode, drop it. Use the
> two gates above and review the git diff.

## Signing and trust stores (optional)

### Sealing with a raw key: seal, verify, pin, persist

`SealedFile::seal` signs the canonical envelope; `verify` checks it
against a verifying key. The same block shows pinned verification, a
JSON round trip, and tamper detection:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::*;

let sk = SigningKey::from_bytes(&[7u8; 32]);
let vk: VerifyingKey = sk.verifying_key();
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

let sealed = SealedFile::seal(
    schema.clone(),
    &sk,
    SchemaMetadata::default(),
    "2026-01-01T00:00:00Z",
)?;
sealed.verify(&vk)?;

// Borrow or consume the authenticated schema after verification.
assert_eq!(sealed.verify_schema(&vk)?.id, "tenk_raw");
assert_eq!(
    sealed.clone().verify_into_schema(&vk)?.canonical_bytes(),
    schema.canonical_bytes()
);

// Pin version + fingerprint.
let fp = schema.fingerprint_hex();
assert_eq!(verify_pinned(&sealed, &vk, "1", &fp)?.id, "tenk_raw");

// Persist and reload: pretty JSON out, parsed sealed file back in.
let restored = SealedFile::from_json(&sealed.to_json_pretty())?;
restored.verify(&vk)?;

// Mutating the payload after sealing breaks verification.
let mut tampered = sealed.clone();
tampered.unverified_schema_mut().columns[0].description =
    Some("Forged.".into());
assert!(tampered.verify(&vk).is_err());

# Ok(())
# }
```

New versions go through `seal_next` only. It requires the same `id`, a
bumped canonical `version`, a strictly newer `sealed_at`, a valid new
schema, and a non-`Major` diff (a breaking change is rejected, as
shown below):

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
// `sealed_at` must be strictly newer than the previous seal's.
use schema_seal::*;

let sk = SigningKey::from_bytes(&[7u8; 32]);
let vk = sk.verifying_key();
let schema = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker.")],
};
let sealed_v1 = SealedFile::seal(
    schema.clone(),
    &sk,
    SchemaMetadata::default(),
    "2026-01-01T00:00:00Z",
)?;

let mut v2 = schema.clone();
v2.version = "2".into();
v2.columns.push(ColumnSpec::new("note", LogicalType::Utf8, true, "Note."));
let sealed_v2 = SealedFile::seal_next(
    &sealed_v1,
    v2.clone(),
    &sk,
    &vk,
    SchemaMetadata::default(),
    "2026-02-01T00:00:00Z",
)?;
sealed_v2.verify(&vk)?;

// Whole-chain verification under one raw key.
verify_chain(&[sealed_v1.clone(), sealed_v2], &vk)?;

// Breaking change (removed column): no override flag exists.
let mut breaking = v2.clone();
breaking.columns.clear();
assert!(matches!(
    SealedFile::seal_next(
        &sealed_v1,
        breaking,
        &sk,
        &vk,
        SchemaMetadata::default(),
        "2026-02-01T00:00:00Z"
    ),
    Err(SealError::BreakingChange(_))
));

# Ok(())
# }
```

Signed lockfiles split the same way: crate-root `mint_lock` cuts
or re-cuts a sealed file from a generator entrypoint, and
`testing::check_lock` verifies it against the code-derived spec
with only a `VerifyingKey` on normal runs. `mint_lock` is the
rolling writer: it re-cuts the same file in place, after checking
the old seal. To keep every version on disk, write each new seal
to its own path with `seal_next` instead:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::mint_lock;
use schema_seal::testing::check_lock;
use schema_seal::{ColumnSpec, LogicalType, SigningKey, TableSchema};

let sk = SigningKey::from_bytes(&[7u8; 32]);
let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new("id", LogicalType::Utf8, false, "Row id.")],
};
let dir = std::env::temp_dir().join(format!(
    "schema-seal-readme-checklock-{}",
    std::process::id()
));
let path = dir.join("demo.sealed.json");

let minted = mint_lock(&path, &spec, &sk, "2026-01-01T00:00:00Z")?;
minted.verify(&sk.verifying_key())?;
check_lock(&path, &spec, &sk.verifying_key())?;

// Re-cut in place after a compatible spec bump: `mint_lock` seals the
// next version over the existing file.
let mut v2 = spec.clone();
v2.version = "2".into();
v2.columns.push(ColumnSpec::new("note", LogicalType::Utf8, true, "Note."));
let reminted = mint_lock(&path, &v2, &sk, "2026-02-01T00:00:00Z")?;
reminted.verify(&sk.verifying_key())?;
check_lock(&path, &v2, &sk.verifying_key())?;

let mut drifted = spec.clone();
drifted.columns.clear();
assert!(check_lock(&path, &drifted, &sk.verifying_key()).is_err());

let _ = std::fs::remove_dir_all(&dir);
# Ok(())
# }
```

### Trust store: anchor, scope, and status enforcement

`TrustStore::load` reads a `trusted_keys/` directory (`keys.json` plus
one `<key_id>.pub.hex` per key) and cross-checks filename, manifest,
and derived key id. Verification then enforces anchor, scope, and
key status in code; a revoked anchor is rejected below:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::*;
use std::path::PathBuf;

let sk = SigningKey::from_bytes(&[7u8; 32]);
let vk = sk.verifying_key();
let key_id = key_id_for(&vk);

let root = std::env::temp_dir().join(format!(
    "schema-seal-readme-trust-{}",
    std::process::id()
));
let store_dir: PathBuf = root.join("trusted_keys");
std::fs::create_dir_all(&store_dir)?;
let pub_hex: String = vk
    .as_bytes()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
assert_eq!(key_id_for(&verifying_key_from_hex(&pub_hex)?), key_id);
std::fs::write(store_dir.join(format!("{key_id}.pub.hex")), &pub_hex)?;
let manifest = |status: &str| {
    serde_json::json!({"keys": [{
        "key_id": key_id,
        "algorithm": "ed25519",
        "scope": ["demo"],
        "status": status,
        "origin": "readme example",
        "pubkey_file": format!("{key_id}.pub.hex"),
    }]})
    .to_string()
};
std::fs::write(store_dir.join("keys.json"), manifest("active"))?;

let store = TrustStore::load(&store_dir)?;
let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker.")],
};
let sealed = SealedFile::seal(
    spec.clone(),
    &sk,
    SchemaMetadata::default(),
    "2026-01-01T00:00:00Z",
)?;

// Anchor + scope + signature, in borrow and consume forms.
store.verify_sealed(&sealed)?;
assert_eq!(store.verify_schema(&sealed)?.id, "demo");
assert_eq!(
    store.verify_schema_matches(&sealed, &spec)?.canonical_bytes(),
    spec.canonical_bytes()
);
assert_eq!(
    store.verify_matches(sealed.clone(), &spec)?.canonical_bytes(),
    spec.canonical_bytes()
);
assert_eq!(store.verify_into_schema(sealed.clone())?.id, "demo");

// Pinned through the store.
let fp = spec.fingerprint_hex();
store.verify_sealed_pinned(&sealed, "1", &fp)?;
// Testing helper: same match against the code-derived spec, one call.
assert_eq!(
    schema_seal::testing::check_lock_with_store(&store, sealed.clone(), &spec)?
        .canonical_bytes(),
    spec.canonical_bytes()
);

// Chain through the store (each link under its own anchor).
let mut v2 = spec.clone();
v2.version = "2".into();
v2.columns.push(ColumnSpec::new("note", LogicalType::Utf8, true, "Note."));
let sealed_v2 = SealedFile::seal_next(
    &sealed,
    v2,
    &sk,
    &vk,
    SchemaMetadata::default(),
    "2026-02-01T00:00:00Z",
)?;
assert_eq!(
    store.verify_chain(&[sealed.clone(), sealed_v2])?.version,
    "2"
);

// Status: a revoked anchor is rejected everywhere.
std::fs::write(store_dir.join("keys.json"), manifest("revoked"))?;
let revoked_store = TrustStore::load(&store_dir)?;
assert!(matches!(
    revoked_store.verify_sealed(&sealed),
    Err(SealError::RevokedKey(_))
));

let _ = std::fs::remove_dir_all(&root);
# Ok(())
# }
```

## Runtime validation

Every runtime target validates through one compiled `Validator` and the
`Validate<T>` trait: compile once with `Validator::strict` (closed-world,
for writers) or `Validator::open` (readers tolerate extra columns and
missing nullable ones), and the spec fingerprint is cached at construction
instead of recomputed per call. JSON values and Rust structs are always
available; Arrow schemas, record batches, and Parquet read-backs validate
through the same `Validator` under the `arrow`, `arrow-array`, and
`parquet` features.

### JSON and Rust structs

The unified `Validator` checks a `serde_json::Value` against the
code-derived spec: non-nullable columns must be present and non-null,
JSON types must match each `LogicalType` (including range-checked
scalars), nested `Table` values recurse, `List` elements and `Map`
values are each checked (map keys are data, so strict mode allows
arbitrary keys inside a map). Compile once with `Validator::strict`
(writers: unknown keys fail) or `Validator::open` (readers: unknown
keys and missing nullable fields tolerated); construction validates
the spec and caches its fingerprint, so per-row validation pays no
SHA-256. JSON validation is
structural wire checking: decimals, temporals, and binaries travel as
strings/numbers and are not format-checked:

```rust
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::{ColumnSpec, LogicalType, TableSchema, Validate, Validator};

let spec = TableSchema {
    id: "orders".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![
        ColumnSpec::new("id", LogicalType::Utf8, false, "Id."),
        ColumnSpec::new("qty", LogicalType::Int64, false, "Quantity."),
        ColumnSpec::new("note", LogicalType::Utf8, true, "Note."),
        ColumnSpec::new(
            "cik",
            LogicalType::custom_with_params("cik", [("digits", "10")]),
            false,
            "CIK.",
        ),
        ColumnSpec::new(
            "address",
            LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("street", LogicalType::Utf8, false, "Street."),
                    ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                ],
            },
            true,
            "Address.",
        ),
        ColumnSpec::new(
            "tags",
            LogicalType::List {
                element: Box::new(LogicalType::Utf8),
            },
            true,
            "Tags.",
        ),
        // Homogeneous map: arbitrary string keys, one shared value
        // type. `nullable: true` allows `null` values (keys are
        // data, so they are always required and never rejected as
        // undeclared, even in strict mode).
        ColumnSpec::new(
            "languages",
            LogicalType::Map {
                value: Box::new(LogicalType::UInt64),
                nullable: true,
            },
            true,
            "Minutes by language.",
        ),
    ],
};

let valid: serde_json::Value = serde_json::json!({
    "id": "a1",
    "qty": 3,
    "cik": "0000320193",
    "address": {"street": "Main St"},
    "tags": ["x", "y"],
    "languages": {"Rust": 120, "Go": null}
});
let strict = Validator::strict(&spec)?;
let open = Validator::open(&spec)?;
assert_eq!(strict.fingerprint_hex(), spec.fingerprint_hex());
strict.validate(&valid)?;
open.validate(&valid)?;

// Open mode (readers) tolerates unknown keys; strict mode (writers) fails.
let with_extra = serde_json::json!({
    "id": "a1", "qty": 3, "cik": "0000320193", "sneaky": 1
});
open.validate(&with_extra)?;
assert!(strict.validate(&with_extra).is_err());
// A mistyped value fails in either mode.
assert!(open
    .validate(&serde_json::json!({"id": "a1", "qty": "three", "cik": "0000320193"}))
    .is_err());

// Struct conformance: strict validation of a serialized sample.
#[derive(serde::Serialize)]
struct Address {
    street: String,
    zip: Option<String>,
}
#[derive(serde::Serialize)]
struct Order {
    id: String,
    qty: i64,
    note: Option<String>,
    cik: String,
    address: Option<Address>,
    tags: Vec<String>,
    languages: std::collections::BTreeMap<String, Option<u64>>,
}
let row = Order {
    id: "a1".into(),
    qty: 3,
    note: None,
    cik: "0000320193".into(),
    address: Some(Address {
        street: "Main St".into(),
        zip: None,
    }),
    tags: vec!["x".into()],
    languages: [("Rust".into(), Some(120)), ("Go".into(), None)].into(),
};
strict.validate_struct(&row)?;
// The testing helper wraps the same strict check with panics.
schema_seal::testing::assert_struct_conforms(&spec, &row);
# Ok(())
# }
```

### Arrow schemas (`arrow` feature)

With `--features arrow`, the spec derives an Arrow schema and any
assembled schema can be validated against the spec. `to_arrow_schema`
is the plain conversion; `to_sealed_arrow_schema` additionally stamps
the seal into schema metadata and attaches column descriptions as field
metadata. `Validator` enforces the same contract for Arrow schemas
through `Validate`: names, types (under the validator's custom
mapper), nullability, order (when `order_significant`), and the seal
stamp per its `StampPolicy`; an unsealed schema is rejected below,
while open mode tolerates extra columns from a newer writer:

```rust
# #[cfg(not(feature = "arrow"))]
# fn main() {}
# #[cfg(feature = "arrow")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use schema_seal::arrow_schema::{DataType, Field, Schema as ArrowSchema};
use schema_seal::{
    to_arrow_field, to_arrow_field_with_custom, to_arrow_schema,
    to_arrow_schema_with_custom, to_arrow_type, to_arrow_type_with_custom,
    to_sealed_arrow_schema, to_sealed_arrow_schema_with_custom,
    ColumnSpec, LogicalType, StampPolicy, TableSchema, Validate, Validator,
    FIELD_METADATA_DESCRIPTION,
    META_SCHEMA_SEAL_FINGERPRINT, META_SCHEMA_SEAL_ID,
    META_SCHEMA_SEAL_VERSION,
};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: None,
    order_significant: true,
    columns: vec![
        ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker."),
        ColumnSpec::new("cik", LogicalType::custom("cik"), true, "CIK."),
        ColumnSpec::new("shares", LogicalType::Int64, true, "Shares."),
        ColumnSpec::new(
            "address",
            LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("street", LogicalType::Utf8, false, "Street."),
                    ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                ],
            },
            true,
            "Address.",
        ),
        ColumnSpec::new(
            "tags",
            LogicalType::List {
                element: Box::new(LogicalType::Utf8),
            },
            true,
            "Tags.",
        ),
    ],
};

// Type and field converters, default and custom-mapped.
assert_eq!(to_arrow_type(&LogicalType::Utf8)?, DataType::Utf8);
assert_eq!(to_arrow_type(&LogicalType::custom("cik"))?, DataType::Utf8);
let cik_large = |name: &str, _params: &std::collections::BTreeMap<String, String>| {
    match name {
        "cik" => Some(DataType::LargeUtf8),
        _ => None,
    }
};
assert_eq!(
    to_arrow_type_with_custom(&LogicalType::custom("cik"), cik_large)?,
    DataType::LargeUtf8
);
let ticker_field = to_arrow_field(&spec.columns[0])?;
assert_eq!(ticker_field.name(), "ticker");
assert!(!ticker_field.is_nullable());
assert_eq!(
    to_arrow_field_with_custom(&spec.columns[1], cik_large)?.data_type(),
    &DataType::LargeUtf8
);

// Plain schema: no stamp. Custom-mapped schema: mapped field type.
let plain = to_arrow_schema(&spec)?;
assert!(plain.metadata().get(META_SCHEMA_SEAL_ID).is_none());
let plain_custom = to_arrow_schema_with_custom(&spec, cik_large)?;
assert_eq!(plain_custom.field(1).data_type(), &DataType::LargeUtf8);

// Sealed schema: stamp plus per-field descriptions.
let sealed = to_sealed_arrow_schema(&spec)?;
assert_eq!(
    sealed.metadata().get(META_SCHEMA_SEAL_ID).map(String::as_str),
    Some("demo")
);
assert_eq!(
    sealed.metadata().get(META_SCHEMA_SEAL_VERSION).map(String::as_str),
    Some("1")
);
assert_eq!(
    sealed
        .metadata()
        .get(META_SCHEMA_SEAL_FINGERPRINT)
        .map(String::as_str),
    Some(spec.fingerprint_hex().as_str())
);
assert_eq!(
    sealed
        .field(0)
        .metadata()
        .get(FIELD_METADATA_DESCRIPTION)
        .map(String::as_str),
    Some("Ticker.")
);
let sealed_custom = to_sealed_arrow_schema_with_custom(&spec, cik_large)?;
assert_eq!(sealed_custom.field(1).data_type(), &DataType::LargeUtf8);

// Validation through the unified Validator (fingerprint cached at
// construction; the same validator checks JSON values too).
let validator = Validator::strict(&spec)?;
assert_eq!(validator.fingerprint_hex(), spec.fingerprint_hex());
validator.validate(&sealed)?;
// The mapper-carrying validator accepts the custom-mapped schema.
Validator::strict(&spec)?
    .with_custom_mapper(cik_large)
    .validate(&sealed_custom)?;

let cloned_fields = |schema: &ArrowSchema| {
    schema
        .fields()
        .iter()
        .map(|f| (**f).clone())
        .collect::<Vec<Field>>()
};
// Unsealed (unstamped) schema: required stamp rejects it...
let bare = ArrowSchema::new(cloned_fields(&sealed));
let err = validator.validate(&bare).unwrap_err();
assert!(err.to_string().contains("schema_seal.id"), "{err}");
// ...while StampPolicy::Optional tolerates external unstamped schemas.
Validator::strict(&spec)?
    .with_stamp(StampPolicy::Optional)
    .validate(&bare)?;
// Open mode tolerates a column added by a newer writer.
let mut extra_fields = cloned_fields(&sealed);
extra_fields.push(Field::new("future", DataType::Utf8, true));
Validator::open(&spec)?.validate(&ArrowSchema::new_with_metadata(
    extra_fields,
    sealed.metadata().clone(),
))?;

// Unordered spec: any permutation matches by name.
let mut unordered_spec = spec.clone();
unordered_spec.order_significant = false;
let unordered_sealed = to_sealed_arrow_schema(&unordered_spec)?;
let mut permuted = cloned_fields(&unordered_sealed);
permuted.reverse();
let permuted_schema =
    ArrowSchema::new_with_metadata(permuted, unordered_sealed.metadata().clone());
Validator::strict(&unordered_spec)?.validate(&permuted_schema)?;

# Ok(())
# }
```

### Arrow batches (`arrow-array` feature)

With `--features arrow-array`, `Validator::build_record_batch`
assembles named arrays into a `RecordBatch` only after validating both
the supplied Arrow schema and every array (names, exact types under
the validator's mapper, and recursive null checks; swapped same-type
columns are rejected below). `Validate<RecordBatch>` applies the same
contract to a batch built elsewhere. For unordered specs, arrays bind
in Arrow-schema field order, so a valid permutation never transposes
same-type columns:

```rust
# #[cfg(not(feature = "arrow-array"))]
# fn main() {}
# #[cfg(feature = "arrow-array")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use arrow_array::{ArrayRef, BooleanArray, StringArray};
use schema_seal::{
    to_sealed_arrow_schema, ColumnSpec, LogicalType, TableSchema, Validate,
    Validator,
};
use std::sync::Arc;

fn make_spec(order_significant: bool) -> TableSchema {
    TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant,
        columns: vec![
            ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker."),
            ColumnSpec::new("cik", LogicalType::Utf8, true, "CIK."),
            ColumnSpec::new("adequate", LogicalType::Boolean, false, "Adequate."),
        ],
    }
}
fn utf8(values: Vec<Option<&str>>) -> ArrayRef {
    Arc::new(StringArray::from(values)) as ArrayRef
}
fn cols() -> Vec<(&'static str, ArrayRef)> {
    vec![
        ("ticker", utf8(vec![Some("AAPL")])),
        ("cik", utf8(vec![Some("0000320193")])),
        (
            "adequate",
            Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
        ),
    ]
}

let spec = make_spec(true);
let sealed = Arc::new(to_sealed_arrow_schema(&spec)?);
// One compiled validator (fingerprint cached) builds and checks batches.
let validator = Validator::strict(&spec)?;
let batch = validator.build_record_batch(Arc::clone(&sealed), cols())?;
assert_eq!(batch.num_rows(), 1);
validator.validate(&batch)?;

// Swapped same-type columns fail on names before assembly.
let mut swapped = cols();
swapped.swap(0, 1);
let err = validator
    .build_record_batch(Arc::clone(&sealed), swapped)
    .unwrap_err();
assert!(err.to_string().contains("column 0 expected `ticker`, got `cik`"), "{err}");

// Unordered spec with a permuted (valid) Arrow schema: values bind to
// the field at each position, by name: ticker/cik are not transposed.
let unordered = make_spec(false);
let unordered_sealed = Arc::new(to_sealed_arrow_schema(&unordered)?);
let mut fields: Vec<_> = unordered_sealed
    .fields()
    .iter()
    .map(|f| (**f).clone())
    .collect();
fields.swap(0, 1);
let permuted = Arc::new(schema_seal::arrow_schema::Schema::new_with_metadata(
    fields,
    unordered_sealed.metadata().clone(),
));
let unordered_validator = Validator::strict(&unordered)?;
let batch = unordered_validator.build_record_batch(permuted, cols())?;
let schema = batch.schema();
let cik_idx = schema.index_of("cik")?;
let ticker_idx = schema.index_of("ticker")?;
let cik = batch
    .column(cik_idx)
    .as_any()
    .downcast_ref::<StringArray>()
    .expect("cik is Utf8");
let ticker = batch
    .column(ticker_idx)
    .as_any()
    .downcast_ref::<StringArray>()
    .expect("ticker is Utf8");
assert_eq!(cik.value(0), "0000320193");
assert_eq!(ticker.value(0), "AAPL");
unordered_validator.validate(&batch)?;
# Ok(())
# }
```

### Parquet round trip (`arrow-array` feature)

Write a validated batch with `ArrowWriter`, read it back, and validate
the read schema and rows before trusting them. The stamp travels in
Parquet footer key-value metadata (from `spec.seal_metadata()`),
because the reader drops top-level Arrow schema metadata, so
read-back validation pairs the target with the footer via `Stamped`.
With schema-seal's `parquet` feature, `seal_writer_properties(&spec)`
builds the writer properties and the footer metadata implements
`MetadataMap` directly. This needs the `parquet` crate
(`parquet = "60"`) alongside the `arrow-array` feature:

```rust
# #[cfg(not(feature = "arrow-array"))]
# fn main() {}
# #[cfg(feature = "arrow-array")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use arrow_array::{ArrayRef, Int64Array, RecordBatchReader, StringArray, StructArray};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ArrowWriter;
use schema_seal::arrow_schema::{DataType, Field, Fields};
use schema_seal::{
    to_sealed_arrow_schema, ColumnSpec, LogicalType, Stamped,
    TableSchema, Validate, Validator,
};
use std::sync::Arc;

let spec = TableSchema {
    id: "holdings".into(),
    version: "1".into(),
    description: Some("Holdings with an embedded address table (Parquet demo).".into()),
    order_significant: true,
    columns: vec![
        ColumnSpec::new("ticker_symbol", LogicalType::Utf8, false, "Directory ticker."),
        ColumnSpec::new("cik", LogicalType::Utf8, true, "Zero-padded CIK."),
        ColumnSpec::new("shares", LogicalType::Int64, true, "Share count."),
        ColumnSpec::new(
            "address",
            LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("street", LogicalType::Utf8, true, "Street."),
                    ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                ],
            },
            true,
            "Mailing address.",
        ),
    ],
};

// Validate the sealed schema, build the batch, then write it.
let validator = Validator::strict(&spec)?;
let sealed = to_sealed_arrow_schema(&spec)?;
validator.validate(&sealed)?;
let batch = validator.build_record_batch(
    Arc::new(sealed),
    vec![
        (
            "ticker_symbol",
            Arc::new(StringArray::from(vec!["AAPL", "MSFT"])) as ArrayRef,
        ),
        (
            "cik",
            Arc::new(StringArray::from(vec![Some("0000320193"), None])) as ArrayRef,
        ),
        (
            "shares",
            Arc::new(Int64Array::from(vec![Some(100), Some(200)])) as ArrayRef,
        ),
        (
            "address",
            Arc::new(StructArray::new(
                Fields::from(vec![
                    Field::new("street", DataType::Utf8, true),
                    Field::new("zip", DataType::Utf8, true),
                ]),
                vec![
                    Arc::new(StringArray::from(vec!["Main St", "Broadway"])) as ArrayRef,
                    Arc::new(StringArray::from(vec![Some("12345"), None])) as ArrayRef,
                ],
                None,
            )) as ArrayRef,
        ),
    ],
)?;

let path = std::env::temp_dir().join(format!(
    "schema-seal-readme-parquet-{}.parquet",
    std::process::id()
));
// Stamp the footer KV metadata, so the seal survives writers that do
// not embed an Arrow schema (and readers that drop its metadata).
let kv: Vec<parquet::file::metadata::KeyValue> = spec
    .seal_metadata()
    .into_iter()
    .map(|(k, v)| parquet::file::metadata::KeyValue::new(k.to_owned(), v))
    .collect();
let props = parquet::file::properties::WriterProperties::builder()
    .set_key_value_metadata(Some(kv))
    .build();
let file = std::fs::File::create(&path)?;
let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(props))?;
writer.write(&batch)?;
writer.close()?;

// Read back and validate against the spec before trusting any rows.
// The reader drops top-level Arrow metadata, so plain validation
// fails on the missing stamp; Stamped pairs the target with the
// footer KV metadata that carries it.
let file = std::fs::File::open(&path)?;
let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
let footer = builder.metadata().clone();
let reader = builder.build()?;
let read_schema = reader.schema();
assert!(validator.validate(read_schema.as_ref()).is_err());
let footer_kv: Vec<(String, String)> = footer
    .file_metadata()
    .key_value_metadata()
    .map(|kvs| {
        kvs.iter()
            .filter_map(|kv| kv.value.clone().map(|v| (kv.key.clone(), v)))
            .collect()
    })
    .unwrap_or_default();
validator.validate(&Stamped {
    inner: read_schema.as_ref(),
    metadata: footer_kv.as_slice(),
})?;
let read: Vec<_> = reader.collect::<Result<_, _>>()?;
validator.validate(&Stamped {
    inner: &read[0],
    metadata: footer_kv.as_slice(),
})?;
assert_eq!(read.iter().map(|b| b.num_rows()).sum::<usize>(), 2);
let tickers = read[0]
    .column(0)
    .as_any()
    .downcast_ref::<StringArray>()
    .expect("ticker_symbol is Utf8");
assert_eq!(tickers.value(0), "AAPL");
assert_eq!(tickers.value(1), "MSFT");

let _ = std::fs::remove_file(&path);
# Ok(())
# }
```

## Schema rendering

Docs-only output (never fingerprinted or sealed): each renderer is
a free function and a `Render` trait object in the `RENDERERS`
registry. One demo spec runs through both renderers below.

### SVG rendering

`schema_to_svg` (or `Svg`) draws the spec as a diagram: nested
tables become embedded sub-diagrams:

```rust
# fn main() {
use schema_seal::renderers::{Render, Svg};
use schema_seal::{schema_to_svg, ColumnSpec, LogicalType, TableSchema};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: Some("Demo.".into()),
    order_significant: true,
    columns: vec![
        ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker."),
        ColumnSpec::new("shares", LogicalType::Int64, true, "Shares."),
        ColumnSpec::new(
            "address",
            LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("street", LogicalType::Utf8, true, "Street."),
                    ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                ],
            },
            true,
            "Address.",
        ),
        ColumnSpec::new(
            "languages",
            LogicalType::Map {
                value: Box::new(LogicalType::UInt64),
                nullable: true,
            },
            true,
            "Minutes by language.",
        ),
    ],
};

let svg = schema_to_svg(&spec);
assert!(svg.starts_with("<svg"), "{svg}");
assert!(svg.contains("ticker"), "{svg}");
assert_eq!(Svg.render(&spec), svg);
assert_eq!(Svg.name(), "svg");
assert_eq!(Svg.extension(), "svg");
# }
```
![demo schema: ticker and shares columns, an embedded address table, and a languages map](assets/rendering-demo.svg)

### Markdown rendering

`schema_to_markdown` (or `Markdown`) flattens the spec to a
Markdown table with one row per node (nested columns get dot-paths):

```rust
# fn main() {
use schema_seal::renderers::{Markdown, Render, RENDERERS};
use schema_seal::{schema_to_markdown, ColumnSpec, LogicalType, TableSchema};

let spec = TableSchema {
    id: "demo".into(),
    version: "1".into(),
    description: Some("Demo.".into()),
    order_significant: true,
    columns: vec![
        ColumnSpec::new("ticker", LogicalType::Utf8, false, "Ticker."),
        ColumnSpec::new("shares", LogicalType::Int64, true, "Shares."),
        ColumnSpec::new(
            "address",
            LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("street", LogicalType::Utf8, true, "Street."),
                    ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                ],
            },
            true,
            "Address.",
        ),
        ColumnSpec::new(
            "languages",
            LogicalType::Map {
                value: Box::new(LogicalType::UInt64),
                nullable: true,
            },
            true,
            "Minutes by language.",
        ),
    ],
};

let markdown = schema_to_markdown(&spec);
assert!(markdown.contains("| Path | Type"), "{markdown}");
assert!(markdown.contains("ticker"), "{markdown}");
assert_eq!(Markdown.render(&spec), markdown);
assert_eq!(Markdown.name(), "markdown");
assert_eq!(Markdown.extension(), "md");
assert_eq!(RENDERERS.len(), 2);
for renderer in RENDERERS {
    assert!(!renderer.render(&spec).is_empty());
}
# }
```

Rendered output for the spec above:

Demo.

| Path | Type | Nullability | Description |
| --- | --- | --- | --- |
| `ticker` | `utf8` | required | Ticker. |
| `shares` | `int64` | nullable | Shares. |
| `address` | `table(street: utf8, zip: utf8)` | nullable | Address. |
| `address`.`street` | `utf8` | nullable | Street. |
| `address`.`zip` | `utf8` | nullable | ZIP. |
| `languages` | `map(utf8, uint64?)` | nullable | Minutes by language. |

## CLI

The same operations as shell commands:

```text
cargo install schema-seal --features cli
schema-seal keygen --secret-out sk.hex --pub-out vk.hex
schema-seal seal --schema schema.json --key sk.hex --sealed-at 2026-01-01T00:00:00Z --out v1.sealed.json
schema-seal seal-next --old v1.sealed.json --schema v2.json --key sk.hex --sealed-at 2026-02-01T00:00:00Z --out v2.sealed.json
schema-seal verify --sealed v1.sealed.json --trust-dir trusted_keys
schema-seal verify-chain --chain v1.sealed.json,v2.sealed.json --trust-dir trusted_keys
schema-seal diff --old v1.json --new v2.json
schema-seal fingerprint --schema v2.json
```

## Additional Examples

Full runnable programs, each duplicating one section above at program
scale:

| Example | Run |
| --- | --- |
| `examples/seal_chain.rs` | `cargo run --example seal_chain` |
| `examples/tenk_raw.rs` | `cargo run --example tenk_raw` |
| `examples/parquet_roundtrip.rs` | `cargo run --example parquet_roundtrip --features arrow` |
| `examples/sharp_edges.rs` | `cargo run --example sharp_edges` |
| `examples/schema_to_svg.rs` | `cargo run --example schema_to_svg` |

## Security and audit status

Guarantees demonstrated above: tamper-evident seals (changing the
payload after sealing breaks `verify`), deterministic
`canonical_bytes`/`fingerprint_hex`, backward-compatible evolution
only (`seal_next` rejects `Major`), and trust-anchor plus scope and
status enforcement in `TrustStore`. The crate does not provide keyless
signing, external timestamping, or migration. No independent external
audit has been completed. Report vulnerabilities privately per
[SECURITY.md](SECURITY.md).

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE),
at your option.
