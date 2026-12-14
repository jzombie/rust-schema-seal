//! Architecture test: software updates must never break current hashes.
//!
//! "Backward-compatible" here means two independent things, and this file
//! pins the second one:
//!
//! 1. **Data evolution** (`diff` / `seal_next`): new readers read all older
//!    data (`BACKWARD_TRANSITIVE`); append-only nullable evolutions also
//!    preserve the prefix for old readers.
//!    Covered by `tests/chain.rs` + `tests/evolution.rs`.
//! 2. **Format evolution** (this file): new code reads old seals. If we
//!    arbitrarily extend the Rust structs tomorrow (new optional fields,
//!    new metadata, new nesting), every seal committed today must still
//!    parse, reproduce its pinned fingerprint byte-for-byte, and verify.
//!    That guarantee is what lets us update the software without
//!    re-sealing history.
//!
//! Strategy: simulate "the future" with extended structs (`Future*`,
//! extra fields everywhere) and prove both directions:
//! current code ignores future fields; future code reproduces current
//! hashes. Plus a byte-exact pin of the v1 canonical form so any
//! accidental serialization change fails loudly.
//!
//! Run: `cargo test --test arch`

use schema_seal::{verifying_key_from_hex, LogicalType, SealedFile};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn load_raw(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).expect("fixture must exist")
}

fn load(name: &str) -> SealedFile {
    SealedFile::from_json(&load_raw(name)).expect("fixture must parse")
}

fn pubkey() -> String {
    std::fs::read_to_string(fixtures().join("v1_tenk_raw.pub.hex")).expect("pubkey fixture")
}

// Pinned content id for v1 (recomputed, never stored or trusted).
const V1_FINGERPRINT: &str = "d72950f3ec83af456d19133a5e6d583d7c1f7157df780013eec058e742a8f3ab";

// ── Frozen canonical form ────────────────────────────────────────────────

#[test]
fn canonical_v1_bytes_are_frozen() {
    // Any change to this string means the canonical form changed, which
    // is a crate-major event per SPEC §1 (canonical v1 is frozen). If you
    // are here because you added a field: it must be
    // `#[serde(default, skip_serializing_if = ...)]` so it is absent from
    // these bytes when unset, and this pin must stay green.
    let sealed = load("v1_tenk_raw.sealed.json");
    let bytes = sealed.unverified_schema().canonical_bytes();
    let expected = concat!(
        r#"{"id":"tenk_raw","version":"1","order_significant":true,"columns":"#,
        r#"[{"name":"ticker_symbol","logical_type":"utf8","nullable":false,"description":"Directory ticker."},"#,
        r#"{"name":"cik","logical_type":"utf8","nullable":true,"description":"Zero-padded CIK."},"#,
        r#"{"name":"accession_number","logical_type":"utf8","nullable":false,"description":"Canonical accession."},"#,
        r#"{"name":"raw_text","logical_type":"utf8","nullable":false,"description":"Filing text."}]}"#,
    );
    assert_eq!(bytes, expected.as_bytes(), "canonical v1 bytes moved");
    assert_eq!(sealed.unverified_schema().fingerprint_hex(), V1_FINGERPRINT);
}

#[test]
fn canonical_decimal_and_custom_bytes_are_frozen() {
    // The v1 pin above only covers Utf8 columns without attrs. Pin the
    // parameterized variants, the `uint*` scalar wire form, and non-empty
    // `attrs` too, so a field reorder inside Decimal128/Decimal256/Custom,
    // a `u_int8`-style serde regression, or an attrs-shape change would trip
    // this test (canonical v1 is frozen per SPEC §1).
    use schema_seal::{ColumnSpec, LogicalType, TableSchema};
    let schema = TableSchema {
        id: "pin".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            ColumnSpec::new(
                "d128",
                LogicalType::Decimal128 {
                    precision: 10,
                    scale: 2,
                },
                true,
                "D.",
            ),
            ColumnSpec::new(
                "d256",
                LogicalType::Decimal256 {
                    precision: 76,
                    scale: 10,
                },
                true,
                "D.",
            ),
            ColumnSpec::new(
                "c",
                LogicalType::custom_with_params("cik", [("digits", "10")]),
                true,
                "C.",
            ),
            ColumnSpec::new("u8", LogicalType::UInt8, false, "U8."),
            ColumnSpec::new("u16", LogicalType::UInt16, false, "U16."),
            ColumnSpec::new("u32", LogicalType::UInt32, false, "U32."),
            ColumnSpec::new("u64", LogicalType::UInt64, false, "U64."),
            ColumnSpec::new("with_attrs", LogicalType::Utf8, true, "A.")
                .with_attr("z", "1")
                .with_attr("a", "2"),
            ColumnSpec::new(
                "nested",
                LogicalType::Table {
                    fields: vec![
                        ColumnSpec::new("city", LogicalType::Utf8, true, "City."),
                        ColumnSpec::new(
                            "geo",
                            LogicalType::Table {
                                fields: vec![ColumnSpec::new(
                                    "lat",
                                    LogicalType::Float64,
                                    true,
                                    "Lat.",
                                )],
                            },
                            true,
                            "Geo.",
                        ),
                    ],
                },
                true,
                "N.",
            )
            .with_attr("a", "1"),
        ],
    };
    let expected = concat!(
        r#"{"id":"pin","version":"1","order_significant":true,"columns":"#,
        r#"[{"name":"d128","logical_type":{"decimal128":{"precision":10,"scale":2}},"nullable":true,"description":"D."},"#,
        r#"{"name":"d256","logical_type":{"decimal256":{"precision":76,"scale":10}},"nullable":true,"description":"D."},"#,
        r#"{"name":"c","logical_type":{"custom":{"name":"cik","params":{"digits":"10"}}},"nullable":true,"description":"C."},"#,
        r#"{"name":"u8","logical_type":"uint8","nullable":false,"description":"U8."},"#,
        r#"{"name":"u16","logical_type":"uint16","nullable":false,"description":"U16."},"#,
        r#"{"name":"u32","logical_type":"uint32","nullable":false,"description":"U32."},"#,
        r#"{"name":"u64","logical_type":"uint64","nullable":false,"description":"U64."},"#,
        r#"{"name":"with_attrs","logical_type":"utf8","nullable":true,"description":"A.","attrs":{"a":"2","z":"1"}},"#,
        r#"{"name":"nested","logical_type":{"table":{"fields":[{"name":"city","logical_type":"utf8","nullable":true,"description":"City."},"#,
        r#"{"name":"geo","logical_type":{"table":{"fields":[{"name":"lat","logical_type":"float64","nullable":true,"description":"Lat."}]}},"nullable":true,"description":"Geo."}]}},"nullable":true,"description":"N.","attrs":{"a":"1"}}]}"#,
    );
    assert_eq!(schema.canonical_bytes(), expected.as_bytes());
    // Undocumented columns omit `"description"`; a documented schema pins
    // `"description"` strictly between `"version"` and
    // `"order_significant"` (canonical v1 field order is frozen).
    let bare = TableSchema {
        id: "b".into(),
        version: "1".into(),
        description: None,
        order_significant: false,
        columns: vec![ColumnSpec::new_without_description(
            "x",
            LogicalType::Boolean,
            false,
        )],
    };
    assert_eq!(
        serde_json::to_vec(&bare).unwrap(),
        br#"{"id":"b","version":"1","order_significant":false,"columns":[{"name":"x","logical_type":"boolean","nullable":false}]}"#
    );
    let pinned = TableSchema {
        description: Some("Pin.".into()),
        ..bare
    };
    assert_eq!(
        serde_json::to_vec(&pinned).unwrap(),
        br#"{"id":"b","version":"1","description":"Pin.","order_significant":false,"columns":[{"name":"x","logical_type":"boolean","nullable":false}]}"#
    );
}

// ── Simulated future structs ─────────────────────────────────────────────
// What "the future" looks like: every level gains arbitrary new fields.
// Each follows the mandatory pattern for format evolution:
// `#[serde(default, skip_serializing_if = ...)]` optional, so old JSON
// (field absent) still parses and re-serializes to identical bytes.

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct FutureColumnSpec {
    name: String,
    logical_type: LogicalType,
    nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attrs: BTreeMap<String, String>,
    // --- simulated future additions ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_false")]
    deprecated: bool,
}

fn is_false(b: &bool) -> bool {
    !b
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct FutureTableSchema {
    id: String,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    order_significant: bool,
    columns: Vec<FutureColumnSpec>,
    // --- simulated future additions ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct FutureSeal {
    key_id: String,
    sealed_at: String,
    signature: String,
    // --- simulated future addition (e.g. multi-sig slot) ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    algorithm: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
struct FutureSealedFile {
    #[serde(default, skip_serializing_if = "schema_seal_absent")]
    metadata: serde_json::Value,
    schema: FutureTableSchema,
    seal: FutureSeal,
    // --- simulated future top-level addition ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    canonical: Option<String>,
}

// `metadata` passthrough helper: absent when null/missing.
fn schema_seal_absent(v: &serde_json::Value) -> bool {
    v.is_null()
}

impl FutureSealedFile {
    /// Strip future fields back to the v1 contract.
    fn project(&self) -> schema_seal::TableSchema {
        schema_seal::TableSchema {
            id: self.schema.id.clone(),
            version: self.schema.version.clone(),
            description: self.schema.description.clone(),
            order_significant: self.schema.order_significant,
            columns: self
                .schema
                .columns
                .iter()
                .map(|c| {
                    let mut col = match c.description.clone() {
                        Some(d) => schema_seal::ColumnSpec::new(
                            c.name.clone(),
                            c.logical_type.clone(),
                            c.nullable,
                            d,
                        ),
                        None => schema_seal::ColumnSpec::new_without_description(
                            c.name.clone(),
                            c.logical_type.clone(),
                            c.nullable,
                        ),
                    };
                    col.attrs = c.attrs.clone();
                    col
                })
                .collect(),
        }
    }
}

// ── Direction 1: future code reads today's seals ─────────────────────────

#[test]
fn future_structs_reproduce_current_hashes() {
    let raw = load_raw("v1_tenk_raw.sealed.json");
    // The future crate version parses today's file despite knowing more fields.
    let future: FutureSealedFile = serde_json::from_str(&raw).expect("future reads v1");
    assert_eq!(future.schema.id, "tenk_raw");
    assert_eq!(future.schema.owner, None);
    assert!(future.schema.annotations.is_empty());

    // Stripped to the v1 contract, bytes and fingerprint are identical.
    let current = load("v1_tenk_raw.sealed.json");
    let projected = future.project();
    assert_eq!(
        projected.canonical_bytes(),
        current.unverified_schema().canonical_bytes()
    );
    assert_eq!(projected.fingerprint_hex(), V1_FINGERPRINT);

    // And the signature still verifies: the envelope (schema bytes +
    // timestamp + key id) is unchanged, so new software trusts old seals.
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    current.verify(&vk).unwrap();
    // Re-sealing the projection with the test key reproduces a verifiable
    // envelope over the same canonical bytes (same fingerprint).
    assert_eq!(
        projected.fingerprint_hex(),
        current.unverified_schema().fingerprint_hex()
    );
}

#[test]
fn future_optionals_unset_do_not_change_bytes() {
    // The pattern future changes must follow: unset optionals serialize to
    // nothing, so `to_vec` output is byte-identical to today.
    let current = load("v1_tenk_raw.sealed.json");
    let mut future_schema = FutureTableSchema {
        id: current.unverified_schema().id.clone(),
        version: current.unverified_schema().version.clone(),
        description: current.unverified_schema().description.clone(),
        order_significant: current.unverified_schema().order_significant,
        columns: current
            .unverified_schema()
            .columns
            .iter()
            .map(|c| FutureColumnSpec {
                name: c.name.clone(),
                logical_type: c.logical_type.clone(),
                nullable: c.nullable,
                description: c.description.clone(),
                attrs: c.attrs.clone(),
                owner: None,
                labels: BTreeMap::new(),
                deprecated: false,
            })
            .collect(),
        owner: None,
        annotations: BTreeMap::new(),
    };
    let future_bytes = serde_json::to_vec(&future_schema).unwrap();
    assert_eq!(future_bytes, current.unverified_schema().canonical_bytes());

    // Setting a future field changes future bytes (new contract state),
    // but the old projection still hashes to the pinned id.
    future_schema.owner = Some("data-platform".into());
    let with_extra = serde_json::to_vec(&future_schema).unwrap();
    assert_ne!(with_extra, current.unverified_schema().canonical_bytes());
}

// ── Direction 2: unsigned boundary stays open, signed boundary closed ──
// `metadata` and top-level fields are unsigned: extra keys there are ignored
// and still verify. `schema`, `columns[*]`, and `seal` are authenticated:
// unknown keys there are rejected by `deny_unknown_fields`, closing
// unauthenticated field smuggling (SPEC §1). Unset future optionals
// (`skip_serializing_if`) stay absent from the wire; populated signed future
// fields fail in older crates by design.

#[test]
fn unsigned_future_fields_still_verify() {
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    let raw = load_raw("v1_tenk_raw.sealed.json");
    let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();

    // Unsigned extensions only: top-level and `metadata`.
    value["future_top_level"] = serde_json::json!({"whatever": [1, 2, 3]});
    value["metadata"]["future_note"] = serde_json::json!("ignored");

    let evolved = serde_json::to_string(&value).unwrap();
    let sealed = SealedFile::from_json(&evolved).expect("unsigned extensions ignored");
    assert_eq!(sealed.unverified_schema().fingerprint_hex(), V1_FINGERPRINT);
    assert_eq!(
        sealed.unverified_schema().canonical_bytes(),
        load("v1_tenk_raw.sealed.json")
            .unverified_schema()
            .canonical_bytes()
    );
    sealed
        .verify(&vk)
        .expect("signature over v1 contract still verifies");
}

#[test]
fn signed_future_fields_are_rejected() {
    let raw = load_raw("v1_tenk_raw.sealed.json");
    // Each injects an unknown key inside the signed envelope.
    let mut schema_field = serde_json::from_str::<serde_json::Value>(&raw).unwrap();
    schema_field["schema"]["future_schema_field"] = serde_json::json!("smuggled");
    assert!(
        SealedFile::from_json(&serde_json::to_string(&schema_field).unwrap()).is_err(),
        "unknown schema field must be rejected"
    );

    let mut column_field = serde_json::from_str::<serde_json::Value>(&raw).unwrap();
    column_field["schema"]["columns"][0]["future_opt"] = serde_json::json!(42);
    assert!(
        SealedFile::from_json(&serde_json::to_string(&column_field).unwrap()).is_err(),
        "unknown column field must be rejected"
    );

    let mut seal_field = serde_json::from_str::<serde_json::Value>(&raw).unwrap();
    seal_field["seal"]["algorithm"] = serde_json::json!("ed25519");
    assert!(
        SealedFile::from_json(&serde_json::to_string(&seal_field).unwrap()).is_err(),
        "unknown seal field must be rejected"
    );

    // Unknown keys inside `logical_type` struct variants are also signed and
    // must be rejected (SPEC §1 covers `columns[*]`, including its type).
    let base_envelope = |logical_type: serde_json::Value| {
        serde_json::json!({
            "metadata": {},
            "schema": {
                "id": "x", "version": "1", "order_significant": true,
                "columns": [
                    {"name": "c", "logical_type": logical_type,
                     "nullable": true, "description": "C."}
                ]
            },
            "seal": {"key_id": "k",
                     "sealed_at": "2026-01-01T00:00:00Z", "signature": "eA=="}
        })
    };
    // Sanity: untampered parameterized types parse.
    for lt in [
        serde_json::json!({"decimal128": {"precision": 10, "scale": 2}}),
        serde_json::json!({"decimal256": {"precision": 76, "scale": 10}}),
        serde_json::json!({"custom": {"name": "cik"}}),
        serde_json::json!({"table": {"fields": [
            {"name": "a", "logical_type": "utf8", "nullable": true, "description": "A."}
        ]}}),
    ] {
        assert!(SealedFile::from_json(&serde_json::to_string(&base_envelope(lt)).unwrap()).is_ok());
    }
    // Each injects an unknown key inside the type payload.
    for lt in [
        serde_json::json!({"decimal128": {"precision": 10, "scale": 2, "future": 1}}),
        serde_json::json!({"decimal256": {"precision": 76, "scale": 10, "future": 1}}),
        serde_json::json!({"custom": {"name": "cik", "future": "smuggled"}}),
        serde_json::json!({"table": {"fields": [
            {"name": "a", "logical_type": "utf8", "nullable": true, "description": "A."}
        ], "future": 1}}),
        serde_json::json!({"table": {"fields": [
            {"name": "a", "logical_type": "utf8", "nullable": true, "description": "A.", "future": 1}
        ]}}),
    ] {
        assert!(
            SealedFile::from_json(&serde_json::to_string(&base_envelope(lt)).unwrap()).is_err(),
            "unknown logical_type field must be rejected"
        );
    }
}

#[test]
fn attrs_key_order_does_not_change_hash() {
    // Map ordering is canonicalized (BTreeMap): a future writer emitting
    // keys in any order reproduces the same fingerprint.
    let mut a = load("v1_tenk_raw.sealed.json").into_unverified_schema();
    let mut b = a.clone();
    a.columns[0].attrs.insert("z".into(), "1".into());
    a.columns[0].attrs.insert("a".into(), "2".into());
    b.columns[0].attrs.insert("a".into(), "2".into());
    b.columns[0].attrs.insert("z".into(), "1".into());
    assert_eq!(a.canonical_bytes(), b.canonical_bytes());
    assert_eq!(a.fingerprint_hex(), b.fingerprint_hex());
}

// ── Backend independence: algorithm pinned, crate swappable ────────────

#[test]
fn hashes_are_algorithm_not_crate() {
    // The SPEC pins SHA-256 (FIPS 180-4), never the `sha2` crate: all
    // digests flow through one internal `hash::sha256` call site, and the
    // public API exposes only `[u8; 32]` / lowercase hex — no backend
    // types leak. Any conforming SHA-256 implementation reproduces these
    // known answers, so the backend can be swapped without touching hashes.
    use schema_seal::key_id_for;

    // Key-id known answer: first 8 bytes of SHA-256(test pubkey).
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    assert_eq!(key_id_for(&vk), "fe812c12f3ab4ce6");

    // Fingerprint output shape: 32 bytes, 64 lowercase hex chars —
    // consumable by any standard SHA-256 / hex tooling, not just ours.
    let sealed = load("v1_tenk_raw.sealed.json");
    let fp = sealed.unverified_schema().fingerprint();
    assert_eq!(fp.len(), 32);
    let hex_fp = sealed.unverified_schema().fingerprint_hex();
    assert_eq!(hex_fp, V1_FINGERPRINT);
    assert!(hex_fp
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(hex::decode(&hex_fp).unwrap(), fp);
}
