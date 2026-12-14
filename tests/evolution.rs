//! Fixture test: evolution is always backward compatible.
//! `seal_next` accepts appends, rejects everything breaking.
//! Run: `cargo test --test evolution`

use schema_seal::{ColumnSpec, LogicalType, SchemaMetadata, SealError, SealedFile, TableSchema};
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn load(name: &str) -> SealedFile {
    let s = std::fs::read_to_string(fixtures().join(name)).unwrap();
    SealedFile::from_json(&s).unwrap()
}

fn keys() -> (ed25519_dalek::SigningKey, ed25519_dalek::VerifyingKey) {
    // Same fixed test key as examples/gen_fixtures.rs.
    let sk_bytes =
        hex::decode("0707070707070707070707070707070707070707070707070707070707070707").unwrap();
    let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes.try_into().unwrap());
    let vk = sk.verifying_key();
    // Sanity: generator and test agree on the committed pubkey.
    let committed = std::fs::read_to_string(fixtures().join("v1_tenk_raw.pub.hex")).unwrap();
    assert_eq!(committed.trim(), hex::encode(vk.as_bytes()));
    (sk, vk)
}

#[test]
fn append_nullable_evolution_seals() {
    let (sk, vk) = keys();
    let v1 = load("v1_tenk_raw.sealed.json");
    let mut next = v1.unverified_schema().clone();
    next.version = "3".into();
    next.columns.push(ColumnSpec::new(
        "extra_note",
        LogicalType::Utf8,
        true,
        "Appended nullable.",
    ));
    let sealed = SealedFile::seal_next(
        &v1,
        next,
        &sk,
        &vk,
        SchemaMetadata::default(),
        "2026-11-01T00:00:00Z",
    )
    .unwrap();
    sealed.verify(&vk).unwrap();
}

#[test]
fn removal_is_rejected() {
    let (sk, vk) = keys();
    let v1 = load("v1_tenk_raw.sealed.json");
    let mut next = v1.unverified_schema().clone();
    next.version = "2".into();
    next.columns.pop();
    let err = SealedFile::seal_next(
        &v1,
        next,
        &sk,
        &vk,
        SchemaMetadata::default(),
        "2026-11-01T00:00:00Z",
    )
    .expect_err("removal must be rejected");
    assert!(matches!(err, SealError::BreakingChange(_)), "got {err}");
}

#[test]
fn retype_and_tighten_are_rejected() {
    let (sk, vk) = keys();
    let v1 = load("v1_tenk_raw.sealed.json");
    // logical_type change
    let mut next = v1.unverified_schema().clone();
    next.version = "2".into();
    next.columns[0].logical_type = LogicalType::Int64;
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            next,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-11-01T00:00:00Z"
        ),
        Err(SealError::BreakingChange(_))
    ));
    // nullable true -> false
    let mut next = v1.unverified_schema().clone();
    next.version = "2".into();
    next.columns[1].nullable = false;
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            next,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-11-01T00:00:00Z"
        ),
        Err(SealError::BreakingChange(_))
    ));
}

#[test]
fn reorder_and_id_change_are_rejected() {
    let (sk, vk) = keys();
    let v1 = load("v1_tenk_raw.sealed.json");
    let mut next = v1.unverified_schema().clone();
    next.version = "2".into();
    next.columns.swap(0, 1);
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            next,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-11-01T00:00:00Z"
        ),
        Err(SealError::BreakingChange(_))
    ));
    let mut next = v1.unverified_schema().clone();
    next.version = "2".into();
    next.id = "tenk_raw_v2".into();
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            next,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-11-01T00:00:00Z"
        ),
        Err(SealError::IdChanged { .. })
    ));
}

#[test]
fn same_version_is_rejected() {
    let (sk, vk) = keys();
    let v1 = load("v1_tenk_raw.sealed.json");
    let mut next = v1.unverified_schema().clone(); // version still "1"
    next.columns[0].description = Some("tweak".into());
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            next,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-11-01T00:00:00Z"
        ),
        Err(SealError::VersionNotBumped { .. })
    ));
}

#[test]
fn out_of_scope_id_is_rejected_by_store() {
    // The test anchor is scoped to tenk_raw only: a validly signed seal for
    // any other id must be refused, proving scope is enforced, not advisory.
    let (sk, _) = keys();
    let store = schema_seal::TrustStore::load(
        &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("trusted_keys"),
    )
    .unwrap();
    let other = SealedFile::seal(
        TableSchema {
            id: "other".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![],
        },
        &sk,
        SchemaMetadata::default(),
        "2026-11-02T00:00:00Z",
    )
    .unwrap();
    let err = store
        .verify_sealed(&other)
        .expect_err("out-of-scope id must be rejected");
    assert!(matches!(err, SealError::OutOfScope { .. }), "got {err}");
}
