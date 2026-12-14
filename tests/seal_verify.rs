//! Fixture test: committed seals verify with the committed pubkey.
//! Tampered bytes must fail. Run: `cargo test --test seal_verify`

use schema_seal::{verifying_key_from_hex, SealError, SealedFile};
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn load(name: &str) -> SealedFile {
    let s = std::fs::read_to_string(fixtures().join(name)).expect("fixture must exist");
    // Committed seals are LF-only with trailing newline (see .gitattributes).
    assert!(s.ends_with('\n'), "{name} must end with LF");
    assert!(!s.contains("\r\n"), "{name} must not contain CRLF");
    SealedFile::from_json(&s).expect("fixture must parse")
}

fn pubkey() -> String {
    std::fs::read_to_string(fixtures().join("v1_tenk_raw.pub.hex")).expect("pubkey fixture")
}

#[test]
fn v1_fixture_verifies() {
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    let v1 = load("v1_tenk_raw.sealed.json");
    // Verified extraction: schema released only after signature check.
    let schema = v1.verify_into_schema(&vk).unwrap();
    assert_eq!(schema.id, "tenk_raw");
    assert_eq!(schema.version, "1");
    assert!(schema.order_significant);
    assert_eq!(schema.columns.len(), 4);
    assert_eq!(schema.columns[0].name, "ticker_symbol");
    // Pinned content id: recomputed, never stored or trusted.
    assert_eq!(
        schema.fingerprint_hex(),
        "d72950f3ec83af456d19133a5e6d583d7c1f7157df780013eec058e742a8f3ab"
    );
}

#[test]
fn v2_fixture_is_valid_evolution_of_v1() {
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    let v1 = load("v1_tenk_raw.sealed.json");
    let v2 = load("v2_tenk_raw_append_nullable.sealed.json");
    let v2_supersedes = v2.metadata.supersedes.clone();
    let v1_schema = v1.verify_into_schema(&vk).unwrap();
    let v2_schema = v2.verify_into_schema(&vk).unwrap();
    assert_eq!(v2_supersedes.as_deref(), Some("1"));
    assert_eq!(v2_schema.version, "2");
    assert_eq!(v2_schema.columns.len(), 5);
    // Must be accepted by the always-backward-compatible gate.
    assert!(schema_seal::require_backward_compatible(&v1_schema, &v2_schema).is_ok());
}

#[test]
fn whitespace_does_not_change_hash() {
    let raw = std::fs::read_to_string(fixtures().join("v1_tenk_raw.sealed.json")).unwrap();
    let base = SealedFile::from_json(&raw).unwrap();
    let base_fp = base.unverified_schema().fingerprint_hex();
    let base_seal = base.seal.clone();

    // Same payload, pretty-printed: different bytes on disk.
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let pretty = serde_json::to_string_pretty(&value).unwrap();
    assert_ne!(pretty, raw);
    let re = SealedFile::from_json(&pretty).unwrap();
    assert_eq!(re.unverified_schema().fingerprint_hex(), base_fp);
    assert_eq!(re.seal, base_seal);

    // Leading/trailing whitespace padding.
    let padded = format!("\n  \t\n{raw}\n\n");
    let re2 = SealedFile::from_json(&padded).unwrap();
    assert_eq!(re2.unverified_schema().fingerprint_hex(), base_fp);

    // Both still verify via the verified path.
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    let re_schema = re.verify_into_schema(&vk).unwrap();
    let re2_schema = re2.verify_into_schema(&vk).unwrap();
    assert_eq!(re_schema.fingerprint_hex(), base_fp);
    assert_eq!(re2_schema.fingerprint_hex(), base_fp);
}

#[test]
fn trust_store_verifies_committed_chain() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("trusted_keys");
    let store = schema_seal::TrustStore::load(&dir).unwrap();
    assert_eq!(store.manifest().keys.len(), 1);
    let entry = &store.manifest().keys[0];
    assert_eq!(entry.key_id, "fe812c12f3ab4ce6");
    assert!(entry.is_active());
    assert!(entry.covers("tenk_raw"));
    assert!(!entry.covers("other"));
    assert!(
        !entry.origin.is_empty(),
        "origin must record what produced the key"
    );
    for v in 1..=10u32 {
        let name = if v == 1 {
            "v1_tenk_raw.sealed.json".to_string()
        } else if v == 2 {
            "v2_tenk_raw_append_nullable.sealed.json".to_string()
        } else {
            format!("v{v}_tenk_raw.sealed.json")
        };
        store.verify_sealed(&load(&name)).unwrap();
    }
    assert!(store
        .verify_sealed(&load("tampered_tenk_raw.sealed.json"))
        .is_err());
}

#[test]
fn trust_anchor_matches_fixtures() {
    // The canonical anchor lives in trusted_keys/; the fixtures copy must agree.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("trusted_keys");
    let mut count = 0;
    for e in std::fs::read_dir(&dir).expect("trusted_keys must exist") {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "keys.json" {
            continue; // the manifest itself, not an anchor
        }
        assert!(name.ends_with(".pub.hex"), "{name}");
        let hex_str = std::fs::read_to_string(e.path()).unwrap();
        let vk = schema_seal::verifying_key_from_hex(hex_str.trim()).unwrap();
        // Filename must equal the self-describing key_id.
        assert_eq!(format!("{}.pub.hex", schema_seal::key_id_for(&vk)), name);
        count += 1;
    }
    assert!(count >= 1, "trusted_keys must hold at least one anchor");
    let anchor = std::fs::read_to_string(dir.join("fe812c12f3ab4ce6.pub.hex")).unwrap();
    assert_eq!(anchor.trim(), pubkey().trim());
}

#[test]
fn tampered_fixture_fails_verify() {
    let vk = verifying_key_from_hex(pubkey().trim()).unwrap();
    let bad = load("tampered_tenk_raw.sealed.json");
    let err = bad.verify(&vk).expect_err("tampered seal must fail");
    assert!(
        matches!(err, SealError::BadSignature(_)),
        "unexpected error: {err}"
    );
}

#[test]
fn wrong_key_fails_verify() {
    // Fixed wrong key (not the fixture key): key_id guard fires before
    // signature verification.
    let other =
        verifying_key_from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
    let v1 = load("v1_tenk_raw.sealed.json");
    assert!(matches!(
        v1.verify(&other),
        Err(SealError::SealKeyIdMismatch { .. })
    ));
}
