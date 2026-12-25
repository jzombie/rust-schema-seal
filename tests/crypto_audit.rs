//! Cryptographic, canonicalization & key-lifecycle audit gates.
//! Run: `cargo test --test crypto_audit`
//!
//! What each gate checks:
//!
//! 1. Canonical JSON v1: compact UTF-8, struct field order, `attrs` and
//!    `Custom.params` sorted by UTF-8 byte order (`BTreeMap`), no trailing
//!    newline. (`attrs`/`params` are `BTreeMap<String, String>`, so floats
//!    are unrepresentable by type.)
//! 2. Duplicate JSON object keys are rejected: struct fields (serde derive),
//!    `ColumnSpec.attrs`, and `LogicalType::Custom.params` (unique-map
//!    visitor) all return `Err` on `{"k":"1","k":"2"}`.
//! 3. Seal authenticates `{ schema, sealed_at, key_id }` under `key_id`
//!    (tamper with any one and `verify` fails). No extra domain prefix in v1.
//! 4. Ed25519 verification is `verify_strict`; weak/small-order public keys
//!    are rejected at load (`verifying_key_from_hex`).
//! 5. `keys.json` lifecycle: `Active` verifies everywhere; `Retired`
//!    (rotation) is rejected by single-file `verify_sealed` and accepted
//!    only for non-tip historical links in `TrustStore::verify_chain` under
//!    an `Active` tip; `Revoked` (compromised) is rejected everywhere.
//! 6. Freshness is verifier-side: `seal_next` rejects backdated `sealed_at`
//!    at construction time (`StaleTimestamp`, a clock-skew guard);
//!    verifiers pin the expected version + fingerprint (`verify_pinned` /
//!    `verify_sealed_pinned` fail a stale-but-valid seal with
//!    `PinnedMismatch`); chain checks verify multi-file sequence continuity
//!    (same `id`, strictly increasing versions and timestamps, validated
//!    schemas, no `Major` step). A lone valid `v7` still verifies after
//!    `v10` exists — recency holds only because the verifier pins latest.

use schema_seal::{
    key_id_for, verify_chain, verify_pinned, verifying_key_from_hex, ColumnSpec, LogicalType,
    SchemaMetadata, SealError, SealedFile, TableSchema, TrustStore,
};
use std::path::PathBuf;

// Fixed test key (same as `examples/gen_fixtures.rs`): deterministic seals.
const TEST_SK_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

fn signing_key() -> ed25519_dalek::SigningKey {
    let raw = hex::decode(TEST_SK_HEX).unwrap();
    ed25519_dalek::SigningKey::from_bytes(&raw.try_into().unwrap())
}

fn spec(version: &str) -> TableSchema {
    TableSchema {
        id: "audit".into(),
        version: version.into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("a", LogicalType::Utf8, false, "A.")],
    }
}

fn seal_at(schema: TableSchema, sealed_at: &str) -> SealedFile {
    SealedFile::seal(schema, &signing_key(), SchemaMetadata::default(), sealed_at).unwrap()
}

// ── Gate 1: canonical profile ─────────────────────────────────────────────

#[test]
fn gate1_canonical_bytes_are_compact_utf8_with_sorted_attrs_and_no_newline() {
    let mut schema = spec("1");
    // Insert out of order: `BTreeMap` must serialize UTF-8-byte sorted.
    schema.columns[0].attrs.insert("z".into(), "1".into());
    schema.columns[0].attrs.insert("a".into(), "2".into());
    let bytes = schema.canonical_bytes();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains(r#""attrs":{"a":"2","z":"1"}"#), "{text}");
    assert!(!bytes.ends_with(b"\n"), "canonical bytes carry no newline");
    // Deterministic: same spec serializes to identical bytes.
    assert_eq!(bytes, schema.canonical_bytes());
}

#[test]
fn gate1_utf8_byte_order_diverges_from_rfc8785_utf16_for_astral_keys() {
    // UTF-8 bytes: U+E000 (EE 80 80) < U+1F600 (F0 9F 98 80).
    // UTF-16 code units: U+1F600 (D83D DE00) < U+E000 (E000).
    // `BTreeMap` (Rust `str` Ord = UTF-8 bytes) must emit E000 first.
    let mut attrs = std::collections::BTreeMap::new();
    attrs.insert("\u{1F600}".to_string(), "emoji".to_string());
    attrs.insert("\u{E000}".to_string(), "private-use".to_string());
    let keys: Vec<&String> = attrs.keys().collect();
    assert_eq!(keys, [&"\u{E000}".to_string(), &"\u{1F600}".to_string()]);
    let json = serde_json::to_string(&attrs).unwrap();
    assert!(
        json.find("\u{E000}").unwrap() < json.find("\u{1F600}").unwrap(),
        "canonical v1 is UTF-8 byte order, not RFC 8785 UTF-16: {json}"
    );
}

// ── Gate 2: duplicate keys ────────────────────────────────────────────────

#[test]
fn gate2_duplicate_json_keys_rejected() {
    // Struct fields reject duplicates (serde derive).
    let dup_struct = r#"{"name":"a","name":"b","logical_type":"utf8","nullable":true}"#;
    assert!(serde_json::from_str::<ColumnSpec>(dup_struct).is_err());
    // Signed string maps reject duplicates via the unique-map visitor.
    let dup_attrs =
        r#"{"name":"a","logical_type":"utf8","nullable":true,"attrs":{"k":"1","k":"2"}}"#;
    assert!(serde_json::from_str::<ColumnSpec>(dup_attrs).is_err());
    let dup_params = r#"{"custom":{"name":"cik","params":{"digits":"10","digits":"11"}}}"#;
    assert!(serde_json::from_str::<LogicalType>(dup_params).is_err());
}

// ── Gate 3: seal binds schema + timestamp + key id ────────────────────────

#[test]
fn gate3_tampering_with_any_envelope_field_breaks_verify() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let sealed = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    sealed.verify(&vk).unwrap();

    let mut bad_schema = sealed.clone();
    bad_schema.unverified_schema_mut().columns[0].nullable = true;
    assert!(matches!(
        bad_schema.verify(&vk),
        Err(SealError::BadSignature(_))
    ));

    let mut bad_time = sealed.clone();
    bad_time.seal.sealed_at = "2026-02-01T00:00:00Z".into();
    assert!(matches!(
        bad_time.verify(&vk),
        Err(SealError::BadSignature(_))
    ));

    let mut bad_key = sealed.clone();
    bad_key.seal.key_id = "ffffffffffffffff".into();
    assert!(matches!(
        bad_key.verify(&vk),
        Err(SealError::SealKeyIdMismatch { .. })
    ));
}

#[test]
fn gate3_explicit_default_nullable_canonicalizes_and_verifies() {
    // `"nullable": false` is omitted from canonical bytes; an on-disk
    // explicit default deserializes to the same canonical schema and
    // verifies (SPEC §1), while flipping it to `true` is a semantic
    // change and breaks the signature.
    let sk = signing_key();
    let vk = sk.verifying_key();
    let mut schema = spec("1");
    schema.columns[0].logical_type = LogicalType::Map {
        value: Box::new(LogicalType::UInt64),
        nullable: false,
    };
    let sealed = seal_at(schema, "2026-01-01T00:00:00Z");
    let fp = sealed.unverified_schema().fingerprint_hex();

    let mut value: serde_json::Value = serde_json::from_str(&sealed.to_json_pretty()).unwrap();
    value["schema"]["columns"][0]["logical_type"]["map"]["nullable"] = serde_json::json!(false);
    let explicit = SealedFile::from_json(&value.to_string()).unwrap();
    assert_eq!(explicit.unverified_schema().fingerprint_hex(), fp);
    explicit.verify(&vk).unwrap();

    value["schema"]["columns"][0]["logical_type"]["map"]["nullable"] = serde_json::json!(true);
    let flipped = SealedFile::from_json(&value.to_string()).unwrap();
    assert!(matches!(
        flipped.verify(&vk),
        Err(SealError::BadSignature(_))
    ));
}

// ── Gate 4: strict verification, weak keys rejected ───────────────────────

#[test]
fn gate4_weak_public_keys_rejected_at_load() {
    // Identity point: small-order, must never become a trust anchor.
    let mut weak = [0u8; 32];
    weak[0] = 1;
    assert!(matches!(
        verifying_key_from_hex(&hex::encode(weak)),
        Err(SealError::BadKey(_))
    ));
    // Wrong length is not a key.
    assert!(verifying_key_from_hex("abcd").is_err());
}

// ── Gate 5: retired fails closed ──────────────────────────────────────────

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_store(status: &str) -> (DirGuard, TrustStore, String) {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let key_id = key_id_for(&vk);
    let pubhex = hex::encode(vk.as_bytes());
    let file = format!("{key_id}.pub.hex");
    let dir = std::env::temp_dir().join(format!(
        "schema_seal_audit_{status}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("keys.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "keys": [{
            "key_id": key_id, "algorithm": "ed25519", "scope": ["audit"],
            "status": status, "origin": "audit-test", "pubkey_file": file
        }] }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join(&file), &pubhex).unwrap();
    let store = TrustStore::load(&dir).unwrap();
    (DirGuard(dir), store, key_id)
}

#[test]
fn gate5_retired_and_revoked_key_semantics() {
    let sealed = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    // Single-file verification: only `Active` passes.
    let (_g, retired, _) = temp_store("retired");
    assert!(matches!(
        retired.verify_sealed(&sealed),
        Err(SealError::RetiredKey(_))
    ));
    let (_g, revoked, _) = temp_store("revoked");
    assert!(matches!(
        revoked.verify_sealed(&sealed),
        Err(SealError::RevokedKey(_))
    ));
    // `verify_matches` inherits the same status gate.
    let derived = spec("1");
    assert!(retired.verify_matches(sealed.clone(), &derived).is_err());
    assert!(revoked.verify_matches(sealed, &derived).is_err());
}

#[test]
fn gate5_rotation_chain_active_tip_with_retired_history() {
    use ed25519_dalek::SigningKey;
    // Two fixed keys: A signs v1, then rotates to B for v2.
    let a_bytes = hex::decode(TEST_SK_HEX).unwrap();
    let sk_a = SigningKey::from_bytes(&a_bytes.try_into().unwrap());
    let b_bytes =
        hex::decode("0808080808080808080808080808080808080808080808080808080808080808").unwrap();
    let sk_b = SigningKey::from_bytes(&b_bytes.try_into().unwrap());
    let vk_a = sk_a.verifying_key();
    let vk_b = sk_b.verifying_key();
    let id_a = key_id_for(&vk_a);
    let id_b = key_id_for(&vk_b);
    assert_ne!(id_a, id_b);

    let v1 = SealedFile::seal(
        spec("1"),
        &sk_a,
        SchemaMetadata::default(),
        "2026-01-01T00:00:00Z",
    )
    .unwrap();
    let mut s2 = spec("2");
    s2.columns
        .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
    // Rotation goes through `seal_next`: `old` verifies under key A while
    // the new seal is cut with key B (outgoing key recorded in metadata).
    let v2 = SealedFile::seal_next(
        &v1,
        s2,
        &sk_b,
        &vk_a,
        SchemaMetadata {
            replaces_key_id: Some(id_a.clone()),
            ..SchemaMetadata::default()
        },
        "2026-02-01T00:00:00Z",
    )
    .unwrap();

    // Store: A retired, B active.
    let dir = std::env::temp_dir().join(format!(
        "schema_seal_audit_rotation_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _guard = DirGuard(dir.clone());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file_a = format!("{id_a}.pub.hex");
    let file_b = format!("{id_b}.pub.hex");
    std::fs::write(
        dir.join("keys.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "keys": [
            { "key_id": id_a, "algorithm": "ed25519", "scope": ["audit"],
              "status": "retired", "origin": "audit-test", "pubkey_file": file_a },
            { "key_id": id_b, "algorithm": "ed25519", "scope": ["audit"],
              "status": "active", "origin": "audit-test", "pubkey_file": file_b }
        ] }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join(&file_a), hex::encode(vk_a.as_bytes())).unwrap();
    std::fs::write(dir.join(&file_b), hex::encode(vk_b.as_bytes())).unwrap();
    let store = TrustStore::load(&dir).unwrap();

    // Historical v1 alone is rejected single-file (retired), but the rotated
    // chain verifies with an active tip.
    assert!(matches!(
        store.verify_sealed(&v1),
        Err(SealError::RetiredKey(_))
    ));
    let chain = [v1, v2];
    let tip = store.verify_chain(&chain).unwrap();
    assert_eq!(tip.version, "2");

    // A revoked history key poisons the whole chain.
    let dir2 = std::env::temp_dir().join(format!(
        "schema_seal_audit_revoked_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _guard2 = DirGuard(dir2.clone());
    let _ = std::fs::remove_dir_all(&dir2);
    std::fs::create_dir_all(&dir2).unwrap();
    std::fs::write(
        dir2.join("keys.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "keys": [
            { "key_id": id_a, "algorithm": "ed25519", "scope": ["audit"],
              "status": "revoked", "origin": "audit-test", "pubkey_file": file_a },
            { "key_id": id_b, "algorithm": "ed25519", "scope": ["audit"],
              "status": "active", "origin": "audit-test", "pubkey_file": file_b }
        ] }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(dir2.join(&file_a), hex::encode(vk_a.as_bytes())).unwrap();
    std::fs::write(dir2.join(&file_b), hex::encode(vk_b.as_bytes())).unwrap();
    let revoked_store = TrustStore::load(&dir2).unwrap();
    let v1b = SealedFile::seal(
        spec("1"),
        &sk_a,
        SchemaMetadata::default(),
        "2026-01-01T00:00:00Z",
    )
    .unwrap();
    let mut s2b = spec("2");
    s2b.columns
        .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
    let v2b = SealedFile::seal(
        s2b,
        &sk_b,
        SchemaMetadata::default(),
        "2026-02-01T00:00:00Z",
    )
    .unwrap();
    let revoked_chain = [v1b, v2b];
    assert!(matches!(
        revoked_store.verify_chain(&revoked_chain),
        Err(SealError::RevokedKey(_))
    ));
}

// ── Gate 6: freshness / rollback ──────────────────────────────────────────

#[test]
fn gate6_seal_next_rejects_backdated_timestamp() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let v1 = seal_at(spec("1"), "2026-02-01T00:00:00Z");
    let mut v2 = spec("2");
    v2.columns
        .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
    // Same timestamp: not strictly after.
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            v2.clone(),
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-02-01T00:00:00Z"
        ),
        Err(SealError::StaleTimestamp { .. })
    ));
    // Earlier timestamp: backdated evolution.
    assert!(matches!(
        SealedFile::seal_next(
            &v1,
            v2,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z"
        ),
        Err(SealError::StaleTimestamp { .. })
    ));
}

#[test]
fn gate6_stale_valid_seal_fails_pinned_verification() {
    // A valid v1 signature verifies forever, so a verifier pinned to v2
    // must refuse it: recency holds only because the caller pins latest.
    let sk = signing_key();
    let vk = sk.verifying_key();
    let v1 = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    v1.verify(&vk).unwrap(); // crypto passes: integrity holds
    let v2_fp = seal_at(
        {
            let mut s = spec("2");
            s.columns
                .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
            s
        },
        "2026-02-01T00:00:00Z",
    )
    .unverified_schema()
    .fingerprint_hex();
    assert!(matches!(
        verify_pinned(&v1, &vk, "2", &v2_fp),
        Err(SealError::PinnedMismatch { .. })
    ));
    // And the pinned current bundle passes.
    let v2 = seal_at(
        {
            let mut s = spec("2");
            s.columns
                .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
            s
        },
        "2026-02-01T00:00:00Z",
    );
    verify_pinned(&v2, &vk, "2", &v2.unverified_schema().fingerprint_hex()).unwrap();

    // Same guarantee through the trust store.
    let (_g, store, _) = temp_store("active");
    store.verify_sealed(&v1).unwrap(); // unpinned: valid signature passes
    assert!(matches!(
        store.verify_sealed_pinned(&v1, "2", &v2_fp),
        Err(SealError::PinnedMismatch { .. })
    ));
    store
        .verify_sealed_pinned(&v2, "2", &v2.unverified_schema().fingerprint_hex())
        .unwrap();
}

#[test]
fn gate6_chain_enforces_continuity_and_rejects_rollback_reorder() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let v1 = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    let v2_schema = {
        let mut s = spec("2");
        s.columns
            .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
        s
    };
    let v2 = SealedFile::seal_next(
        &v1,
        v2_schema,
        &sk,
        &vk,
        SchemaMetadata::default(),
        "2026-02-01T00:00:00Z",
    )
    .unwrap();
    verify_chain(&[v1.clone(), v2.clone()], &vk).unwrap();

    // Reordered history fails.
    assert!(verify_chain(&[v2.clone(), v1.clone()], &vk).is_err());
    // Truncated-to-stale is a different chain: it verifies alone, so the
    // caller must compare against the pinned latest (see previous test).
    verify_chain(std::slice::from_ref(&v1), &vk).unwrap();

    // Breaking step fails even with bumped version + fresh timestamp.
    let mut breaking = spec("3");
    breaking.columns.pop();
    let bad = SealedFile::seal(
        breaking,
        &sk,
        SchemaMetadata::default(),
        "2026-03-01T00:00:00Z",
    )
    .unwrap();
    assert!(matches!(
        verify_chain(&[v1, v2, bad], &vk),
        Err(SealError::BreakingChange(_))
    ));
}

#[test]
fn pin_rejects_malformed_arguments_before_verifying() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let sealed = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    // Caller bugs, not stale seals: malformed pins are `InvalidSchema`.
    assert!(matches!(
        verify_pinned(
            &sealed,
            &vk,
            "v1",
            &sealed.unverified_schema().fingerprint_hex()
        ),
        Err(SealError::InvalidSchema(_))
    ));
    assert!(matches!(
        verify_pinned(&sealed, &vk, "1", "xyz"),
        Err(SealError::InvalidSchema(_))
    ));
    let (_g, store, _) = temp_store("active");
    assert!(matches!(
        store.verify_sealed_pinned(&sealed, "v1", &sealed.unverified_schema().fingerprint_hex()),
        Err(SealError::InvalidSchema(_))
    ));
    assert!(matches!(
        store.verify_sealed_pinned(&sealed, "1", "xyz"),
        Err(SealError::InvalidSchema(_))
    ));
    assert!(matches!(
        store.verify_into_schema_pinned(sealed, "1", "xyz"),
        Err(SealError::InvalidSchema(_))
    ));
}

#[test]
fn verify_into_schema_pinned_roundtrip() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let sealed = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    let fp = sealed.unverified_schema().fingerprint_hex();
    // Success releases the owned schema.
    let schema = verify_pinned(&sealed, &vk, "1", &fp).unwrap();
    assert_eq!(schema.version, "1");
    // Mismatch on a valid seal.
    let mut drifted = spec("1");
    drifted.columns[0].description = Some("Drifted.".into());
    let drifted_fp = drifted.fingerprint_hex();
    assert_ne!(drifted_fp, fp);
    assert!(matches!(
        verify_pinned(&sealed, &vk, "1", &drifted_fp),
        Err(SealError::PinnedMismatch { .. })
    ));

    // Same guarantee through the trust store, owned variant.
    let (_g, store, _) = temp_store("active");
    let sealed2 = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    let owned = store.verify_into_schema_pinned(sealed2, "1", &fp).unwrap();
    assert_eq!(owned.id, "audit");
    let sealed3 = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    assert!(matches!(
        store.verify_into_schema_pinned(sealed3, "1", &drifted_fp),
        Err(SealError::PinnedMismatch { .. })
    ));
}

#[test]
fn verify_matches_and_schema_matches_pin_code_derived_spec() {
    let (_g, store, _) = temp_store("active");
    let sealed = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    // Exact match succeeds, borrowed and owned.
    let borrowed = store.verify_schema_matches(&sealed, &spec("1")).unwrap();
    assert_eq!(borrowed.id, "audit");
    store.verify_matches(sealed.clone(), &spec("1")).unwrap();

    // Drifted column content fails, with `id` in the diagnostic.
    let mut drifted = spec("1");
    drifted.columns[0].description = Some("Drifted.".into());
    let err = store
        .verify_matches(sealed.clone(), &drifted)
        .expect_err("drift must fail");
    match err {
        SealError::PinnedMismatch { expected, got } => {
            assert!(expected.contains("audit@1:"), "{expected}");
            assert!(got.contains("audit@1:"), "{got}");
        }
        other => panic!("expected PinnedMismatch, got {other:?}"),
    }
    // Wrong `id` at the same version fails too, naming both sides.
    let mut other_id = spec("1");
    other_id.id = "other".into();
    let err = store
        .verify_schema_matches(&sealed, &other_id)
        .expect_err("id drift must fail");
    match err {
        SealError::PinnedMismatch { expected, got } => {
            assert!(expected.contains("other@1:"), "{expected}");
            assert!(got.contains("audit@1:"), "{got}");
        }
        other => panic!("expected PinnedMismatch, got {other:?}"),
    }
}

#[test]
fn retired_tip_chain_rejected_before_signature_check() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let v1 = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    let mut s2 = spec("2");
    s2.columns
        .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
    let v2 = SealedFile::seal_next(
        &v1,
        s2,
        &sk,
        &vk,
        SchemaMetadata::default(),
        "2026-02-01T00:00:00Z",
    )
    .unwrap();
    // Single key, retired: even a fully continuous chain fails at the tip.
    let (_g, store, _) = temp_store("retired");
    let chain = [v1, v2];
    assert!(matches!(
        store.verify_chain(&chain),
        Err(SealError::RetiredKey(_))
    ));
}

#[test]
fn malformed_single_element_chain_rejected_by_validation() {
    let sk = signing_key();
    let vk = sk.verifying_key();
    // Duplicate columns: `seal()` would refuse, so mutate post-seal. Chain
    // validation runs before signature verification.
    let mut malformed = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    let dup = malformed.unverified_schema().columns[0].clone();
    malformed.unverified_schema_mut().columns.push(dup);
    assert!(matches!(
        verify_chain(std::slice::from_ref(&malformed), &vk),
        Err(SealError::InvalidSchema(_))
    ));

    // Out-of-bounds decimal precision: seal-time `BadType`.
    let mut bad_decimal = seal_at(spec("1"), "2026-01-01T00:00:00Z");
    bad_decimal.unverified_schema_mut().columns[0].logical_type = LogicalType::Decimal128 {
        precision: 99,
        scale: 0,
    };
    assert!(matches!(
        verify_chain(std::slice::from_ref(&bad_decimal), &vk),
        Err(SealError::BadType(_))
    ));
}
