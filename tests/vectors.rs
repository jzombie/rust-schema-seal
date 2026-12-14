//! Byte-for-byte conformance vector from `SPEC.md` §10.
//!
//! Fails on any canonicalization, hashing, key-derivation, envelope, or
//! signature drift.

use base64::Engine as _;
use schema_seal::{ColumnSpec, LogicalType, SchemaMetadata, SealedFile, TableSchema};

#[test]
fn spec_section_10_demo_vector() {
    let sk_bytes =
        hex::decode("0707070707070707070707070707070707070707070707070707070707070707").unwrap();
    let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes.try_into().unwrap());
    let vk = sk.verifying_key();
    assert_eq!(schema_seal::key_id_for(&vk), "fe812c12f3ab4ce6");
    assert_eq!(
        hex::encode(vk.as_bytes()),
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
    );

    let schema = TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new_without_description(
            "a",
            LogicalType::Utf8,
            false,
        )],
    };
    let canonical = String::from_utf8(schema.canonical_bytes()).unwrap();
    assert_eq!(
        canonical,
        r#"{"id":"demo","version":"1","order_significant":true,"columns":[{"name":"a","logical_type":"utf8","nullable":false}]}"#
    );
    assert_eq!(
        schema.fingerprint_hex(),
        "0cc42a58245c36c314b59687d4db6375115817bd721fbad14bd703a6982075b7"
    );

    let sealed = SealedFile::seal(
        schema,
        &sk,
        SchemaMetadata::default(),
        "2026-01-01T00:00:00Z",
    )
    .unwrap();
    assert_eq!(sealed.seal.key_id, "fe812c12f3ab4ce6");
    assert_eq!(sealed.seal.sealed_at, "2026-01-01T00:00:00Z");
    assert_eq!(
        sealed.seal.signature,
        "jjMSEu9PkE/wwsSopVTRXFahkQWuIv/J/BKHAcOg3cpQL2fn7ukz1H2gytiEnwMpcnNpcMZK3plceFye3fLFAg=="
    );
    // Verify the exact canonical envelope bytes printed in `SPEC.md` §10
    // against the stored signature.
    let envelope = r#"{"schema":{"id":"demo","version":"1","order_significant":true,"columns":[{"name":"a","logical_type":"utf8","nullable":false}]},"sealed_at":"2026-01-01T00:00:00Z","key_id":"fe812c12f3ab4ce6"}"#;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sealed.seal.signature.as_bytes())
        .unwrap();
    let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    vk.verify_strict(envelope.as_bytes(), &sig).unwrap();
    sealed.verify(&vk).unwrap();
}
