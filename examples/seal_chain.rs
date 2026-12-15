//! Start a seal chain: `seal` v1, then `seal_next` v2.
//!
//! Run: `cargo run --example seal_chain`

use schema_seal::{
    verify_chain, ColumnSpec, LogicalType, SchemaMetadata, SealedFile, SigningKey, TableSchema,
};

fn v1_schema() -> TableSchema {
    TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            ColumnSpec::new("id", LogicalType::Utf8, false, "Row id."),
            ColumnSpec::new("note", LogicalType::Utf8, true, "Optional note."),
        ],
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fixed test key so output is deterministic. Prod: load from HSM/env.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();

    // Genesis: v1 via `seal`. Commit the JSON.
    let sealed_v1 = SealedFile::seal(
        v1_schema(),
        &sk,
        SchemaMetadata::default(),
        "2026-01-01T00:00:00Z",
    )?;
    let v1 = sealed_v1.verify_schema(&vk)?;
    println!(
        "v1 sealed: {} v{} fp {}",
        v1.id,
        v1.version,
        v1.fingerprint_hex()
    );

    // Evolution: clone, bump version, strictly newer timestamp.
    // Append-only nullable add is the canonical Minor.
    let mut v2 = v1.clone();
    v2.version = "2".into();
    v2.columns.push(ColumnSpec::new(
        "extra_note",
        LogicalType::Utf8,
        true,
        "Appended.",
    ));
    let sealed_v2 = SealedFile::seal_next(
        &sealed_v1,
        v2,
        &sk,
        &vk,
        SchemaMetadata::default(),
        "2026-02-01T00:00:00Z",
    )?;
    let v2_verified = sealed_v2.verify_schema(&vk)?;
    println!(
        "v2 sealed: {} v{} fp {}",
        v2_verified.id,
        v2_verified.version,
        v2_verified.fingerprint_hex()
    );

    // Full chain continuity: versions, timestamps, backward compatibility.
    verify_chain(&[sealed_v1, sealed_v2], &vk)?;
    println!("chain verified: v1 -> v2");

    // Breaking edits do not evolve in place: new id via `seal`.
    // Example: removing a column yields BreakingChange from `seal_next`,
    // so start `demo_v2` at version "1" instead.
    Ok(())
}
