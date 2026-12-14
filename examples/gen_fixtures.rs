//! Fixture generator. Uses a FIXED test key so output is deterministic
//! and committable. Run: `cargo run --example gen_fixtures`
//!
//! Writes:
//!   tests/fixtures/v1_tenk_raw.pub.hex
//!   tests/fixtures/v1_tenk_raw.sealed.json
//!   tests/fixtures/v2..v10_tenk_raw.sealed.json (one appended nullable each)
//!   tests/fixtures/tampered_tenk_raw.sealed.json (bad signature)

use schema_seal::{ColumnSpec, LogicalType, SchemaMetadata, SealedFile, TableSchema};
use std::collections::BTreeMap;

const TEST_SK_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

fn col(name: &str, logical_type: LogicalType, nullable: bool, desc: &str) -> ColumnSpec {
    ColumnSpec {
        name: name.into(),
        logical_type,
        nullable,
        description: Some(desc.into()),
        attrs: BTreeMap::new(),
    }
}

fn sealed_at_for(v: u32) -> String {
    format!("2026-{v:02}-01T00:00:00Z")
}

fn v1() -> TableSchema {
    TableSchema {
        id: "tenk_raw".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            col(
                "ticker_symbol",
                LogicalType::Utf8,
                false,
                "Directory ticker.",
            ),
            col("cik", LogicalType::Utf8, true, "Zero-padded CIK."),
            col(
                "accession_number",
                LogicalType::Utf8,
                false,
                "Canonical accession.",
            ),
            col("raw_text", LogicalType::Utf8, false, "Filing text."),
        ],
    }
}

/// One appended nullable column per version, v2..v10. Converges toward the
/// itemized shape while preserving the prefix for old readers (append-only
/// nullable adds are the `Minor` case that stays readable both ways; general
/// `Minor` such as `nullable: false -> true` is `BACKWARD_TRANSITIVE` only —
/// upgrade consumers before producers).
fn appended_column(version: u32) -> ColumnSpec {
    match version {
        2 => col("filed_date", LogicalType::Date32, true, "YYYY-MM-DD."),
        3 => col("form_type", LogicalType::Utf8, true, "10-K / 10-K/A."),
        4 => col("fy", LogicalType::Utf8, true, "Fiscal year."),
        5 => col("fp", LogicalType::Utf8, true, "Fiscal period."),
        6 => col("is_adequate", LogicalType::Boolean, true, "Adequacy flag."),
        7 => col(
            "is_canonical",
            LogicalType::Boolean,
            true,
            "Canonical flag.",
        ),
        8 => col(
            "canonical_accession",
            LogicalType::Utf8,
            true,
            "Canonical accession.",
        ),
        9 => col("item_1", LogicalType::Utf8, true, "Item 1 (Business) text."),
        10 => col("item_7", LogicalType::Utf8, true, "Item 7 (MD&A) text."),
        _ => unreachable!("versions 2..=10 only"),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sk_bytes = hex::decode(TEST_SK_HEX)?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes.try_into().unwrap());
    let vk = sk.verifying_key();

    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::create_dir_all(&dir)?;

    std::fs::write(dir.join("v1_tenk_raw.pub.hex"), hex::encode(vk.as_bytes()))?;

    let mut prev = SealedFile::seal(
        v1(),
        &sk,
        SchemaMetadata {
            note: Some("v1 initial".into()),
            ..Default::default()
        },
        &sealed_at_for(1),
    )?;
    std::fs::write(dir.join("v1_tenk_raw.sealed.json"), prev.to_json_pretty())?;
    println!("v1 fp: {}", prev.unverified_schema().fingerprint_hex());

    for v in 2..=10u32 {
        let mut schema = prev.unverified_schema().clone();
        schema.version = v.to_string();
        let added = appended_column(v);
        let note = format!("append nullable {}", added.name);
        schema.columns.push(added);
        let next = SealedFile::seal_next(
            &prev,
            schema,
            &sk,
            &vk,
            SchemaMetadata {
                supersedes: Some((v - 1).to_string()),
                note: Some(note),
                ..Default::default()
            },
            &sealed_at_for(v),
        )
        .expect("append-only evolution must be backward compatible");
        // Keep the original v2 filename stable; v3+ use versioned names.
        let name = if v == 2 {
            "v2_tenk_raw_append_nullable.sealed.json".to_string()
        } else {
            format!("v{v}_tenk_raw.sealed.json")
        };
        std::fs::write(dir.join(&name), next.to_json_pretty())?;
        println!(
            "v{v} fp: {} ({name})",
            next.unverified_schema().fingerprint_hex()
        );
        prev = next;
    }

    // Tampered: valid JSON, flipped nullable → signature must fail.
    let mut tampered = SealedFile::from_json(&std::fs::read_to_string(
        dir.join("v1_tenk_raw.sealed.json"),
    )?)?;
    tampered.unverified_schema_mut().columns[0].nullable = true;
    std::fs::write(
        dir.join("tampered_tenk_raw.sealed.json"),
        tampered.to_json_pretty(),
    )?;

    println!("fixtures written to {}", dir.display());
    Ok(())
}
