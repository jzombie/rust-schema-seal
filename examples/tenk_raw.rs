//! tenk_raw spec builder — mirrors the shape of
//! `TENK_RAW_PARQUET_COLUMNS` without depending on it.
//!
//! `tenk_raw_spec()` is byte-identical to the committed
//! `tests/fixtures/v1_tenk_raw.sealed.json` payload, so
//! `--check tests/fixtures/v1_tenk_raw.sealed.json` enforces the lock:
//! it verifies the seal against `trusted_keys/` and requires the
//! code-derived spec to fingerprint-match.

use schema_seal::{ColumnSpec, LogicalType, TableSchema};
use std::collections::BTreeMap;

pub fn tenk_raw_spec() -> TableSchema {
    // Descriptions must match the sealed v1 fixture exactly.
    let col = |name: &str, nullable: bool, desc: &str| ColumnSpec {
        name: name.into(),
        logical_type: LogicalType::Utf8,
        nullable,
        description: Some(desc.into()),
        attrs: BTreeMap::new(),
    };
    TableSchema {
        id: "tenk_raw".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            col("ticker_symbol", false, "Directory ticker."),
            col("cik", true, "Zero-padded CIK."),
            col("accession_number", false, "Canonical accession."),
            col("raw_text", false, "Filing text."),
        ],
    }
}

pub fn tenk_itemized_spec() -> TableSchema {
    let col = |name: &str, nullable: bool, desc: &str| ColumnSpec {
        name: name.into(),
        logical_type: match name {
            "filed_date" => LogicalType::Date32,
            // Match examples/gen_fixtures.rs: adequacy/canonical flags are booleans.
            "is_adequate" | "is_canonical" => LogicalType::Boolean,
            _ => LogicalType::Utf8,
        },
        nullable,
        description: Some(desc.into()),
        attrs: BTreeMap::new(),
    };
    TableSchema {
        id: "tenk_itemized".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            col("ticker_symbol", false, "Directory ticker."),
            col("cik", true, "Zero-padded CIK."),
            col("accession_number", false, "Canonical accession."),
            col("filed_date", true, "YYYY-MM-DD."),
            col("form_type", true, "10-K / 10-K/A."),
            col("fy", true, "Fiscal year."),
            col("fp", true, "Fiscal period."),
            col("is_adequate", true, "Adequacy flag."),
            col("is_canonical", true, "Canonical flag."),
            col("canonical_accession", true, "Canonical accession."),
            col("item_1", true, "Item 1 (Business) text."),
            col("item_7", true, "Item 7 (MD&A) text."),
        ],
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    use schema_seal::{SealedFile, TrustStore};
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| {
        args.windows(2).find_map(|w| {
            if w[0] == name {
                Some(w[1].clone())
            } else {
                None
            }
        })
    };
    if let Some(path) = flag("--check") {
        // Enforce the lock through the trust store: the seal's key_id must
        // resolve to a known, active, in-scope anchor, then the code-derived
        // spec must fingerprint-match. The schema is only released after
        // verification.
        let store = TrustStore::load(std::path::Path::new("trusted_keys"))?;
        let sealed = SealedFile::from_json(&std::fs::read_to_string(&path)?)?;
        // Code-derived spec pins `id`, `version`, and canonical bytes without
        // hardcoding version/fingerprint literals at the call site.
        let derived = match sealed.unverified_schema().id.as_str() {
            "tenk_raw" => tenk_raw_spec(),
            "tenk_itemized" => tenk_itemized_spec(),
            other => return Err(format!("unknown schema id `{other}`").into()),
        };
        let schema = store.verify_matches(sealed, &derived)?;
        println!(
            "ok: {} v{} matches code (fp {})",
            schema.id,
            schema.version,
            schema.fingerprint_hex()
        );
        return Ok(());
    }
    let schema = if args.iter().any(|a| a == "itemized") {
        tenk_itemized_spec()
    } else {
        tenk_raw_spec()
    };
    println!("id:          {}", schema.id);
    println!("version:     {}", schema.version);
    println!("fingerprint: {}", schema.fingerprint_hex());
    for (i, c) in schema.columns.iter().enumerate() {
        println!(
            "  {i:>2} {} {:?} nullable={}",
            c.name, c.logical_type, c.nullable
        );
    }
    if let Some(path) = flag("--dump") {
        // Unsigned canonical dump for review; sealing is a separate step.
        let pretty = serde_json::to_string_pretty(&schema)? + "\n";
        std::fs::write(&path, pretty)?;
        eprintln!("wrote {path}");
    }
    Ok(())
}
