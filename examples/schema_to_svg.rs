//! Regenerate `assets/*.svg` from the schemas illustrated in `README.md`.
//!
//! One diagram per documented schema (see the table in `main`). The diagrams
//! are docs-only output (never fingerprinted or sealed), but each must stay
//! in sync with the schema it illustrates. Run:
//!
//! ```sh
//! cargo run --example schema_to_svg
//! ```
//!
//! CI re-runs this and fails on any diff (see
//! `.github/workflows/svg-freshness.yml`), so edit the schema here — not the
//! SVGs by hand — and keep each spec mirrored with its `README.md` section
//! (or example file) noted on the function.

use schema_seal::{
    renderers::{Render, Svg},
    ColumnSpec, LogicalType, TableSchema,
};

/// The `tenk_raw` shape from the `How it works` section of `README.md`
/// (also `tenk_raw_spec()` in `examples/tenk_raw.rs`).
pub fn tenk_raw_spec() -> TableSchema {
    TableSchema {
        id: "tenk_raw".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            ColumnSpec::new(
                "ticker_symbol",
                LogicalType::Utf8,
                false,
                "Directory ticker.",
            ),
            ColumnSpec::new("cik", LogicalType::Utf8, true, "Zero-padded CIK."),
            ColumnSpec::new(
                "accession_number",
                LogicalType::Utf8,
                false,
                "Canonical accession.",
            ),
            ColumnSpec::new("raw_text", LogicalType::Utf8, false, "Filing text."),
        ],
    }
}

/// The `holdings` custom-type shape from the `Need a domain type…` section of
/// `README.md`.
pub fn holdings_custom_spec() -> TableSchema {
    let cik = LogicalType::custom_with_params("cik", [("digits", "10")]);
    TableSchema {
        id: "holdings".into(),
        version: "1".into(),
        description: Some("Holdings with domain-typed CIK and CUSIP columns.".into()),
        order_significant: true,
        columns: vec![
            ColumnSpec::new("manager_cik", cik.clone(), true, "Filer's zero-padded CIK."),
            ColumnSpec::new(
                "subject_cik",
                cik,
                true,
                "Subject company's zero-padded CIK.",
            ),
            ColumnSpec::new(
                "cusip",
                LogicalType::custom("cusip"),
                false,
                "9-character CUSIP.",
            ),
        ],
    }
}

/// The schema illustrated by `assets/nested-tables.svg`. Must stay mirrored
/// with the `filings` example in the `Nested tables` section of `README.md`.
pub fn filings_spec() -> TableSchema {
    TableSchema {
        id: "filings".into(),
        version: "1".into(),
        description: Some("Filings with an embedded address table.".into()),
        order_significant: true,
        columns: vec![
            ColumnSpec::new(
                "ticker_symbol",
                LogicalType::Utf8,
                false,
                "Directory ticker.",
            ),
            ColumnSpec::new(
                "address",
                LogicalType::Table {
                    fields: vec![
                        ColumnSpec::new("street", LogicalType::Utf8, true, "Street."),
                        ColumnSpec::new(
                            "geo",
                            LogicalType::Table {
                                fields: vec![
                                    ColumnSpec::new("lat", LogicalType::Float64, true, "Lat."),
                                    ColumnSpec::new("lon", LogicalType::Float64, true, "Lon."),
                                ],
                            },
                            true,
                            "Geo.",
                        ),
                    ],
                },
                true,
                "Address.",
            ),
        ],
    }
}

/// The `holdings` shape from `demo_spec()` in `examples/parquet_roundtrip.rs`
/// (also the `Parquet read/write` section of `README.md`).
pub fn parquet_holdings_spec() -> TableSchema {
    TableSchema {
        id: "holdings".into(),
        version: "1".into(),
        description: Some("Holdings with an embedded address table (Parquet demo).".into()),
        order_significant: true,
        columns: vec![
            ColumnSpec::new(
                "ticker_symbol",
                LogicalType::Utf8,
                false,
                "Directory ticker.",
            ),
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
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    // (file name, schema): one row per schema illustrated in `README.md`.
    let diagrams = [
        ("tenk-raw.svg", tenk_raw_spec()),
        ("holdings-custom.svg", holdings_custom_spec()),
        ("nested-tables.svg", filings_spec()),
        ("holdings-parquet.svg", parquet_holdings_spec()),
    ];
    for (name, spec) in diagrams {
        let path = dir.join(name);
        std::fs::write(&path, Svg.render(&spec))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}
