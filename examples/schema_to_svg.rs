//! Regenerate `assets/*.svg` from the schema illustrated in `README.md`.
//!
//! The sole diagram is `assets/rendering-demo.svg` in the `Schema rendering`
//! section, generated from `rendering_demo_spec()` below (the same spec whose
//! Markdown rendering follows it in `README.md`). The diagram is docs-only
//! output (never fingerprinted or sealed), but it must stay in sync with the
//! spec it illustrates. Run:
//!
//! ```sh
//! cargo run --example schema_to_svg
//! ```
//!
//! CI re-runs this and fails on any diff (see
//! `.github/workflows/svg-freshness.yml`), so edit the schema here — not the
//! SVG by hand — and keep the spec mirrored with its `README.md` section
//! and `examples/rendering_demo_markdown.rs`, noted on the function.

use schema_seal::{
    renderers::{Render, Svg},
    ColumnSpec, LogicalType, TableSchema,
};

/// The demo schema from the `Schema rendering` section of `README.md` (also
/// `demo_spec()` in `examples/rendering_demo_markdown.rs`).
pub fn rendering_demo_spec() -> TableSchema {
    TableSchema {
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
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    // (file name, schema): the sole diagram illustrated in `README.md`.
    let diagrams = [("rendering-demo.svg", rendering_demo_spec())];
    for (name, spec) in diagrams {
        let path = dir.join(name);
        std::fs::write(&path, Svg.render(&spec))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}
