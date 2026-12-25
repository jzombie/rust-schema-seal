//! Print the pre-rendered Markdown table embedded in the `Schema rendering`
//! section of `README.md`.
//!
//! The render pre-hook (`.oxdock/hooks/pre-render.oxfile`) captures
//! this example's stdout into the local
//! fragment `.oxdock/template/readme/fragments/rendering-demo.md.tmpl`,
//! which the README template embeds as `$files.local.rendering-demo`
//! and renders live, so the table in the README is byte-for-byte
//! what `schema_to_markdown` prints here. Edit the spec here (and
//! mirror it in the README `Schema rendering` section doctests and in
//! `rendering_demo_spec()` in `examples/schema_to_svg.rs`), never
//! the fragment file by hand. Run:
//!
//! ```sh
//! cargo run --example rendering_demo_markdown
//! ```

use schema_seal::{schema_to_markdown, ColumnSpec, LogicalType, TableSchema};

/// The demo schema from the `Schema rendering` section of `README.md` (also
/// `rendering_demo_spec()` in `examples/schema_to_svg.rs`).
pub fn demo_spec() -> TableSchema {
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

fn main() {
    // No trailing newline: the template line holding the placeholder
    // supplies the line break before the closing fence.
    print!("{}", schema_to_markdown(&demo_spec()).trim_end());
}
