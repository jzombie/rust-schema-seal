//! Docs-only schema renderers: [`Markdown`] and [`Svg`].
//!
//! Both implement [`Render`]: a pure, infallible `&TableSchema -> String`
//! mapping. Renderer output is never fingerprinted or sealed, so styles may
//! evolve without a major bump — but committed artifacts regenerated from
//! them (see `examples/schema_to_svg.rs`, checked by CI) must stay in sync.
//!
//! Adding a renderer:
//!
//! * **In-crate built-ins:** implement [`Render`] for a new unit struct and
//!   append it to [`RENDERERS`]. The registry is a slice (`&[&dyn Render]`),
//!   so growing it never changes its type.
//! * **External crates** (e.g. a dataset-card exporter in another workspace
//!   crate): implement `schema_seal::renderers::Render` downstream — the
//!   acyclic crate graph means a downstream type can never be registered in
//!   this crate's [`RENDERERS`]. Compose at the call site instead, e.g.
//!   `RENDERERS.iter().copied().chain([&MyRenderer as &dyn Render])`.
//!
//! The free functions ([`schema_to_markdown`], [`schema_to_svg`],
//! re-exported at the crate root) stay the stable API; the trait is the
//! extension point for generic code.
//!
//! ```rust
//! use schema_seal::renderers::{Markdown, Render, RENDERERS, Svg};
//! use schema_seal::TableSchema;
//!
//! let schema = TableSchema {
//!     id: "demo".into(),
//!     version: "1".into(),
//!     description: Some("Demo.".into()),
//!     order_significant: true,
//!     columns: vec![],
//! };
//! // Generic over renderers: the same schema through every exporter.
//! for r in RENDERERS {
//!     assert!(!r.render(&schema).is_empty());
//! }
//! assert!(Markdown.render(&schema).starts_with("Demo.\n\n| Path | Type"));
//! assert!(Svg.render(&schema).starts_with("<svg"));
//! ```

pub mod markdown;
pub mod svg;

pub use markdown::schema_to_markdown;
pub use svg::schema_to_svg;

use crate::TableSchema;

/// Docs-only renderer contract: infallible, pure function of the schema.
///
/// Implementations must be deterministic (same input → byte-identical output,
/// so committed artifacts stay regenerable) and bounded (safe on unvalidated
/// over-depth inputs — see [`MAX_NESTING_DEPTH`](crate::MAX_NESTING_DEPTH)).
/// Output must never leak into canonical bytes, fingerprints, or seals.
///
/// `Send + Sync` supertraits hold the stateless contract: `&dyn Render` can
/// live in a `static` and cross worker threads (e.g. parallel doc
/// regeneration).
pub trait Render: Send + Sync {
    /// Short name, e.g. `"markdown"`.
    fn name(&self) -> &'static str;
    /// Output file extension without the dot, e.g. `"md"`.
    fn extension(&self) -> &'static str;

    /// Render `schema` to a string.
    fn render(&self, schema: &TableSchema) -> String;
}

/// GFM markdown table exporter (see [`schema_to_markdown`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Markdown;

/// Standalone SVG diagram exporter (see [`schema_to_svg`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Svg;

impl Render for Markdown {
    fn name(&self) -> &'static str {
        "markdown"
    }

    fn extension(&self) -> &'static str {
        "md"
    }

    fn render(&self, schema: &TableSchema) -> String {
        markdown::schema_to_markdown(schema)
    }
}

impl Render for Svg {
    fn name(&self) -> &'static str {
        "svg"
    }

    fn extension(&self) -> &'static str {
        "svg"
    }

    fn render(&self, schema: &TableSchema) -> String {
        svg::schema_to_svg(schema)
    }
}

/// Every built-in renderer, for generic loops (asset regeneration, freshness
/// checks). A slice, so adding renderers never changes its type.
pub const RENDERERS: &[&dyn Render] = &[&Markdown, &Svg];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ColumnSpec, LogicalType};

    fn assert_send_sync<T: ?Sized + Send + Sync>() {}

    #[test]
    fn renderers_advertise_unique_names_and_extensions() {
        assert_eq!(Markdown.name(), "markdown");
        assert_eq!(Markdown.extension(), "md");
        assert_eq!(Svg.name(), "svg");
        assert_eq!(Svg.extension(), "svg");
        let mut names = std::collections::BTreeSet::new();
        for r in RENDERERS {
            assert!(!r.name().is_empty(), "name non-empty");
            assert!(!r.extension().is_empty(), "extension non-empty");
            assert!(
                !r.extension().starts_with('.'),
                "extension has no leading dot, got {:?}",
                r.extension()
            );
            assert!(names.insert(r.name()), "unique name {:?}", r.name());
        }
        // `RENDERERS` covers every built-in renderer exactly once.
        assert_eq!(names.len(), RENDERERS.len());
    }

    #[test]
    fn trait_renders_match_free_functions_byte_for_byte() {
        // Documented nested schema exercises subtitles, tooltips, prose
        // cells, and nested width budgets in both exporters.
        let schema = TableSchema {
            id: "t".into(),
            version: "1".into(),
            description: Some("T docs.".into()),
            order_significant: true,
            columns: vec![
                ColumnSpec::new("a", LogicalType::Utf8, true, "A docs with `code` & <html>."),
                ColumnSpec::new(
                    "t",
                    LogicalType::Table {
                        fields: vec![ColumnSpec::new("f", LogicalType::Int64, false, "F.")],
                    },
                    true,
                    "Parent docs.",
                ),
            ],
        };
        assert_eq!(Markdown.render(&schema), schema_to_markdown(&schema));
        assert_eq!(Svg.render(&schema), schema_to_svg(&schema));
    }

    #[test]
    fn render_is_object_safe_and_thread_safe() {
        assert_send_sync::<dyn Render>();
        static REGISTRY: &[&dyn Render] = RENDERERS;
        assert_eq!(REGISTRY.len(), 2);
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![],
        };
        let out: Vec<String> = REGISTRY.iter().map(|r| r.render(&schema)).collect();
        assert_eq!(out.len(), 2);
    }
}
