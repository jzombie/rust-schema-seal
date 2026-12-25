//! SVG diagram export: [`crate::TableSchema`] to a standalone
//! diagram.
//!
//! One outer box per schema, one row per column; nested `Table` columns as
//! indented inner boxes. Docs-only output (like
//! [`crate::schema_to_markdown`]): never fingerprinted or
//! sealed. Pure `std` string building, no new dependencies. Infallible and
//! bounded by [`crate::MAX_NESTING_DEPTH`]: deeper levels
//! render a capped placeholder row instead of recursing, so this is safe on
//! unvalidated over-depth inputs.
//!
//! Descriptions render as visible text (GitHub shows SVGs as static images,
//! so `<title>` tooltips alone would never display): the schema description
//! is a subtitle under the header, each column description a smaller second
//! line inside its row (single-line, newlines to spaces, width-budgeted so
//! nested rows never overflow). The full untruncated text is also kept in
//! `<title>` (native tooltip + assistive tech when the SVG is opened
//! directly) and, for the schema itself, in `<desc>`. `None`/empty/
//! whitespace-only descriptions render no extra line and no `<title>`.

use crate::{ColumnSpec, LogicalType, TableSchema, MAX_NESTING_DEPTH};

const WIDTH: usize = 680;
const MARGIN: usize = 8;
const CONTENT_X: usize = 28;
const ROW_H: usize = 30;
const ROW_H_DESC: usize = 46;
const GAP: usize = 6;
const INDENT: usize = 20;
const TABLE_HEAD: usize = 62;
const TABLE_HEAD_DESC: usize = 78;
const TABLE_PAD: usize = 10;

fn escape_xml(s: &str) -> String {
    let norm = norm_xml_text(s);
    let mut out = String::with_capacity(norm.len());
    for c in norm.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// Short one-line label for a header row: scalars render `as_str()`,
/// tables render `table { child, … }` over immediate field names.
/// Truncation is byte-capped at 55 + `…` on a char boundary, so
/// multi-byte names (e.g. `é`, `😀`) can never panic `truncate`.
fn truncate_label(mut s: String) -> String {
    if s.len() > 56 {
        let mut len = 55;
        while !s.is_char_boundary(len) {
            len -= 1;
        }
        s.truncate(len);
        s.push('…');
    }
    s
}

/// Max `List`/`Map`/`Table` expansions shown in a leaf label before
/// an explicit `list(...)`/`map(...)`/`table(...)` placeholder stands
/// in for the rest. The placeholder is the point: byte-truncating the
/// full `as_str()` hid it mid-token (`map(utf8, list(map(utf8, …`),
/// silently omitting the container kind and the closing parens.
const MAX_LABEL_CONTAINER_LEVELS: usize = 3;

fn short_label(lt: &LogicalType, depth: usize) -> String {
    match lt {
        LogicalType::Table { fields } => {
            let names: Vec<&str> = fields.iter().take(4).map(|f| f.name.as_str()).collect();
            let mut s = format!("table {{ {} }}", names.join(", "));
            if fields.len() > 4 {
                s = format!("table {{ {}, … }}", names.join(", "));
            }
            truncate_label(s)
        }
        _ => {
            // Schema-relative budget first (like the markdown
            // renderer): containers under `depth` nested tables get
            // the remaining levels, capped by the visible-label limit.
            let budget = MAX_NESTING_DEPTH
                .saturating_sub(depth)
                .min(MAX_LABEL_CONTAINER_LEVELS);
            truncate_label(bounded_label(lt, budget))
        }
    }
}

/// Label with at most `budget` container expansions; deeper containers
/// render their `kind(...)` placeholder (mirrors the markdown
/// renderer's `type_label`), so the result is always balanced and
/// self-describing. Scalars delegate to `as_str` (exact, unbounded
/// only through the caller's byte cap). Inner tables show at most
/// four fields, then `…`, like the header summary.
fn bounded_label(lt: &LogicalType, budget: usize) -> String {
    match lt {
        LogicalType::List { .. } if budget == 0 => "list(...)".into(),
        LogicalType::List { element } => {
            format!("list({})", bounded_label(element, budget - 1))
        }
        LogicalType::Map { .. } if budget == 0 => "map(...)".into(),
        LogicalType::Map { value, nullable } => {
            let inner = bounded_label(value, budget - 1);
            if *nullable {
                format!("map(utf8, {inner}?)")
            } else {
                format!("map(utf8, {inner})")
            }
        }
        LogicalType::Table { .. } if budget == 0 => "table(...)".into(),
        LogicalType::Table { fields } => {
            let inner: Vec<String> = fields
                .iter()
                .take(4)
                .map(|f| format!("{}: {}", f.name, bounded_label(&f.logical_type, budget - 1)))
                .collect();
            if fields.len() > 4 {
                format!("table({}, …)", inner.join(", "))
            } else {
                format!("table({})", inner.join(", "))
            }
        }
        _ => lt.as_str(),
    }
}

fn req(nullable: bool) -> &'static str {
    if nullable {
        "nullable"
    } else {
        "required"
    }
}

/// Whether this column gets a visible description line. Blank
/// (whitespace-only) descriptions are treated as absent everywhere.
fn is_documented(s: &Option<String>) -> bool {
    s.as_deref().is_some_and(|d| !d.trim().is_empty())
}

fn has_desc(c: &ColumnSpec) -> bool {
    is_documented(&c.description)
}

/// Raw control bytes must never enter the XML: `\r\n`/`\r` become `\n`
/// (kept newlines are valid XML text; tooltips keep the full multiline
/// text, visible lines are single-lined separately by `desc_line`).
fn norm_xml_text(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// Visible one-line description for a box of `width` px at `char_px`
/// px per monospace char (7 for 11.5px `.desc` rows, 8 for 12.5px
/// `.sub` subtitles): trimmed, newlines become spaces, truncated to
/// the box's inner width (floor of 16) on a char boundary with `…`.
/// The full text is kept in `<title>` (native tooltip + assistive
/// tech when the SVG is opened directly; GitHub's static image view
/// ignores it harmlessly) and, for the schema itself, in `<desc>`.
fn desc_line(s: &str, width: usize, char_px: usize) -> String {
    let budget = (width.saturating_sub(28) / char_px).max(16);
    let norm = s.trim().replace("\r\n", " ").replace(['\r', '\n'], " ");
    if norm.chars().count() > budget {
        let kept: String = norm.chars().take(budget - 1).collect();
        format!("{kept}…")
    } else {
        norm
    }
}

fn block_height(cols: &[ColumnSpec], depth: usize) -> usize {
    let mut h = 0;
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            h += GAP;
        }
        match &c.logical_type {
            LogicalType::Table { fields } if depth < MAX_NESTING_DEPTH => {
                let head = if has_desc(c) {
                    TABLE_HEAD_DESC
                } else {
                    TABLE_HEAD
                };
                h += head + block_height(fields, depth + 1) + TABLE_PAD;
            }
            _ => h += if has_desc(c) { ROW_H_DESC } else { ROW_H },
        }
    }
    h
}

fn render_cols(
    cols: &[ColumnSpec],
    depth: usize,
    x: usize,
    y: &mut usize,
    width: usize,
    out: &mut String,
) {
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            *y += GAP;
        }
        match &c.logical_type {
            LogicalType::Table { fields } if depth < MAX_NESTING_DEPTH => {
                let desc = c.description.as_deref().filter(|s| !s.trim().is_empty());
                let head = if desc.is_some() {
                    TABLE_HEAD_DESC
                } else {
                    TABLE_HEAD
                };
                let box_h = head + block_height(fields, depth + 1) + TABLE_PAD;
                let cls = match depth % 2 {
                    0 => "mid",
                    _ => "inner",
                };
                // The `<g>` wraps ONLY this header's hit-target elements.
                // It closes before recursing so child rows never inherit
                // the parent table's `<title>` tooltip.
                if desc.is_some() {
                    out.push_str("  <g>\n");
                }
                out.push_str(&format!(
                    "  <rect x=\"{x}\" y=\"{y}\" width=\"{width}\" height=\"{box_h}\" rx=\"8\" class=\"{cls}\"/>\n",
                    x = x,
                    y = *y,
                    width = width,
                    box_h = box_h,
                    cls = cls
                ));
                if let Some(d) = desc {
                    out.push_str(&format!("  <title>{}</title>\n", escape_xml(d)));
                }
                out.push_str(&format!(
                    "  <text x=\"{tx}\" y=\"{ty}\" class=\"col\">{name} <tspan class=\"type\">: {label} ({req})</tspan></text>\n",
                    tx = x + 14,
                    ty = *y + 24,
                    name = escape_xml(&c.name),
                    label = escape_xml(&short_label(&c.logical_type, depth)),
                    req = req(c.nullable)
                ));
                if let Some(d) = desc {
                    out.push_str(&format!(
                        "  <text x=\"{tx}\" y=\"{ty}\" class=\"desc\">{desc}</text>\n",
                        tx = x + 14,
                        ty = *y + 40,
                        desc = escape_xml(&desc_line(d, width, 7))
                    ));
                    out.push_str(&format!(
                        "  <rect x=\"{bx}\" y=\"{by}\" width=\"150\" height=\"22\" rx=\"11\" fill=\"#0969da\"/>\n",
                        bx = x + 20,
                        by = *y + 48
                    ));
                    out.push_str(&format!(
                        "  <text x=\"{tx}\" y=\"{ty}\" text-anchor=\"middle\" fill=\"#ffffff\" class=\"badge\">TABLE</text>\n",
                        tx = x + 95,
                        ty = *y + 63
                    ));
                    *y += TABLE_HEAD_DESC;
                    out.push_str("  </g>\n");
                } else {
                    out.push_str(&format!(
                        "  <rect x=\"{bx}\" y=\"{by}\" width=\"150\" height=\"22\" rx=\"11\" fill=\"#0969da\"/>\n",
                        bx = x + 20,
                        by = *y + 34
                    ));
                    out.push_str(&format!(
                        "  <text x=\"{tx}\" y=\"{ty}\" text-anchor=\"middle\" fill=\"#ffffff\" class=\"badge\">TABLE</text>\n",
                        tx = x + 95,
                        ty = *y + 49
                    ));
                    *y += TABLE_HEAD;
                }
                render_cols(fields, depth + 1, x + INDENT, y, width - INDENT, out);
                *y += TABLE_PAD;
            }
            _ => {
                let label = if depth + 1 > MAX_NESTING_DEPTH
                    && matches!(c.logical_type, LogicalType::Table { .. })
                {
                    format!("table {{ … max depth {} … }}", MAX_NESTING_DEPTH)
                } else {
                    short_label(&c.logical_type, depth)
                };
                let desc = c.description.as_deref().filter(|s| !s.trim().is_empty());
                let rh = if desc.is_some() { ROW_H_DESC } else { ROW_H };
                if desc.is_some() {
                    out.push_str("  <g>\n");
                }
                out.push_str(&format!(
                    "  <rect x=\"{x}\" y=\"{y}\" width=\"{width}\" height=\"{rh}\" rx=\"6\" class=\"leaf\"/>\n",
                    x = x,
                    y = *y,
                    width = width,
                    rh = rh
                ));
                if let Some(d) = desc {
                    out.push_str(&format!("  <title>{}</title>\n", escape_xml(d)));
                    out.push_str(&format!(
                        "  <text x=\"{tx}\" y=\"{ty}\" class=\"col\">{name} <tspan class=\"type\">: {label} ({req})</tspan></text>\n",
                        tx = x + 14,
                        ty = *y + 19,
                        name = escape_xml(&c.name),
                        label = escape_xml(&label),
                        req = req(c.nullable)
                    ));
                    out.push_str(&format!(
                        "  <text x=\"{tx}\" y=\"{ty}\" class=\"desc\">{desc}</text>\n",
                        tx = x + 14,
                        ty = *y + 36,
                        desc = escape_xml(&desc_line(d, width, 7))
                    ));
                    *y += ROW_H_DESC;
                } else {
                    out.push_str(&format!(
                        "  <text x=\"{tx}\" y=\"{ty}\" class=\"col\">{name} <tspan class=\"type\">: {label} ({req})</tspan></text>\n",
                        tx = x + 14,
                        ty = *y + 20,
                        name = escape_xml(&c.name),
                        label = escape_xml(&label),
                        req = req(c.nullable)
                    ));
                    *y += ROW_H;
                }
                if desc.is_some() {
                    out.push_str("  </g>\n");
                }
            }
        }
    }
}

/// Render `schema` as a standalone SVG diagram.
///
/// See the module-level docs for the layout contract. Documented columns get
/// a visible second line plus a full-text `<title>`; `None`/empty/
/// whitespace-only descriptions render no extra line and no `<title>`.
pub fn schema_to_svg(schema: &TableSchema) -> String {
    let rows_h = block_height(&schema.columns, 0);
    let schema_desc = schema
        .description
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    let content_top = 74usize + if schema_desc.is_some() { 18 } else { 0 };
    let footer_h = 44usize;
    let total_h = content_top + rows_h + 14 + footer_h + MARGIN;
    // Symmetric side padding: content starts at CONTENT_X (28) and ends
    // CONTENT_X before the viewBox edge, so rows sit 20px inside the outer
    // box on both sides instead of touching its right stroke.
    let content_w = WIDTH - CONTENT_X - CONTENT_X;

    let mut out = String::new();
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {WIDTH} {total_h}\" role=\"img\" aria-labelledby=\"title desc\">\n"
    ));
    out.push_str(
        "  <!-- generated by schema-seal schema_to_svg; docs only, not fingerprinted -->\n",
    );
    out.push_str("  <title id=\"title\">Nested tables in schema-seal</title>\n");
    if let Some(desc) = schema_desc {
        // CRs normalized inside `escape_xml` (raw `\r` would leak control
        // bytes into the XML); `\n` is kept — valid XML text, handled by
        // AT. The visible subtitle below is single-line via `desc_line`.
        out.push_str(&format!(
            "  <desc id=\"desc\">Diagram of TableSchema {id} v{version} rendered by schema_to_svg. {desc}</desc>\n",
            id = escape_xml(&schema.id),
            version = escape_xml(&schema.version),
            desc = escape_xml(desc)
        ));
    } else {
        out.push_str(&format!(
            "  <desc id=\"desc\">Diagram of TableSchema {id} v{version} rendered by schema_to_svg.</desc>\n",
            id = escape_xml(&schema.id),
            version = escape_xml(&schema.version)
        ));
    }
    out.push_str("  <style>\n");
    out.push_str("    .outer { fill: #f6f8fa; stroke: #1f2328; stroke-width: 2; rx: 12; }\n");
    out.push_str("    .mid { fill: #ddf4ff; stroke: #0969da; stroke-width: 2; }\n");
    out.push_str("    .inner { fill: #fff8c5; stroke: #9a6700; stroke-width: 2; }\n");
    out.push_str("    .leaf { fill: #ffffff; stroke: #57606a; stroke-width: 1.5; }\n");
    out.push_str("    .topline { font: 700 15px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #1f2328; }\n");
    out.push_str("    .sub { font: 400 12.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #57606a; }\n");
    out.push_str("    .col { font: 600 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #1f2328; }\n");
    out.push_str("    .type { font: 400 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #57606a; }\n");
    out.push_str("    .desc { font: 400 11.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #57606a; }\n");
    out.push_str(
        "    .badge { font: 700 11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }\n",
    );
    out.push_str("    .note { font: 400 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #57606a; }\n");
    out.push_str("  </style>\n");
    out.push_str(&format!(
        "  <rect x=\"{MARGIN}\" y=\"{MARGIN}\" width=\"{w}\" height=\"{h}\" rx=\"12\" class=\"outer\"/>\n",
        MARGIN = MARGIN,
        w = WIDTH - 2 * MARGIN,
        h = total_h - 2 * MARGIN
    ));
    out.push_str(&format!(
        "  <text x=\"{x}\" y=\"38\" class=\"topline\">TableSchema “{id}” v{version}</text>\n",
        x = CONTENT_X,
        id = escape_xml(&schema.id),
        version = escape_xml(&schema.version)
    ));
    let order_note = if schema.order_significant {
        "columns: ordered Vec&lt;ColumnSpec&gt; — order is significant"
    } else {
        "columns: Vec&lt;ColumnSpec&gt; — order is not significant"
    };
    out.push_str(&format!(
        "  <text x=\"{x}\" y=\"58\" class=\"sub\">{note}</text>\n",
        x = CONTENT_X,
        note = order_note
    ));
    if let Some(d) = schema_desc {
        out.push_str(&format!(
            "  <text x=\"{x}\" y=\"74\" class=\"sub\">{desc}</text>\n",
            x = CONTENT_X,
            desc = escape_xml(&desc_line(d, content_w, 8))
        ));
    }
    let mut y = content_top;
    render_cols(&schema.columns, 0, CONTENT_X, &mut y, content_w, &mut out);
    y += 14;
    out.push_str(&format!(
        "  <text x=\"{x}\" y=\"{y}\" class=\"note\">wire: {{“table”: {{“fields”: […]}}}} — each level is a full ColumnSpec</text>\n",
        x = CONTENT_X,
        y = y + 20
    ));
    out.push_str(&format!(
        "  <text x=\"{x}\" y=\"{y}\" class=\"note\">max depth {max} • pre-order walks • nested diffs are Major</text>\n",
        x = CONTENT_X,
        y = y + 40,
        max = MAX_NESTING_DEPTH
    ));
    out.push_str("</svg>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svg_renders_descriptions_visible_truncated_with_full_tooltips() {
        // Undocumented schema: no subtitle, no tooltips, no desc lines.
        let bare = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new_without_description(
                "a",
                LogicalType::Utf8,
                true,
            )],
        };
        let svg = schema_to_svg(&bare);
        assert!(
            !svg.contains("class=\"desc\""),
            "no desc lines, got:\n{svg}"
        );
        assert!(!svg.contains("<title>"), "no tooltips, got:\n{svg}");

        // Empty and whitespace-only behave like `None` (no blank lines,
        // no height inflation, no tooltips).
        let empty = TableSchema {
            description: Some(String::new()),
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "")],
            ..bare.clone()
        };
        let svg = schema_to_svg(&empty);
        assert!(
            !svg.contains("class=\"desc\""),
            "empty renders nothing, got:\n{svg}"
        );
        assert!(
            !svg.contains("<title>"),
            "empty renders nothing, got:\n{svg}"
        );
        let blank = TableSchema {
            description: Some("   \n  ".into()),
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "  \n ")],
            ..bare.clone()
        };
        let svg = schema_to_svg(&blank);
        assert!(
            !svg.contains("class=\"desc\""),
            "blank renders nothing, got:\n{svg}"
        );
        assert!(
            !svg.contains("<title>"),
            "blank renders nothing, got:\n{svg}"
        );
        assert!(
            !svg.contains("y=\"74\" class=\"sub\""),
            "no blank subtitle, got:\n{svg}"
        );

        // Documented schema: visible subtitle + per-row lines, hostile
        // markup escaped everywhere, newlines single-lined.
        let evil = "a<b>&\"c\nd";
        let doc = TableSchema {
            description: Some("Schema docs.".into()),
            columns: vec![
                ColumnSpec::new("a", LogicalType::Utf8, true, evil),
                ColumnSpec::new(
                    "t",
                    LogicalType::Table {
                        fields: vec![ColumnSpec::new("f", LogicalType::Int64, true, evil)],
                    },
                    true,
                    evil,
                ),
            ],
            ..bare.clone()
        };
        let svg = schema_to_svg(&doc);
        assert!(svg.contains("Schema docs."), "subtitle, got:\n{svg}");
        assert_eq!(svg.matches("<title>").count(), 3, "got:\n{svg}");
        assert_eq!(svg.matches("class=\"desc\"").count(), 3, "got:\n{svg}");
        assert!(
            svg.contains("<title>a&lt;b&gt;&amp;&quot;c\nd</title>"),
            "full text kept in tooltip, got:\n{svg}"
        );
        assert!(
            svg.contains(">a&lt;b&gt;&amp;&quot;c d</text>"),
            "visible line single-line + escaped, got:\n{svg}"
        );
        assert!(!svg.contains("<b>"), "no raw markup, got:\n{svg}");

        // Long descriptions truncate visibly but stay full in tooltips.
        let long = "z".repeat(500);
        let big = TableSchema {
            description: Some(long.clone()),
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, &long)],
            ..bare.clone()
        };
        let svg = schema_to_svg(&big);
        assert!(svg.contains('…'), "truncated, got:\n{svg}");
        assert!(
            svg.contains(&format!("<title>{long}</title>")),
            "got:\n{svg}"
        );
        // Layout depends on structure only: same viewBox as the short form.
        let short = TableSchema {
            description: Some("S.".into()),
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "S.")],
            ..bare.clone()
        };
        assert_eq!(
            svg.lines().next().unwrap(),
            schema_to_svg(&short).lines().next().unwrap()
        );

        // A documented parent table must not leak its tooltip onto an
        // undocumented child: the parent's `</g>` closes before the child.
        let nested = TableSchema {
            description: None,
            columns: vec![ColumnSpec::new(
                "t",
                LogicalType::Table {
                    fields: vec![ColumnSpec::new_without_description(
                        "f",
                        LogicalType::Utf8,
                        true,
                    )],
                },
                true,
                "Parent docs.",
            )],
            ..bare.clone()
        };
        let svg = schema_to_svg(&nested);
        assert_eq!(svg.matches("<title>").count(), 1, "got:\n{svg}");
        let pt = svg.find("<title>Parent docs.</title>").expect("parent tip");
        let ct = svg.find(">f <tspan").expect("child row");
        assert!(ct > pt, "got:\n{svg}");
        assert!(
            svg[pt..ct].contains("</g>"),
            "child outside parent scope, got:\n{svg}"
        );
    }

    #[test]
    fn deep_container_labels_show_placeholders_not_mid_token_cuts() {
        // Shallow containers render in full...
        let shallow = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new_without_description(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::List {
                        element: Box::new(LogicalType::UInt64),
                    }),
                },
                true,
            )],
        };
        let svg = schema_to_svg(&shallow);
        assert!(
            svg.contains(": map(utf8, list(uint64)) (nullable)"),
            "shallow label in full, got:\n{svg}"
        );

        // ...while deep chains show an explicit placeholder (balanced
        // parens) instead of a byte cut that hides the container kind.
        let mut deep = LogicalType::Utf8;
        for _ in 0..MAX_NESTING_DEPTH + 2 {
            deep = LogicalType::Map {
                nullable: false,
                value: Box::new(deep),
            };
        }
        let schema = TableSchema {
            columns: vec![ColumnSpec::new_without_description("m", deep, true)],
            ..shallow.clone()
        };
        let svg = schema_to_svg(&schema);
        assert!(
            svg.contains(": map(utf8, map(utf8, map(utf8, map(...)))) (nullable)"),
            "bounded label with visible placeholder, got:\n{svg}"
        );
        assert_eq!(bounded_label(&LogicalType::Utf8, 0), "utf8");
        assert_eq!(
            bounded_label(
                &LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::Utf8),
                },
                0
            ),
            "map(...)"
        );
        assert_eq!(
            bounded_label(
                &LogicalType::Map {
                    value: Box::new(LogicalType::UInt64),
                    nullable: true,
                },
                3
            ),
            "map(utf8, uint64?)"
        );
    }
}
