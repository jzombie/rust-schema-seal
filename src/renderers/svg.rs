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

/// Short one-line label for a header row: scalars render `as_str()`
/// (byte-truncated at 55 + `…` on a char boundary, so multi-byte
/// names such as `é`/`😀` can never panic `truncate`), tables render
/// `table(child, …)` over immediate field names, and list/map labels
/// are built byte-budgeted by [`bounded_label`] so their closing
/// parens always balance.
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

/// Byte ceiling for container labels. [`bounded_label`] builds
/// within this budget segment-by-segment (never byte-chopping the
/// finished string), so labels stay balanced and self-describing.
const MAX_LABEL_BYTES: usize = 56;

const ELLIPSIS: &str = "…";

fn ellipsis_within(max: usize) -> String {
    if max >= ELLIPSIS.len() {
        ELLIPSIS.into()
    } else {
        String::new()
    }
}

fn placeholder_within(max: usize, placeholder: &str) -> String {
    if placeholder.len() <= max {
        placeholder.into()
    } else {
        ellipsis_within(max)
    }
}

fn short_label(lt: &LogicalType, depth: usize) -> String {
    match lt {
        LogicalType::Table { fields } => table_names_label(fields),
        LogicalType::List { .. } | LogicalType::Map { .. } => {
            // Schema-relative budget first (like the markdown
            // renderer): containers under `depth` nested tables get
            // the remaining levels, capped by the visible-label limit.
            let budget = MAX_NESTING_DEPTH
                .saturating_sub(depth)
                .min(MAX_LABEL_CONTAINER_LEVELS);
            bounded_label(lt, budget)
        }
        _ => truncate_label(lt.as_str()),
    }
}

/// Header summary for a `Table` row: immediate field names only
/// (child rows carry the types), at most four, then `…`. Built
/// within [`MAX_LABEL_BYTES`] with balanced parens.
fn table_names_label(fields: &[ColumnSpec]) -> String {
    const PRE: &str = "table(";
    let mut avail = MAX_LABEL_BYTES - PRE.len() - 1;
    let mut out = String::from(PRE);
    let mut shown = 0usize;
    let mut truncated = fields.len() > 4;
    let mut marker_added = false;
    for (i, field) in fields.iter().take(4).enumerate() {
        // Reserve the `, …` marker whenever more fields follow, so
        // unshown fields are never silently dropped without it.
        let reserve = if i + 1 < fields.len() {
            2 + ELLIPSIS.len()
        } else {
            0
        };
        let sep = if shown == 0 { "" } else { ", " };
        if sep.len() + field.name.len() > avail.saturating_sub(reserve) {
            truncated = true;
            if shown == 0 {
                if avail >= ELLIPSIS.len() {
                    out.push_str(ELLIPSIS);
                    marker_added = true;
                }
            } else if avail >= sep.len() + ELLIPSIS.len() {
                out.push_str(sep);
                out.push_str(ELLIPSIS);
                marker_added = true;
            }
            break;
        }
        out.push_str(sep);
        out.push_str(&field.name);
        avail -= sep.len() + field.name.len();
        shown += 1;
    }
    if truncated && !marker_added && shown > 0 && avail >= 2 + ELLIPSIS.len() {
        out.push_str(", ");
        out.push_str(ELLIPSIS);
    }
    out.push(')');
    out
}

/// Label with at most `budget` container expansions, at most
/// [`MAX_LABEL_BYTES`] bytes, and always balanced parens: each
/// segment is bounded by the remaining byte budget (suffixes for
/// closing parens are reserved by construction), deeper containers
/// render their `kind(...)` placeholder (mirrors the markdown
/// renderer's `type_label`), and a segment that cannot fit whole
/// collapses to `…` rather than being cut mid-token. Inner tables
/// show at most four `name: type` fields, then `…`, like the header
/// summary.
fn bounded_label(lt: &LogicalType, budget: usize) -> String {
    label_within(lt, budget, MAX_LABEL_BYTES)
}

fn label_within(lt: &LogicalType, budget: usize, max: usize) -> String {
    match lt {
        LogicalType::List { .. } if budget == 0 => placeholder_within(max, "list(...)"),
        LogicalType::List { element } => {
            const PRE: &str = "list(";
            if max <= PRE.len() + 1 {
                return ellipsis_within(max);
            }
            format!(
                "{PRE}{})",
                label_within(element, budget - 1, max - PRE.len() - 1)
            )
        }
        LogicalType::Map { .. } if budget == 0 => placeholder_within(max, "map(...)"),
        LogicalType::Map { value, nullable } => {
            const PRE: &str = "map(utf8, ";
            let suffix = if *nullable { "?)" } else { ")" };
            if max <= PRE.len() + suffix.len() {
                return ellipsis_within(max);
            }
            format!(
                "{PRE}{}{suffix}",
                label_within(value, budget - 1, max - PRE.len() - suffix.len())
            )
        }
        LogicalType::Table { .. } if budget == 0 => placeholder_within(max, "table(...)"),
        LogicalType::Table { fields } => table_label_within(fields, budget, max),
        _ => {
            let s = lt.as_str();
            if s.len() <= max {
                s
            } else {
                ellipsis_within(max)
            }
        }
    }
}

fn table_label_within(fields: &[ColumnSpec], budget: usize, max: usize) -> String {
    const PRE: &str = "table(";
    if max <= PRE.len() + 1 {
        return ellipsis_within(max);
    }
    let mut avail = max - PRE.len() - 1;
    // A non-empty table that cannot even hold `…` collapses to the
    // bare ellipsis rather than misrepresenting itself as `table()`.
    if !fields.is_empty() && avail < ELLIPSIS.len() {
        return ellipsis_within(max);
    }
    let mut out = String::from(PRE);
    let mut shown = 0usize;
    let mut truncated = fields.len() > 4;
    let mut marker_added = false;
    for (i, field) in fields.iter().take(4).enumerate() {
        // Reserve the `, …` marker whenever more fields follow, so
        // unshown fields are never silently dropped without it.
        let reserve = if i + 1 < fields.len() {
            2 + ELLIPSIS.len()
        } else {
            0
        };
        let avail_for_field = avail.saturating_sub(reserve);
        let sep = if shown == 0 { "" } else { ", " };
        let name_prefix = format!("{}: ", field.name);
        if sep.len() + name_prefix.len() + ELLIPSIS.len() > avail_for_field {
            truncated = true;
            if shown == 0 {
                if avail >= ELLIPSIS.len() {
                    out.push_str(ELLIPSIS);
                    marker_added = true;
                }
            } else if avail >= sep.len() + ELLIPSIS.len() {
                out.push_str(sep);
                out.push_str(ELLIPSIS);
                marker_added = true;
            }
            break;
        }
        let inner_budget = avail_for_field - sep.len() - name_prefix.len();
        let inner = label_within(&field.logical_type, budget - 1, inner_budget);
        out.push_str(sep);
        out.push_str(&name_prefix);
        out.push_str(&inner);
        avail -= sep.len() + name_prefix.len() + inner.len();
        shown += 1;
    }
    if truncated && !marker_added && shown > 0 && avail >= 2 + ELLIPSIS.len() {
        out.push_str(", ");
        out.push_str(ELLIPSIS);
    }
    out.push(')');
    out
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
                    format!("table(… max depth {} …)", MAX_NESTING_DEPTH)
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

        // Wide inner tables stay within the byte budget with
        // balanced parens (no mid-token byte chop): later fields
        // collapse to `…` when the budget runs out.
        let wide = LogicalType::Map {
            value: Box::new(LogicalType::Table {
                fields: ["a", "b", "c", "d"]
                    .iter()
                    .map(|n| {
                        ColumnSpec::new_without_description(
                            *n,
                            LogicalType::TimestampNanosUtc,
                            true,
                        )
                    })
                    .collect(),
            }),
            nullable: false,
        };
        let label = bounded_label(&wide, 3);
        assert!(label.len() <= MAX_LABEL_BYTES, "bounded: {label}");
        assert_eq!(
            label.matches('(').count(),
            label.matches(')').count(),
            "balanced: {label}"
        );
        assert!(
            label.contains("timestamp_nanos_utc"),
            "first field type: {label}"
        );
        assert!(label.contains('…'), "later fields ellipsized: {label}");
    }

    #[test]
    fn table_labels_reserve_ellipsis_marker() {
        // The first field nearly fills the budget: the second field
        // must still be acknowledged with `…`, not silently dropped
        // (a 2-column table misrendered as a 1-column table).
        let tricky = LogicalType::Map {
            value: Box::new(LogicalType::Table {
                fields: vec![
                    ColumnSpec::new_without_description(
                        "created_at_timestamp",
                        LogicalType::DurationMicros,
                        true,
                    ),
                    ColumnSpec::new_without_description("user_id", LogicalType::UInt64, true),
                ],
            }),
            nullable: false,
        };
        let label = bounded_label(&tricky, 3);
        assert!(label.len() <= MAX_LABEL_BYTES, "bounded: {label}");
        assert_eq!(
            label.matches('(').count(),
            label.matches(')').count(),
            "balanced: {label}"
        );
        assert!(
            label.contains("created_at_timestamp"),
            "first field shown: {label}"
        );
        assert!(label.contains('…'), "omission marked: {label}");

        // Five 10-char names: the fourth field cannot fit alongside
        // the reserved marker, so three names + `…` render.
        let five: Vec<ColumnSpec> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|c| ColumnSpec::new_without_description(c.repeat(10), LogicalType::Utf8, true))
            .collect();
        let header = table_names_label(&five);
        assert!(header.len() <= MAX_LABEL_BYTES, "bounded: {header}");
        assert_eq!(
            header.matches('(').count(),
            header.matches(')').count(),
            "balanced: {header}"
        );
        assert!(header.contains('…'), "fifth field marked: {header}");

        // Tiny budgets collapse a non-empty table to the bare
        // ellipsis, never an empty-looking `table()`.
        let one = vec![ColumnSpec::new_without_description(
            "x",
            LogicalType::Utf8,
            true,
        )];
        assert_eq!(table_label_within(&one, 3, 8), "…");
        assert_eq!(table_label_within(&one, 3, 9), "…");
        assert_eq!(table_label_within(&[], 3, 8), "table()");
    }

    #[test]
    fn tiny_label_budgets_collapse_to_ellipsis_or_empty() {
        // Budgets below the ellipsis width (3 bytes) collapse to the
        // empty string rather than a partial multi-byte char.
        assert_eq!(ellipsis_within(2), "");
        assert_eq!(label_within(&LogicalType::Utf8, 3, 2), "");
        assert_eq!(table_label_within(&[], 3, 2), "");

        // A container whose `kind(` prefix alone fills the budget
        // collapses to `…` (or empty when even that cannot fit).
        let list = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        assert_eq!(label_within(&list, 1, 6), "…");
        assert_eq!(label_within(&list, 1, 2), "");

        // Header summary: a first field name longer than the whole
        // budget is acknowledged with `…` alone, never dropped
        // silently or cut mid-token.
        let long_first = vec![ColumnSpec::new_without_description(
            "n".repeat(50),
            LogicalType::Utf8,
            true,
        )];
        assert_eq!(table_names_label(&long_first), "table(…)");
        assert_eq!(
            label_within(&LogicalType::Table { fields: long_first }, 3, 56),
            "table(…)"
        );

        // More than four short fields all fit: the marker for the
        // unshown fifth field is appended after the loop.
        let five_short: Vec<ColumnSpec> = (0..5)
            .map(|i| ColumnSpec::new_without_description(format!("f{i}"), LogicalType::Utf8, true))
            .collect();
        let label = table_label_within(&five_short, 3, MAX_LABEL_BYTES);
        assert!(label.ends_with(", …)"), "fifth field marked: {label}");
        assert_eq!(
            label.matches(": utf8").count(),
            4,
            "four fields shown: {label}"
        );
    }
}
