//! Markdown table export: [`crate::TableSchema`] to a single
//! flattened table.
//!
//! One row per node; nested `Table` columns flatten to dot-paths
//! (`` `address`.`street` ``). Container rows keep the struct-level
//! description and nullability; leaves carry full paths. Docs-only output
//! (like [`crate::schema_to_svg`]): never fingerprinted or
//! sealed. Infallible and bounded by [`crate::MAX_NESTING_DEPTH`]:
//! tables nested deeper render a `` `table(...)` `` placeholder row instead
//! of recursing, so this is safe on unvalidated over-depth inputs.
//!
//! Cell encoding (GFM §4.10 Tables, CommonMark §6.1 Code Spans):
//! path segments and types render as code spans. Table row splitting runs
//! *before* inline code-span parsing, so a bare `|` inside backticks still
//! splits the cell — pipes are escaped as `\|` (the table parser strips the
//! backslash before code-span parsing, rendering a literal `|`). The fence
//! grows past any backtick run in the content, and a single space pads both
//! sides when the content starts/ends with a backtick or is space-wrapped.
//! Newlines normalize to spaces so rows stay single-line. Content containing
//! `\|` (backslash immediately before a pipe), or empty content, cannot be
//! represented safely with backslash escapes and falls back to
//! `<code>...</code>` with every ASCII punctuation byte entity-encoded
//! (`&#NN;`): inline `<code>` does NOT disable CommonMark inline parsing, so
//! a raw `\` would escape the `&` of `&#124;` (§2.4) and `*_[`` etc. would
//! format instead of showing verbatim. With all punctuation encoded, only
//! alphanumerics and whitespace remain, none of which Markdown touches.
//! Descriptions are GFM prose with backtick code spans: prose runs are
//! HTML-escaped (`&`, `<`, `>`), `\` doubled, `|` as `&#124;`, newlines as
//! `<br />`; span contents render through the same table-safe `code()`, so a
//! backticked `a|b` stays verbatim instead of degrading to `a&#124;b` (code
//! spans never decode entities). Unmatched backticks are entity-encoded, so
//! no literal pipe or raw newline ever reaches the table scanner.

use crate::{ColumnSpec, LogicalType, TableSchema, MAX_NESTING_DEPTH};

/// Render `schema` as a GitHub/HuggingFace-flavored markdown table with
/// `Path | Type | Nullability | Description` columns.
///
/// If `schema.description` is present and non-blank (after trimming), it is
/// emitted as sanitized prose above the table followed by a blank line;
/// `None`, empty, or whitespace-only renders just the table. Sanitized,
/// never verbatim: HTML is escaped, CRs normalized, and line-leading
/// fenced-code openers neutralized, so no description content can swallow
/// the following GFM table or inject raw HTML/script.
/// Column descriptions are per-cell prose (see below); `None`/blank renders
/// an empty cell.
///
/// Description contract: the cell is GFM prose with backtick code spans.
/// Text outside spans is markdown prose (emphasis/links active), escaped for
/// table safety; text inside matched backtick spans renders verbatim through
/// the same table-safe code-span encoder as paths and types. Unmatched
/// backticks are shown literally (`&#96;`).
pub fn schema_to_markdown(schema: &TableSchema) -> String {
    let mut out = String::new();
    if let Some(desc) = schema
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&sanitize_prose(desc));
        out.push_str("\n\n");
    }
    out.push_str("| Path | Type | Nullability | Description |\n| --- | --- | --- | --- |\n");
    let mut path: Vec<&str> = Vec::new();
    render_cols(&schema.columns, &mut path, 0, &mut out);
    out
}

fn render_cols<'a>(
    cols: &'a [ColumnSpec],
    path: &mut Vec<&'a str>,
    depth: usize,
    out: &mut String,
) {
    for c in cols {
        path.push(c.name.as_str());
        let nullability = if c.nullable { "nullable" } else { "required" };
        match &c.logical_type {
            LogicalType::Table { .. } if depth + 1 > MAX_NESTING_DEPTH => {
                // Safety net for unvalidated over-depth inputs (sealed
                // schemas can't reach this: `seal()` rejects them). Real
                // path, placeholder type, no recursion into children.
                row(
                    out,
                    &dot_path(path),
                    &code("table(...)"),
                    nullability,
                    c.description
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(""),
                );
            }
            lt => {
                row(
                    out,
                    &dot_path(path),
                    &code(&type_label(lt, MAX_NESTING_DEPTH - depth)),
                    nullability,
                    c.description
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(""),
                );
                if let LogicalType::Table { fields } = lt {
                    render_cols(fields, path, depth + 1, out);
                }
            }
        }
        path.pop();
    }
}

fn row(out: &mut String, path_cell: &str, ty_cell: &str, nullability: &str, desc: &str) {
    out.push_str(&format!(
        "| {path_cell} | {ty_cell} | {nullability} | {} |\n",
        esc_mixed(desc)
    ));
}

/// Type summary with a schema-relative budget: nested tables consume one
/// level each, so summaries stay exact up to [`MAX_NESTING_DEPTH`] instead of
/// inheriting [`as_str`](LogicalType::as_str)'s root-relative truncation.
/// Scalars delegate to `as_str` (no nesting, always exact).
fn type_label(lt: &LogicalType, budget: usize) -> String {
    match lt {
        LogicalType::Table { .. } if budget == 0 => "table(...)".into(),
        LogicalType::Table { fields } => {
            let inner: Vec<String> = fields
                .iter()
                .map(|f| format!("{}: {}", f.name, type_label(&f.logical_type, budget - 1)))
                .collect();
            format!("table({})", inner.join(", "))
        }
        LogicalType::List { .. } if budget == 0 => "list(...)".into(),
        LogicalType::List { element } => {
            format!("list({})", type_label(element, budget - 1))
        }
        LogicalType::Map { .. } if budget == 0 => "map(...)".into(),
        LogicalType::Map { value, nullable } => {
            let inner = type_label(value, budget - 1);
            if *nullable {
                format!("map(utf8, {inner}?)")
            } else {
                format!("map(utf8, {inner})")
            }
        }
        _ => lt.as_str(),
    }
}

/// Dot-joined, individually code-spanned path segments.
fn dot_path(segments: &[&str]) -> String {
    segments
        .iter()
        .map(|s| code(s))
        .collect::<Vec<_>>()
        .join(".")
}

/// GFM-table-safe code span.
///
/// Normalizes `\r\n`/`\r`/`\n` to spaces, escapes `|` as `\|`, grows the
/// backtick fence past any backtick run, and pads with a single space per
/// CommonMark §6.1 when the content starts/ends with a backtick or is
/// space-wrapped. Falls back to `<code>...</code>` HTML when the normalized
/// content is empty or contains `\|` (where backslash-escape counting would
/// otherwise produce an even-backslash split). The fallback entity-encodes
/// every ASCII punctuation byte: inline `<code>` does not disable CommonMark
/// inline parsing, so a raw `\` would escape the `&` of `&#124;` (§2.4) and
/// `*_[` etc. would format instead of showing verbatim.
fn code(s: &str) -> String {
    let norm = s.replace("\r\n", " ").replace(['\r', '\n'], " ");
    if norm.is_empty() || norm.contains("\\|") {
        let mut h = String::with_capacity(norm.len());
        for c in norm.chars() {
            if c.is_ascii_punctuation() {
                h.push_str(&format!("&#{};", c as u32));
            } else {
                h.push(c);
            }
        }
        return format!("<code>{h}</code>");
    }
    let escaped = norm.replace('|', "\\|");
    let mut fence = String::from("`");
    while escaped.contains(&fence) {
        fence.push('`');
    }
    let needs_pad = escaped.starts_with('`')
        || escaped.ends_with('`')
        || (escaped.starts_with(' ')
            && escaped.ends_with(' ')
            && escaped.bytes().any(|b| b != b' '));
    if needs_pad {
        format!("{fence} {escaped} {fence}")
    } else {
        format!("{fence}{escaped}{fence}")
    }
}

/// Standalone prose block (schema description): HTML-escaped, CRs
/// normalized, and line-leading fenced-code openers (```/~~~, up to 3
/// ASCII-space indent per CommonMark §4.5) entity-neutralized — each fence
/// char becomes `&#96;`/`&#126;` — so an unclosed fence can never swallow
/// the table that follows and `<!--`/`<script>` can never pass through
/// raw. Emphasis/links stay active — this is prose, not a code block —
/// but block structure around it is inert.
fn sanitize_prose(s: &str) -> String {
    let norm = s.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(norm.len());
    for (i, line) in norm.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let stripped = line
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        // ASCII spaces only: a `\t` counts as indent 0, so tab-indented
        // lines (indented code, where `\` is literal) are left untouched.
        let indent = stripped.bytes().take_while(|&b| b == b' ').count();
        let rest = &stripped[indent..];
        if indent <= 3 && (rest.starts_with("```") || rest.starts_with("~~~")) {
            let fence = rest.as_bytes()[0];
            let run = rest.bytes().take_while(|&b| b == fence).count();
            let entity = if fence == b'`' { "&#96;" } else { "&#126;" };
            out.push_str(&stripped[..indent]);
            for _ in 0..run {
                out.push_str(entity);
            }
            out.push_str(&rest[run..]);
        } else {
            out.push_str(&stripped);
        }
    }
    out
}

/// Prose-cell escaping: no literal `|` or raw newline may reach the GFM
/// table scanner. `&`/`<`/`>` are HTML-escaped, `\` doubled so a literal
/// backslash survives inline parsing, `|` becomes `&#124;` (safe regardless
/// of preceding backslash parity), newlines become `<br />`.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
        .replace('|', "&#124;")
        .replace("\r\n", "<br />")
        .replace(['\r', '\n'], "<br />")
}

/// Description cell: GFM prose with backtick code spans. Matched spans
/// (CommonMark maximal-run pairing) render through [`code()`] so `&`, `<`,
/// `>`, `\`, `|` inside stay verbatim — entity-escaping them would leak
/// `&lt;`/`&#124;` literally, since code spans never decode entities.
/// Unmatched backtick runs are entity-encoded (`&#96;`); everything else is
/// [`esc()`] prose.
fn esc_mixed(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s.as_bytes()[i] == b'`' {
            let mut j = i;
            while j < s.len() && s.as_bytes()[j] == b'`' {
                j += 1;
            }
            let fence_len = j - i;
            let mut k = j;
            let mut found = None;
            while k < s.len() {
                if s.as_bytes()[k] == b'`' {
                    let mut l = k;
                    while l < s.len() && s.as_bytes()[l] == b'`' {
                        l += 1;
                    }
                    if l - k == fence_len {
                        found = Some((k, l));
                        break;
                    }
                    k = l;
                } else {
                    k += s[k..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            match found {
                Some((k, l)) => {
                    out.push_str(&code(&s[j..k]));
                    i = l;
                }
                None => {
                    for _ in 0..fence_len {
                        out.push_str("&#96;");
                    }
                    i = j;
                }
            }
        } else {
            let mut j = i;
            while j < s.len() && s.as_bytes()[j] != b'`' {
                j += s[j..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            }
            out.push_str(&esc(&s[i..j]));
            i = j;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(name: &str, lt: LogicalType, nullable: bool, desc: &str) -> ColumnSpec {
        ColumnSpec::new(name, lt, nullable, desc)
    }

    #[test]
    fn flat_and_nested_nodes_flatten_to_dot_paths() {
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                col("a", LogicalType::Utf8, false, "A."),
                col(
                    "t",
                    LogicalType::Table {
                        fields: vec![col("b", LogicalType::Int64, true, "B.")],
                    },
                    true,
                    "T.",
                ),
            ],
        };
        assert_eq!(
            schema_to_markdown(&schema),
            "| Path | Type | Nullability | Description |\n\
             | --- | --- | --- | --- |\n\
             | `a` | `utf8` | required | A. |\n\
             | `t` | `table(b: int64)` | nullable | T. |\n\
             | `t`.`b` | `int64` | nullable | B. |\n"
        );
    }

    #[test]
    fn map_columns_render_their_value_type() {
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                true,
                "L.",
            )],
        };
        let md = schema_to_markdown(&schema);
        assert!(
            md.contains("| `languages` | `map(utf8, uint64)` | nullable | L. |\n"),
            "got:\n{md}"
        );
        // Over-budget nesting truncates instead of recursing forever.
        assert_eq!(type_label(&schema.columns[0].logical_type, 0), "map(...)");
        // Optional values keep their `?` marker (never silently dropped).
        assert_eq!(
            type_label(
                &LogicalType::Map {
                    value: Box::new(LogicalType::UInt64),
                    nullable: true,
                },
                4
            ),
            "map(utf8, uint64?)"
        );
    }

    #[test]
    fn prose_cells_escape_pipes_and_newlines() {
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col("a", LogicalType::Utf8, true, "one of a|b\nsecond line")],
        };
        let md = schema_to_markdown(&schema);
        assert!(
            md.contains("| `a` | `utf8` | nullable | one of a&#124;b<br />second line |\n"),
            "got:\n{md}"
        );
    }

    #[test]
    fn prose_cells_escape_backslash_pipe_without_splitting() {
        // `esc` must not turn `\|` into `\\|` (even backslashes + bare pipe
        // splits the GFM row). Pipes become entities; the literal backslash
        // is doubled so inline parsing restores it.
        assert_eq!(esc("regex a\\|b"), "regex a\\\\&#124;b");
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col("a", LogicalType::Utf8, true, "regex a\\|b")],
        };
        let md = schema_to_markdown(&schema);
        assert!(
            md.contains("| `a` | `utf8` | nullable | regex a\\\\&#124;b |\n"),
            "got:\n{md}"
        );
        let row = md.lines().nth(2).expect("data row");
        assert_eq!(row.matches('|').count(), 5, "got:\n{md}");
    }

    #[test]
    fn code_cells_escape_pipes_and_grow_past_backticks() {
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                col("a|b", LogicalType::Utf8, true, "Pipe in name."),
                col("c`d", LogicalType::Utf8, true, "Backtick in name."),
            ],
        };
        let md = schema_to_markdown(&schema);
        // GFM splits rows before parsing code spans, so pipes escape even
        // inside backticks; the table parser strips the backslash first.
        assert!(md.contains("| `a\\|b` |"), "got:\n{md}");
        // Fence grows past the backtick run.
        assert!(md.contains("| ``c`d`` |"), "got:\n{md}");
    }

    #[test]
    fn code_cells_handle_custom_params_with_pipe_and_newline() {
        // Sealed-valid `Custom` params carry zero character constraints, so
        // the converter must survive `|` and `\n` in type summaries.
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col(
                "c",
                LogicalType::custom_with_params("tag", [("allow", "a|b\nc")]),
                true,
                "Custom.",
            )],
        };
        let md = schema_to_markdown(&schema);
        let row: &str = md.lines().nth(2).expect("data row");
        // Structural pipes: leading, 3 separators, trailing. The escaped
        // `\|` inside the code span adds one literal `|` char, so strip
        // escaped pipes first: 5 structural must remain. Any unescaped
        // pipe would survive the strip and push the count past 5.
        assert_eq!(row.replace("\\|", "").matches('|').count(), 5, "got:\n{md}");
        assert!(
            row.contains("a\\|b c"),
            "newline normalized, pipe escaped, got:\n{md}"
        );
    }

    #[test]
    fn code_span_padding_and_empty_fallback() {
        // Leading/trailing backticks need space padding (CommonMark §6.1),
        // otherwise fence runs merge and the span never closes.
        assert_eq!(code("`a"), "`` `a ``");
        assert_eq!(code("a`"), "`` a` ``");
        assert_eq!(code("`"), "`` ` ``");
        // Empty content cannot be a backtick span: HTML fallback.
        assert_eq!(code(""), "<code></code>");
        // Space-wrapped content pads so the strip rule preserves it.
        assert_eq!(code(" a "), "`  a  `");
        // Backslash-before-pipe cannot use backslash escapes safely: every
        // ASCII punctuation byte is entity-encoded, so no raw `\` survives
        // to escape the `&` of `&#124;` (CommonMark §2.4) and no `*_[` etc.
        // survives to format inside the inline `<code>`.
        assert_eq!(code("a\\|b"), "<code>a&#92;&#124;b</code>");
        // Regex-style punctuation: zero unescaped backslashes or Markdown
        // delimiters survive inside `<code>...</code>`.
        assert_eq!(
            code("pat=\\.htm\\|*\\.txt"),
            "<code>pat&#61;&#92;&#46;htm&#92;&#124;&#42;&#92;&#46;txt</code>"
        );
        // Raw newlines normalize to spaces, never fracturing the row.
        assert_eq!(code("a\nb"), "`a b`");
    }

    #[test]
    fn descriptions_keep_backticked_spans_verbatim() {
        // `&`, `<`, `>`, `|` inside matched spans must stay verbatim:
        // entity-escaping them would leak `&lt;`/`&#124;` literally,
        // since code spans never decode entities.
        let schema = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col(
                "a",
                LogicalType::Utf8,
                true,
                "Format `<YYYY-MM-DD>` or `a|b`.",
            )],
        };
        let md = schema_to_markdown(&schema);
        let row = md.lines().nth(2).expect("data row");
        assert_eq!(row.replace("\\|", "").matches('|').count(), 5, "got:\n{md}");
        assert!(row.contains("`<YYYY-MM-DD>`"), "span verbatim, got:\n{md}");
        assert!(row.contains("`a\\|b`"), "pipe escaped in span, got:\n{md}");
        assert!(!row.contains("&lt;YYYY"), "no entity leak, got:\n{md}");

        // Unmatched backticks render literally, never opening a span.
        assert_eq!(esc_mixed("a ` b"), "a &#96; b");
        assert_eq!(esc_mixed("``x"), "&#96;&#96;x");
    }

    #[test]
    fn optional_descriptions_render_empty_cell_and_header() {
        // `None` field description renders an empty cell (still 5 pipes).
        let schema = TableSchema {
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
        let md = schema_to_markdown(&schema);
        let row = md.lines().nth(2).expect("data row");
        assert_eq!(row.matches('|').count(), 5, "got:\n{md}");
        assert!(row.ends_with("|  |"), "empty desc cell, got:\n{md}");

        // `Some` schema description renders as prose above the table.
        let with_schema_desc = TableSchema {
            description: Some("Schema docs.".into()),
            ..schema.clone()
        };
        let md = schema_to_markdown(&with_schema_desc);
        assert!(md.starts_with("Schema docs.\n\n"), "got:\n{md}");
        assert!(md.contains("| Path | Type | Nullability | Description |"));

        // Whitespace-only renders exactly like `None`: no blank paragraph.
        let blank = TableSchema {
            description: Some("  \n ".into()),
            ..with_schema_desc.clone()
        };
        assert_eq!(schema_to_markdown(&blank), schema_to_markdown(&schema));

        // Whitespace-only column descriptions render an empty cell, exactly
        // like an undocumented column (diverging would break the doc
        // contract and the SVG renderer, which treats blank as absent).
        let blank_col = TableSchema {
            description: None,
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "  \n ")],
            ..schema.clone()
        };
        assert_eq!(schema_to_markdown(&blank_col), schema_to_markdown(&schema));
    }

    #[test]
    fn exact_max_depth_renders_fully_over_depth_truncates() {
        fn deep_schema(depth: usize) -> TableSchema {
            let mut inner = LogicalType::Utf8;
            for i in (0..depth).rev() {
                inner = LogicalType::Table {
                    fields: vec![col(&format!("lvl{i}"), inner, true, "Deep.")],
                };
            }
            TableSchema {
                id: "deep".into(),
                version: "1".into(),
                description: None,
                order_significant: true,
                columns: vec![col("root", inner, true, "Root.")],
            }
        }
        let at_max = deep_schema(MAX_NESTING_DEPTH);
        let md = schema_to_markdown(&at_max);
        assert!(md.contains("`lvl15`"), "MAX depth must render fully");
        assert!(!md.contains("table(...)"), "MAX depth must not truncate");

        let over_max = deep_schema(MAX_NESTING_DEPTH + 1);
        let md = schema_to_markdown(&over_max);
        assert!(
            md.contains("table(...)"),
            "over-depth must render the placeholder"
        );
        assert!(
            !md.contains("lvl16"),
            "over-depth must not recurse into children, got:\n{md}"
        );
    }
}
