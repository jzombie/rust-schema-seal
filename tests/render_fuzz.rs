//! Adversarial render tests for `schema_to_svg` and `schema_to_markdown`.
//!
//! No `cargo-fuzz` needed: a fixed-seed `StdRng` generates hostile inputs
//! (pipes, backticks, backslashes, `&<>"`, CR/LF, unicode, empty strings,
//! deep nesting past `MAX_NESTING_DEPTH`) and asserts structural invariants
//! on every output. Deterministic by construction — same seed, same cases,
//! every run. Run: `cargo test --test render_fuzz`.

use rand::{rngs::StdRng, RngExt, SeedableRng};
use schema_seal::{schema_to_markdown, schema_to_svg, ColumnSpec, LogicalType, MAX_NESTING_DEPTH};
use std::collections::BTreeMap;

// Fixed seed: reproducible locally and in CI.
const SEED: u64 = 0x5eed_1eaf;
const ITERATIONS: usize = 500;

/// Hostile tokens that have broken docs renderers before.
const TOKENS: &[&str] = &[
    "|",
    "`",
    "``",
    "\\",
    "\\|",
    "&",
    "<",
    ">",
    "\"",
    "'",
    "\n",
    "\r\n",
    "\r",
    " ",
    "  ",
    ".",
    "..",
    ":",
    ",",
    "(",
    ")",
    "{",
    "}",
    "=",
    "!",
    "-",
    "a",
    "lvl",
    "é",
    "😀",
    "…",
    "table",
    "custom",
    "utf8",
    "</text>",
    "<script>alert(1)</script>",
    "&amp;",
    "&#124;",
    "<code>",
    "\t",
];

fn gen_string(rng: &mut StdRng, max_tokens: usize) -> String {
    let n = rng.random_range(0..=max_tokens);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(TOKENS[rng.random_range(0..TOKENS.len())]);
    }
    s
}

fn gen_custom(rng: &mut StdRng) -> LogicalType {
    let name = if rng.random_bool(0.5) {
        "tag".to_string()
    } else {
        gen_string(rng, 4)
    };
    let mut params = BTreeMap::new();
    for _ in 0..rng.random_range(0..=3) {
        params.insert(gen_string(rng, 3), gen_string(rng, 4));
    }
    LogicalType::Custom { name, params }
}

fn gen_scalar(rng: &mut StdRng) -> LogicalType {
    match rng.random_range(0..=8) {
        0 => LogicalType::Utf8,
        1 => LogicalType::Int64,
        2 => LogicalType::Boolean,
        3 => LogicalType::Decimal128 {
            precision: rng.random_range(1..=38),
            scale: rng.random_range(-38..=38),
        },
        4 => LogicalType::Float64,
        5 => LogicalType::Date32,
        6 => gen_custom(rng),
        7 => LogicalType::custom_with_params("tag", [("allow", "a|b")]),
        _ => LogicalType::LargeUtf8,
    }
}

fn gen_type(rng: &mut StdRng, depth: usize) -> LogicalType {
    // Bias toward nesting; allow 2 past MAX to exercise truncation.
    // All three containers nest: tables via fields, lists/maps via one
    // unnamed shared type (rendered inside a single leaf row).
    if depth <= MAX_NESTING_DEPTH + 1 && rng.random_bool(0.35) {
        return match rng.random_range(0..=2) {
            0 => {
                let n = rng.random_range(1..=3);
                let fields = (0..n).map(|_| gen_col(rng, depth + 1)).collect();
                LogicalType::Table { fields }
            }
            1 => LogicalType::List {
                element: Box::new(gen_type(rng, depth + 1)),
            },
            _ => LogicalType::Map {
                nullable: rng.random_bool(0.3),
                value: Box::new(gen_type(rng, depth + 1)),
            },
        };
    }
    gen_scalar(rng)
}

fn gen_col(rng: &mut StdRng, depth: usize) -> ColumnSpec {
    ColumnSpec::new_without_description(
        gen_string(rng, 4),
        gen_type(rng, depth),
        rng.random_bool(0.5),
    )
    .with_optional_description(gen_desc(rng))
}

/// Description variety: absent, empty/whitespace-only (treated as absent),
/// over-long (truncation path), hostile.
fn gen_desc(rng: &mut StdRng) -> Option<String> {
    match rng.random_range(0..=9) {
        0..=2 => None,
        3 => Some(["", "   ", "\n", " \t \n "][rng.random_range(0..4)].to_string()),
        4 => Some("x".repeat(rng.random_range(200..=500)) + &gen_string(rng, 3)),
        _ => Some(gen_string(rng, 5)),
    }
}

fn gen_schema(rng: &mut StdRng) -> schema_seal::TableSchema {
    let n = rng.random_range(0..=4);
    schema_seal::TableSchema {
        id: gen_string(rng, 3),
        version: "1".into(),
        description: gen_desc(rng),
        order_significant: rng.random_bool(0.5),
        columns: (0..n).map(|_| gen_col(rng, 0)).collect(),
    }
}

/// Nodes the markdown renderer emits rows for (mirrors its depth guard).
fn md_row_count(cols: &[ColumnSpec], depth: usize) -> usize {
    let mut n = 0;
    for c in cols {
        n += 1;
        if let LogicalType::Table { fields } = &c.logical_type {
            if depth < MAX_NESTING_DEPTH {
                n += md_row_count(fields, depth + 1);
            }
        }
    }
    n
}

fn assert_markdown_invariants(md: &str, schema: &schema_seal::TableSchema) {
    // Block-level safety lives or dies in the prose ABOVE the table: an
    // unclosed fence/comment there would swallow the table in GFM parsers.
    // (Inline `<script>` inside a table cell's code span is verbatim and
    // harmless — cells can never carry raw newlines.) The real table header
    // is the LAST full header line: sanitized prose could echo the header
    // text, but cell encoding never emits raw newlines so no row can
    // fabricate one.
    assert!(!md.contains('\r'), "no raw CR anywhere, got:\n{md}");
    let all_lines: Vec<&str> = md.lines().collect();
    let header_idx = all_lines
        .iter()
        .rposition(|l| *l == "| Path | Type | Nullability | Description |")
        .expect("table header");
    for line in md.lines().take(header_idx) {
        // Sanitized prose carries no raw `<` at all (`&`/`<`/`>` are
        // escaped, fence runs are entity-encoded), so any `<` here is a
        // smuggled tag, comment, or fence-adjacent markup.
        assert!(
            !line.contains('<'),
            "no raw HTML in schema prose, got:\n{md}"
        );
        let fence = line.trim_start_matches(' ');
        let indent = line.len() - fence.len();
        assert!(
            !(indent <= 3 && (fence.starts_with("```") || fence.starts_with("~~~"))),
            "no fence-leading line to swallow the table, got:\n{md}"
        );
    }
    if schema
        .description
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        assert!(header_idx >= 1, "prose precedes table, got:\n{md}");
    }
    let table = &md[md
        .rfind("| Path | Type | Nullability | Description |")
        .expect("table header")..];
    assert!(
        table.starts_with(
            "| Path | Type | Nullability | Description |\n| --- | --- | --- | --- |\n"
        ),
        "header intact, got:\n{md}"
    );
    assert!(md.ends_with('\n'), "trailing newline, got:\n{md}");
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(
        lines.len(),
        2 + md_row_count(&schema.columns, 0),
        "one row per emitted node, got:\n{md}"
    );
    for row in lines.iter().skip(2) {
        assert!(!row.contains('\r'), "no raw CR, got:\n{md}");
        // Structural pipes: leading + 3 separators + trailing. Code-span
        // escapes (`\|`) and prose entities (`&#124;`) carry no literal
        // pipe, so strip escapes and exactly 5 must remain.
        assert_eq!(
            row.replace("\\|", "").matches('|').count(),
            5,
            "no unescaped pipe, got:\n{md}"
        );
        assert!(
            row.starts_with("| ") && row.ends_with(" |"),
            "cell walls, got:\n{md}"
        );
    }
    // Determinism.
    assert_eq!(md, &schema_to_markdown(schema));
}

/// Non-blank descriptions the SVG renderer emits (mirrors its depth guard:
// over-depth placeholder rows show their own desc, children are cut off).
fn svg_desc_count(cols: &[ColumnSpec], depth: usize) -> usize {
    let mut n = 0;
    for c in cols {
        if c.description
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            n += 1;
        }
        if let LogicalType::Table { fields } = &c.logical_type {
            if depth < MAX_NESTING_DEPTH {
                n += svg_desc_count(fields, depth + 1);
            }
        }
    }
    n
}

fn assert_svg_invariants(svg: &str, schema: &schema_seal::TableSchema) {
    assert!(svg.starts_with("<svg"), "opens with <svg, got:\n{svg}");
    assert!(svg.ends_with("</svg>\n"), "closes, got:\n{svg}");
    // No raw control bytes anywhere: all text emission normalizes `\r`.
    assert!(!svg.contains('\r'), "no raw CR, got:\n{svg}");
    assert_eq!(
        svg.matches("<text").count(),
        svg.matches("</text>").count(),
        "balanced text elements, got:\n{svg}"
    );
    assert_eq!(
        svg.matches("<g>").count(),
        svg.matches("</g>").count(),
        "balanced groups, got:\n{svg}"
    );
    assert_eq!(
        svg.matches("<title").count(),
        svg.matches("</title>").count(),
        "balanced titles, got:\n{svg}"
    );
    // One tooltip + one visible `desc` line per rendered non-blank
    // description; `None`/empty/whitespace-only render neither.
    // (`<title id="title">` is the document title, so count the `<title>`
    // prefix form.)
    let want = svg_desc_count(&schema.columns, 0);
    assert_eq!(
        svg.matches("<title>").count(),
        want,
        "one <title> per description, got:\n{svg}"
    );
    assert_eq!(
        svg.matches("class=\"desc\"").count(),
        want,
        "one visible desc line per description, got:\n{svg}"
    );
    // `<desc>` carries the full schema description: escaped, never raw.
    let desc_body = svg
        .split("<desc id=\"desc\">")
        .nth(1)
        .expect("desc")
        .split("</desc>")
        .next()
        .expect("balanced");
    assert!(!desc_body.contains('<'), "desc escaped, got:\n{svg}");
    // Schema subtitle present iff the description is non-blank, bounded.
    let documented = schema
        .description
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let subtitles: Vec<&str> = svg
        .lines()
        .filter(|l| l.contains("y=\"74\" class=\"sub\""))
        .collect();
    assert_eq!(
        subtitles.len(),
        usize::from(documented),
        "subtitle iff documented, got:\n{svg}"
    );
    for line in subtitles {
        assert!(line.len() < 1024, "subtitle bounded, got:\n{svg}");
    }
    for part in svg.split("<title>").skip(1) {
        let body = &part[..part.find("</title>").expect("balanced")];
        assert!(!body.contains('<'), "title escaped, got:\n{svg}");
    }
    // Visible desc lines are width-budgeted single lines: bounded bytes no
    // matter how hostile or long the input description is.
    for line in svg.lines() {
        if line.contains("class=\"desc\"") {
            assert!(line.len() < 1024, "desc line bounded, got:\n{svg}");
        }
    }
    // Layout never blows up: total size stays well under a megabyte for
    // fuzz-scale inputs.
    assert!(svg.len() < 1_000_000, "svg bounded, got len {}", svg.len());
    // Every `&` must be a known entity; a raw `&`, `<` smuggled through
    // escaping would break XML parsing downstream.
    let b = svg.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'&' {
            let rest = &svg[i..];
            assert!(
                rest.starts_with("&amp;")
                    || rest.starts_with("&lt;")
                    || rest.starts_with("&gt;")
                    || rest.starts_with("&quot;"),
                "unescaped & at byte {i}, got:\n{svg}"
            );
        }
        i += 1;
    }
    assert!(
        !svg.contains("</text><script>"),
        "injection escaped, got:\n{svg}"
    );
}

#[test]
fn hostile_inputs_keep_both_renderers_structural() {
    let mut rng = StdRng::seed_from_u64(SEED);
    for _ in 0..ITERATIONS {
        let schema = gen_schema(&mut rng);
        let md = schema_to_markdown(&schema);
        assert_markdown_invariants(&md, &schema);
        let svg = schema_to_svg(&schema);
        assert_svg_invariants(&svg, &schema);
        // Determinism.
        assert_eq!(svg, schema_to_svg(&schema));
    }
}

#[test]
fn injection_probe_is_escaped_not_executed() {
    let evil = "</text><script>alert(1)</script>";
    let schema = schema_seal::TableSchema {
        id: evil.into(),
        version: "1".into(),
        description: Some(evil.into()),
        order_significant: true,
        columns: vec![ColumnSpec::new(
            evil,
            LogicalType::custom_with_params("tag", [("k", "</text>&\"|")]),
            true,
            evil,
        )],
    };
    let svg = schema_to_svg(&schema);
    assert_svg_invariants(&svg, &schema);
    assert!(svg.contains("&lt;/text&gt;"), "escaped, got:\n{svg}");
    assert!(
        !svg.contains("<script>alert"),
        "no raw injection, got:\n{svg}"
    );

    let md = schema_to_markdown(&schema);
    assert_markdown_invariants(&md, &schema);
    // Schema prose is sanitized: no raw injection above the table.
    // (Column name/type code spans keep raw `<` verbatim by design —
    // backtick spans render literally — so scope this to pre-table prose.)
    let header_idx = md
        .lines()
        .collect::<Vec<_>>()
        .iter()
        .rposition(|l| *l == "| Path | Type | Nullability | Description |")
        .expect("header");
    let prose = md.lines().take(header_idx).collect::<Vec<_>>().join("\n");
    assert!(!prose.contains("<script>alert"), "got:\n{md}");
    assert!(prose.contains("&lt;script&gt;"), "escaped, got:\n{md}");
    // Path/Type cells are code spans: raw `<` inside backticks renders
    // literally and is safe. The prose Description cell must escape.
    // (Header is no longer line 0 — schema prose precedes the table.)
    let row = md.lines().nth(header_idx + 2).expect("data row");
    let scrubbed = row.replace("\\|", "\u{0}");
    let cells: Vec<&str> = scrubbed.split('|').collect();
    assert_eq!(cells.len(), 6, "4 cells + leading/trailing, got:\n{md}");
    assert!(
        cells[4].contains("&lt;script&gt;") && !cells[4].contains("<script>"),
        "prose escaped, got:\n{md}"
    );
}

#[test]
fn schema_description_cannot_swallow_the_table() {
    // Unclosed fence + unclosed comment + script in one schema description:
    // the table below must survive intact in GFM parsers.
    let schema = schema_seal::TableSchema {
        id: "s".into(),
        version: "1".into(),
        description: Some("```rust\n<!--\n<script>alert(1)</script>".into()),
        order_significant: true,
        columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "A.")],
    };
    let md = schema_to_markdown(&schema);
    assert_markdown_invariants(&md, &schema);
    assert!(!md.contains("<script>"), "got:\n{md}");
    assert!(!md.contains("<!--"), "got:\n{md}");
    assert!(
        md.contains("&#96;&#96;&#96;rust"),
        "fence entity-neutralized, got:\n{md}"
    );
    assert!(
        md.contains("| `a` | `utf8` | nullable | A. |"),
        "table intact, got:\n{md}"
    );

    // Tilde fences and indented fences get the same treatment.
    for fence in ["~~~py", "   ```evil", "  ~~~evil"] {
        let schema = schema_seal::TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: Some(format!("{fence}\nbody")),
            order_significant: true,
            columns: vec![],
        };
        let md = schema_to_markdown(&schema);
        assert_markdown_invariants(&md, &schema);
        assert!(
            !md.lines().any(|l| {
                let t = l.trim_start_matches(' ');
                l.len() - t.len() <= 3 && (t.starts_with("```") || t.starts_with("~~~"))
            }),
            "neutralized {fence:?}, got:\n{md}"
        );
    }

    // A tab-indented fence opener is indented code (backslashes literal
    // there), so it must pass through untouched — no spurious `\` injected.
    // (Leading line present so `schema_to_markdown`'s trim keeps the tab.)
    let tabbed = schema_seal::TableSchema {
        id: "s".into(),
        version: "1".into(),
        description: Some("intro\n\t```rust\nbody".into()),
        order_significant: true,
        columns: vec![],
    };
    let md = schema_to_markdown(&tabbed);
    assert_markdown_invariants(&md, &tabbed);
    assert!(md.contains("\t```rust"), "tab line untouched, got:\n{md}");
    assert!(!md.contains("\\```"), "no backslash injected, got:\n{md}");
}

#[test]
fn empty_and_over_depth_inputs_terminate() {
    let empty = schema_seal::TableSchema {
        id: "e".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![],
    };
    assert_eq!(
        schema_to_markdown(&empty),
        "| Path | Type | Nullability | Description |\n| --- | --- | --- | --- |\n"
    );
    assert_svg_invariants(&schema_to_svg(&empty), &empty);

    // MAX + 2 nesting: must terminate with the placeholder, not recurse.
    let mut inner = LogicalType::Utf8;
    for i in (0..MAX_NESTING_DEPTH + 2).rev() {
        inner = LogicalType::Table {
            fields: vec![ColumnSpec::new(format!("lvl{i}"), inner, true, "D.")],
        };
    }
    let deep = schema_seal::TableSchema {
        id: "deep".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("root", inner, true, "R.")],
    };
    let md = schema_to_markdown(&deep);
    assert_markdown_invariants(&md, &deep);
    assert!(
        md.contains("table(...)"),
        "over-depth placeholder, got:\n{md}"
    );
    let svg = schema_to_svg(&deep);
    assert_svg_invariants(&svg, &deep);
    assert!(svg.contains("max depth"), "svg placeholder, got:\n{svg}");

    // MAX + 2 nested maps/lists: both renderers must terminate with a
    // capped placeholder inside the single leaf row, never recurse.
    let mut inner = LogicalType::Utf8;
    for i in (0..MAX_NESTING_DEPTH + 2).rev() {
        inner = if i % 2 == 0 {
            LogicalType::Map {
                nullable: false,
                value: Box::new(inner),
            }
        } else {
            LogicalType::List {
                element: Box::new(inner),
            }
        };
    }
    let deep_map = schema_seal::TableSchema {
        id: "deep_map".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("root", inner, true, "R.")],
    };
    let md = schema_to_markdown(&deep_map);
    assert_markdown_invariants(&md, &deep_map);
    assert!(
        md.contains("map(...)") || md.contains("list(...)"),
        "over-depth container placeholder, got:\n{md}"
    );
    let svg = schema_to_svg(&deep_map);
    assert_svg_invariants(&svg, &deep_map);
    // The SVG label caps visible container levels with an explicit
    // `kind(...)` placeholder (balanced parens), never a mid-token
    // byte cut that hides the placeholder.
    assert!(
        svg.contains("map(...)") || svg.contains("list(...)"),
        "svg capped container label, got:\n{svg}"
    );
    assert!(
        svg.contains("map(utf8, list(map(utf8, list(...))))"),
        "svg bounded container label, got:\n{svg}"
    );
}

#[test]
fn huge_descriptions_stay_layout_bounded() {
    // 10k-char hostile descriptions (newlines, markup, multibyte) must not
    // blow up the layout: visible lines stay single-line + truncated, the
    // viewBox height depends only on structure, never on text length.
    let huge = format!(
        "D{}{}{}<script>&\"'\n\r\né😀",
        "x".repeat(10_000),
        "</text>",
        "y".repeat(1_000)
    );
    let mk = |desc: Option<String>| schema_seal::TableSchema {
        id: "h".into(),
        version: "1".into(),
        description: desc.clone(),
        order_significant: true,
        columns: vec![
            ColumnSpec::new_without_description("a", LogicalType::Utf8, true)
                .with_optional_description(desc.clone()),
            ColumnSpec::new(
                "t",
                LogicalType::Table {
                    fields: vec![ColumnSpec::new_without_description(
                        "f",
                        LogicalType::Int64,
                        true,
                    )
                    .with_optional_description(desc.clone())],
                },
                true,
                "Short.",
            ),
        ],
    };
    let short = mk(Some("Short.".into()));
    let big = mk(Some(huge.clone()));
    let svg_short = schema_to_svg(&short);
    let svg_big = schema_to_svg(&big);
    assert_svg_invariants(&svg_short, &short);
    assert_svg_invariants(&svg_big, &big);
    for svg in [&svg_short, &svg_big] {
        assert!(!svg.contains("<script>"), "escaped, got:\n{svg}");
        assert!(!svg.contains("</text><"), "escaped, got:\n{svg}");
    }
    // Same structure → same height: text length never moves layout.
    // (Physical line counts differ — multi-line tooltip text keeps its raw
    // newlines — so compare the viewBox instead.)
    let viewbox = |svg: &str| svg.lines().next().expect("first line").to_string();
    assert_eq!(viewbox(&svg_short), viewbox(&svg_big));
    // Visible lines truncated to one line; the tooltip keeps the full text.
    // (3 tooltips: columns `a` and `t.f` carry the huge text, `t` is short.)
    let big_titles: Vec<&str> = svg_big.split("<title>").skip(1).collect();
    assert_eq!(big_titles.len(), 3);
    assert_eq!(
        big_titles
            .iter()
            .filter(|t| t.contains(&"x".repeat(100)))
            .count(),
        2,
        "full text kept in tooltips"
    );
    for line in svg_big.lines().filter(|l| l.contains("class=\"desc\"")) {
        assert!(!line.contains("<script>"), "got:\n{svg_big}");
        assert!(line.chars().count() < 200, "truncated, got:\n{svg_big}");
    }
    // Width-aware truncation: the same long description renders strictly
    // shorter when nested (tighter box budget), and every visible line
    // fits its own box (`(width - 28) / 7` chars at 11.5px monospace).
    // Desc-line order here: top-level `a`, `t` header ("Short."), nested `f`.
    let desc_texts: Vec<String> = svg_big
        .lines()
        .filter(|l| l.contains("class=\"desc\""))
        .map(|l| {
            l.split("class=\"desc\">")
                .nth(1)
                .expect("desc body")
                .split("</text>")
                .next()
                .expect("balanced")
                .to_string()
        })
        .collect();
    assert_eq!(
        desc_texts.len(),
        3,
        "a, t-header, nested f, got:\n{svg_big}"
    );
    let (top, nested) = (&desc_texts[0], &desc_texts[2]);
    assert!(
        nested.chars().count() < top.chars().count(),
        "nested budget tighter, top={} nested={}",
        top.chars().count(),
        nested.chars().count()
    );
    // Schema subtitle uses the 12.5px budget (`char_px = 8`): it must end
    // at or inside the content frame (28 + budget * 8 <= 652 < 680 viewBox).
    let content_w = 680 - 28 - 28;
    let sub = svg_big
        .lines()
        .find(|l| l.contains("y=\"74\" class=\"sub\""))
        .expect("subtitle");
    let sub_body = sub
        .split("class=\"sub\">")
        .nth(1)
        .expect("sub body")
        .split("</text>")
        .next()
        .expect("balanced");
    assert!(
        sub_body.chars().count() <= (content_w - 28) / 8,
        "subtitle fits frame, got {} chars",
        sub_body.chars().count()
    );
    // Deeply nested columns shrink level by level and stay in-budget.
    let long = "z".repeat(500);
    let mut inner = LogicalType::Table {
        fields: vec![ColumnSpec::new(
            "leaf",
            LogicalType::Utf8,
            true,
            long.as_str(),
        )],
    };
    for i in (0..2).rev() {
        inner = LogicalType::Table {
            fields: vec![ColumnSpec::new(
                format!("lvl{i}"),
                inner,
                true,
                long.as_str(),
            )],
        };
    }
    let deep = schema_seal::TableSchema {
        id: "d".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("lvl0", inner, true, long.as_str())],
    };
    let svg_deep = schema_to_svg(&deep);
    assert_svg_invariants(&svg_deep, &deep);
    let deep_descs: Vec<String> = svg_deep
        .lines()
        .filter(|l| l.contains("class=\"desc\""))
        .map(|l| {
            l.split("class=\"desc\">")
                .nth(1)
                .expect("desc body")
                .split("</text>")
                .next()
                .expect("balanced")
                .to_string()
        })
        .collect();
    // Headers lvl0/lvl1/lvl2 + leaf at widths 624/604/584/564.
    assert_eq!(deep_descs.len(), 4, "got:\n{svg_deep}");
    let mut prev = usize::MAX;
    for (depth, body) in deep_descs.iter().enumerate() {
        let width = content_w - depth * 20;
        let budget = (width - 28) / 7;
        assert!(
            body.chars().count() <= budget,
            "depth {depth} fits its box (budget {budget}), got:\n{svg_deep}"
        );
        assert!(
            body.chars().count() < prev,
            "depth {depth} strictly tighter, got:\n{svg_deep}"
        );
        prev = body.chars().count();
    }
    let md = schema_to_markdown(&big);
    assert_markdown_invariants(&md, &big);
}
