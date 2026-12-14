//! Sharp-edge demos for `diff`'s `Minor` contract.
//!
//! Run: `cargo run --example sharp_edges`
//!
//! `Minor` means one thing: a new reader can still read every old row
//! (`BACKWARD_TRANSITIVE`). It does not mean old readers can read new rows,
//! widened types decode themselves, renamed columns stay linked, or prose
//! edits are semantically inert. Each section below is a runnable `diff()`
//! demonstration. Classification is hard enforcement (`diff` returns `Major`
//! and `seal_next` rejects it with `BreakingChange`, no override); upgrade
//! order and reader adaptation are operator guidance.

use schema_seal::{diff, ColumnSpec, Compatibility, LogicalType, TableSchema};

fn spec(nullable: bool) -> TableSchema {
    TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("a", LogicalType::Utf8, nullable, "A.")],
    }
}

/// Top-level `nullable: false → true` is backward-only, not forward
/// (nested is `Major`).
fn nullable_relaxation() {
    let v1 = spec(false);
    let mut v2 = spec(true);
    v2.version = "2".into();
    // New readers accept old rows, so this seals as a new version (top-level
    // only: inside a nested `Table`, any nullability change is `Major`).
    assert_eq!(diff(&v1, &v2), Compatibility::Minor);
    // Old readers typed as non-optional fail on a v2 null, so upgrade
    // consumers before producers (guidance `seal_next` cannot enforce).
    // Columnar readers that enforce strict physical-vs-logical nullability
    // equality also need a schema-adaptation layer here instead of a blind
    // schema override.
}

/// Every `logical_type` change is `Major` — even lossless widening.
fn widening_is_major() {
    let v1 = TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("n", LogicalType::Int32, true, "N.")],
    };
    let mut v2 = v1.clone();
    v2.version = "2".into();
    v2.columns[0].logical_type = LogicalType::Int64;
    match diff(&v1, &v2) {
        Compatibility::Major { breaking } => assert!(
            breaking.iter().any(|m| m.contains("type changed")),
            "unexpected reasons: {breaking:?}"
        ),
        other => panic!("widening must be Major, got {other:?}"),
    }
    // Some storage engines allow lossless numeric widening via engine-managed
    // read-time casts. schema-seal refuses all type changes: as a
    // storage-agnostic contract it cannot assume every downstream reader widens
    // silently. Create a new `id` (e.g. `demo_v2`).
}

/// Columns match by name: a rename is remove + add (`Major`).
fn rename_is_remove_plus_add() {
    let v1 = TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("a", LogicalType::Utf8, false, "A.")],
    };
    let mut v2 = v1.clone();
    v2.version = "2".into();
    v2.columns[0].name = "b".into();
    match diff(&v1, &v2) {
        Compatibility::Major { breaking } => assert!(
            breaking.iter().any(|m| m.contains("removed column `a`"))
                && breaking.iter().any(|m| m.contains("added column `b`")),
            "unexpected reasons: {breaking:?}"
        ),
        other => panic!("rename must be Major, got {other:?}"),
    }
    // The column name is the field's identity (lookup key); when
    // `order_significant` is true, ordinal index additionally pins wire
    // position. The logical type is the value contract. Storage or wire
    // formats that assign immutable field IDs can support metadata-only
    // renames, whereas SQL views, JSON readers, and generated accessors still
    // break on name changes — so consumer contracts treat the rename as
    // breaking. (A nullable tail rename still fails as `Major` via the removal
    // alone.)
}

/// Top-level `description`/`attrs`-only edits are `Minor` — including
/// semantic ones (nested is `Major`).
fn description_and_attrs() {
    let v1 = TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            ColumnSpec::new("revenue", LogicalType::Int64, true, "Reveneu.")
                .with_attr("unit", "cents"),
        ],
    };
    // Typo fix: still `Minor`, and because descriptions live inside canonical
    // bytes, it mints a new seal.
    let mut v2_typo = v1.clone();
    v2_typo.version = "2".into();
    v2_typo.columns[0].description = Some("Revenue.".into());
    assert_eq!(diff(&v1, &v2_typo), Compatibility::Minor);
    // Unit change: structurally `Minor` at the top level (nested
    // `description`/`attrs` edits are always `Major`), semantically breaking.
    // `diff` cannot see meaning, so do not `seal_next` this — start a new `id`
    // and treat it as the human-chosen `Major` it is.
    let mut v2_unit = v1.clone();
    v2_unit.version = "2".into();
    v2_unit.columns[0]
        .attrs
        .insert("unit".into(), "dollars".into());
    assert_eq!(diff(&v1, &v2_unit), Compatibility::Minor);
}

fn main() {
    nullable_relaxation();
    println!("1. nullable relaxation: Minor, backward-only — ok");
    widening_is_major();
    println!("2. type widening: Major — ok");
    rename_is_remove_plus_add();
    println!("3. rename: remove + add, Major — ok");
    description_and_attrs();
    println!("4. description/attrs-only: top-level Minor — ok");
}
