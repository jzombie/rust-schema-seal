//! Optional `RecordBatch` validation/construction (`arrow-array` feature):
//! the write-time counterpart to the `arrow` schema converters, so Parquet/
//! Arrow producers don't each reimplement named-column assembly and
//! per-batch enforcement against their [`TableSchema`](crate::TableSchema).
//!
//! Enforcement is the unified [`crate::Validator`] through
//! `Validate<RecordBatch>` (schema contract plus recursive null checks:
//! non-nullable `Table` fields inside valid structs, null elements
//! inside valid lists, and null entries/keys, required null values,
//! plus duplicate keys inside valid maps, mirroring JSON validation) and
//! [`Validator::build_record_batch`], which enforces the spec on named
//! `(column, array)` pairs _before_ assembly, so a positional swap of
//! same-type columns fails instead of shipping. The validator's cached
//! fingerprint, stamp policy, mode (strict for building), and
//! custom-type mapper apply throughout, so no separate
//! `*_with_fingerprint` parameters.

use std::collections::HashSet;
use std::sync::Arc;

use arrow_array::{
    Array, ArrayRef, LargeStringArray, ListArray, MapArray, RecordBatch, StringArray, StructArray,
};
use arrow_schema::Schema as ArrowSchema;

use crate::arrow_mapping::{
    check_logical_dtype, validate_arrow_schema_inner, CustomTypeMapper, MetadataMap, Stamped,
};
use crate::validate::{Validate, ValidationFailure, ValidationMode, Validator};
use crate::{ColumnSpec, LogicalType, MAX_NESTING_DEPTH};

fn validation_failure(path: impl Into<String>, message: impl Into<String>) -> ValidationFailure {
    ValidationFailure {
        path: path.into(),
        message: message.into(),
    }
}

/// Per-array contract: structural `DataType` for the column's logical
/// type (under `mapper`; `Map` names/`keys_sorted` tolerated per
/// [`check_logical_dtype`]), and no nulls where the spec forbids them, checked
/// recursively, mirroring JSON validation: a null inside a struct row
/// that is itself null is ignored, a null in a non-nullable nested
/// `Table` field of a valid struct fails, a null element inside a
/// valid list row fails, and a null entry or key, a null value in a
/// required-value map, or a duplicate key inside a valid map row
/// fails (list element nullability is not modeled; JSON objects have
/// unique keys, so Arrow rows must too).
fn check_array<M: CustomTypeMapper>(
    column: &ColumnSpec,
    array: &ArrayRef,
    mapper: &M,
) -> Result<(), ValidationFailure> {
    // Compare structurally (building is strict-mode); over-depth and
    // unmappable specs fail inside the matcher.
    check_logical_dtype(
        &column.name,
        &column.logical_type,
        array.data_type(),
        ValidationMode::Strict,
        mapper,
        0,
    )?;
    check_column_values(column, array, None, 0, ValidationMode::Strict)
        .map_err(|e| e.render(&column.name))
}

/// One path segment relative to a check frame's base path, carried
/// structurally (never string-parsed) so container frames can prepend
/// their own segment when a bulk child check fails.
#[derive(Debug, Clone)]
enum Seg {
    /// `[row]` — map/list row index.
    Row(usize),
    /// `[offset]` — element offset within its list row.
    Elem(usize),
    /// `["key"]` — map key (`Debug`-quoted like the JSON walker).
    Key(String),
    /// `.field` — struct field name.
    Field(String),
}

impl Seg {
    fn render(&self, out: &mut String) {
        match self {
            Seg::Row(n) | Seg::Elem(n) => {
                out.push('[');
                out.push_str(&n.to_string());
                out.push(']');
            }
            Seg::Key(k) => {
                out.push_str(&format!("[{k:?}]"));
            }
            Seg::Field(f) => {
                out.push('.');
                out.push_str(f);
            }
        }
    }
}

/// Internal failure: message plus the segments descended from the
/// frame's base path, plus `row` — the index into that frame's array
/// responsible for the failure, when attributable to one row. Bulk
/// container recursion translates `row` (flattened child index) back
/// to (outer row, key/offset) on the cold error path only, so the
/// happy path allocates no per-entry strings and runs in
/// `O(values.len())`.
/// Failure message. `ExpectedField` is formatted lazily at render
/// time from the fully assembled path, so `ValidationFailure.path`
/// and `.message` can never disagree at any nesting depth.
enum LocMsg {
    Text(String),
    ExpectedField { field: String, found: &'static str },
}

struct LocErr {
    message: LocMsg,
    segs: Vec<Seg>,
    row: Option<usize>,
}

impl LocErr {
    fn at_root(message: impl Into<String>) -> Self {
        Self {
            message: LocMsg::Text(message.into()),
            segs: Vec::new(),
            row: None,
        }
    }

    fn at_row(message: impl Into<String>, segs: Vec<Seg>, row: usize) -> Self {
        Self {
            message: LocMsg::Text(message.into()),
            segs,
            row: Some(row),
        }
    }

    fn prepend(mut self, seg: Seg) -> Self {
        self.segs.insert(0, seg);
        self
    }

    /// Drop the segment recording the child's own row attribution
    /// (the first `Row` segment equal to `row`) before a parent frame
    /// prepends its translation: the parent's (row, key/offset)
    /// segments supersede it, so it must not render twice.
    fn drop_boundary_row(&mut self, row: usize) {
        if let Some(pos) = self
            .segs
            .iter()
            .position(|s| matches!(s, Seg::Row(r) if *r == row))
        {
            self.segs.remove(pos);
        }
    }

    fn render(self, base: &str) -> ValidationFailure {
        let mut path = base.to_string();
        for seg in &self.segs {
            seg.render(&mut path);
        }
        let message = match self.message {
            LocMsg::Text(s) => s,
            LocMsg::ExpectedField { field, found } => {
                format!("column `{path}` expected field `{field}` exactly once: {found}")
            }
        };
        validation_failure(path, message)
    }
}

type LocResult = Result<(), LocErr>;

fn row_is_null(array: &ArrayRef, i: usize) -> bool {
    array.is_null(i)
}

/// Row-wise AND of the parent validity (rows already known valid) with
/// this array's own validity bitmap.
fn combined_validity(parent: Option<&[bool]>, array: &ArrayRef) -> Vec<bool> {
    (0..array.len())
        .map(|i| parent.is_none_or(|p| p[i]) && !row_is_null(array, i))
        .collect()
}

fn check_column_values(
    column: &ColumnSpec,
    array: &ArrayRef,
    parent_valid: Option<&[bool]>,
    depth: usize,
    mode: ValidationMode,
) -> LocResult {
    if !column.nullable {
        let mut nulls = 0usize;
        let mut first: Option<usize> = None;
        for i in 0..array.len() {
            if parent_valid.is_none_or(|p| p[i]) && row_is_null(array, i) {
                nulls += 1;
                if first.is_none() {
                    first = Some(i);
                }
            }
        }
        if nulls > 0 {
            return Err(LocErr {
                message: LocMsg::Text(format!(
                    "non-nullable column `{}` contains {nulls} null(s)",
                    column.name
                )),
                segs: Vec::new(),
                row: first,
            });
        }
    }
    check_values(&column.logical_type, array, parent_valid, depth, mode)
}

fn check_values(
    logical_type: &LogicalType,
    array: &ArrayRef,
    parent_valid: Option<&[bool]>,
    depth: usize,
    mode: ValidationMode,
) -> LocResult {
    // The depth bound is enforced on container entry (each arm), so a
    // 17th container fails immediately even when empty; the scalar arm
    // keeps the direct-call guard.
    let depth_err =
        |d: usize| LocErr::at_root(format!("nesting depth {d} exceeds max {MAX_NESTING_DEPTH}"));
    match logical_type {
        LogicalType::Table { fields } => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err(depth_err(depth + 1));
            }
            let arr = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| LocErr::at_root("expected struct array"))?;
            // Hostile unchecked structs may disagree internally:
            // fail closed before any positional/name indexing.
            if arr.fields().len() != arr.columns().len()
                || arr.columns().iter().any(|c| c.len() != arr.len())
            {
                return Err(LocErr::at_root("struct fields/columns length mismatch"));
            }
            let own_valid = combined_validity(parent_valid, array);
            match mode {
                ValidationMode::Strict => {
                    if arr.columns().len() != fields.len() {
                        return Err(LocErr::at_root(format!(
                            "struct column count mismatch: expected {} field(s), got {}",
                            fields.len(),
                            arr.columns().len()
                        )));
                    }
                    for (field, child) in fields.iter().zip(arr.columns()) {
                        check_column_values(field, child, Some(&own_valid), depth + 1, mode)
                            .map_err(|e| e.prepend(Seg::Field(field.name.clone())))?;
                    }
                }
                ValidationMode::Open => {
                    // Reader-side evolution: resolve spec fields by
                    // name (extra actual fields ignored, missing
                    // nullable fields skipped) instead of zipping
                    // positionally into misaligned children.
                    for field in fields {
                        let mut matches = arr
                            .fields()
                            .iter()
                            .enumerate()
                            .filter(|(_, f)| f.name() == &field.name);
                        let Some((idx, _)) = matches.next() else {
                            if field.nullable {
                                continue;
                            }
                            return Err(LocErr {
                                message: LocMsg::ExpectedField {
                                    field: field.name.clone(),
                                    found: "not found",
                                },
                                segs: vec![Seg::Field(field.name.clone())],
                                row: None,
                            });
                        };
                        if matches.next().is_some() {
                            return Err(LocErr {
                                message: LocMsg::ExpectedField {
                                    field: field.name.clone(),
                                    found: "duplicate field",
                                },
                                segs: vec![Seg::Field(field.name.clone())],
                                row: None,
                            });
                        }
                        check_column_values(
                            field,
                            &arr.columns()[idx],
                            Some(&own_valid),
                            depth + 1,
                            mode,
                        )
                        .map_err(|e| e.prepend(Seg::Field(field.name.clone())))?;
                    }
                }
            }
            Ok(())
        }
        LogicalType::List { element } => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err(depth_err(depth + 1));
            }
            let arr = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| LocErr::at_root("expected list array"))?;
            let own_valid = combined_validity(parent_valid, array);
            let values = arr.values();
            let offsets = arr.value_offsets();
            if offsets.len() != arr.len() + 1 {
                return Err(LocErr::at_root("list offsets length mismatch"));
            }
            let mut expanded = vec![false; values.len()];
            for row in 0..arr.len() {
                if !own_valid[row] {
                    continue;
                }
                let (raw_start, raw_end) = (offsets[row], offsets[row + 1]);
                if raw_start < 0 || raw_end < raw_start || (raw_end as usize) > values.len() {
                    return Err(LocErr::at_row(
                        "list offsets out of bounds",
                        vec![Seg::Row(row)],
                        row,
                    ));
                }
                let (start, end) = (raw_start as usize, raw_end as usize);
                for (offset, slot) in expanded[start..end].iter_mut().enumerate() {
                    let idx = start + offset;
                    *slot = true;
                    if row_is_null(values, idx) {
                        return Err(LocErr::at_row(
                            "null list element",
                            vec![Seg::Row(row), Seg::Elem(offset)],
                            row,
                        ));
                    }
                }
            }
            check_values(element, values, Some(&expanded), depth + 1, mode).map_err(|e| {
                // Cold error path: translate the flattened element
                // index back to (list row, offset within the row).
                let Some(fe) = e.row else { return e };
                let Some(list_row) = (0..arr.len()).find(|&r| {
                    own_valid[r]
                        && offsets[r] >= 0
                        && (fe as i32) >= offsets[r]
                        && (fe as i32) < offsets[r + 1]
                }) else {
                    return e;
                };
                let elem_offset = fe - offsets[list_row] as usize;
                let mut e = e;
                e.drop_boundary_row(fe);
                let mut segs = vec![Seg::Row(list_row), Seg::Elem(elem_offset)];
                segs.extend(e.segs);
                LocErr {
                    message: e.message,
                    segs,
                    row: Some(list_row),
                }
            })
        }
        LogicalType::Map { value, nullable } => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err(depth_err(depth + 1));
            }
            let arr = array
                .as_any()
                .downcast_ref::<MapArray>()
                .ok_or_else(|| LocErr::at_root("expected map array"))?;
            let own_valid = combined_validity(parent_valid, array);
            // The entries struct carries its own null bitmap: a null
            // entry can hide behind non-null key/value buffers (e.g.
            // from a file reader bypassing checked constructors), so
            // it is checked before either child.
            let entries = arr.entries();
            let keys = arr.keys();
            let values = arr.values();
            let offsets = arr.value_offsets();
            // Fail closed on hostile buffer shapes instead of
            // panicking on slice indexing below.
            if offsets.len() != arr.len() + 1
                || entries.len() != values.len()
                || keys.len() != values.len()
            {
                return Err(LocErr::at_root("map entries/keys/values length mismatch"));
            }
            // Duplicate-key rejection runs over the string buffers.
            // Any other key array type fails closed: silently
            // skipping the check would let duplicate keys through.
            let string_keys = keys.as_any().downcast_ref::<StringArray>();
            let large_keys = keys.as_any().downcast_ref::<LargeStringArray>();
            if string_keys.is_none() && large_keys.is_none() {
                return Err(LocErr::at_root("expected utf8 or large_utf8 map keys"));
            }
            let key_at = |idx: usize| -> &str {
                match (string_keys, large_keys) {
                    (Some(a), _) => a.value(idx),
                    (_, Some(a)) => a.value(idx),
                    (None, None) => unreachable!("key type checked above"),
                }
            };
            let mut expanded = vec![false; values.len()];
            let mut seen: HashSet<&str> = HashSet::new();
            for row in 0..arr.len() {
                if !own_valid[row] {
                    continue;
                }
                let (raw_start, raw_end) = (offsets[row], offsets[row + 1]);
                if raw_start < 0 || raw_end < raw_start || (raw_end as usize) > values.len() {
                    return Err(LocErr::at_row(
                        "map offsets out of bounds",
                        vec![Seg::Row(row)],
                        row,
                    ));
                }
                let (start, end) = (raw_start as usize, raw_end as usize);
                seen.clear();
                for (offset, slot) in expanded[start..end].iter_mut().enumerate() {
                    let idx = start + offset;
                    if entries.is_null(idx) {
                        return Err(LocErr::at_row("null map entry", vec![Seg::Row(row)], row));
                    }
                    if row_is_null(keys, idx) {
                        return Err(LocErr::at_row("null map key", vec![Seg::Row(row)], row));
                    }
                    let value_null = row_is_null(values, idx);
                    if value_null && !*nullable {
                        return Err(LocErr::at_row(
                            "null map value",
                            vec![Seg::Row(row), Seg::Key(key_at(idx).to_string())],
                            row,
                        ));
                    }
                    // JSON objects have unique keys, and a map row
                    // must round-trip to one: reject a repeat within
                    // this row (the same key in another row is fine).
                    // Rows with at most one entry cannot repeat.
                    if end - start > 1 && !seen.insert(key_at(idx)) {
                        return Err(LocErr::at_row(
                            format!("duplicate map key `{}`", key_at(idx)),
                            vec![Seg::Row(row), Seg::Key(key_at(idx).to_string())],
                            row,
                        ));
                    }
                    if !value_null {
                        *slot = true;
                    }
                    // Optional null values leave the slot invalid so
                    // container recursion skips them (like a null
                    // map/struct row).
                }
            }
            // Single bulk pass over the flattened values, always —
            // even with zero active entries — so child physical types
            // and nesting depth are validated on empty maps too. The
            // flattened failing index (when the child attributes one)
            // is resolved back to (outer row, key) here, on the cold
            // error path only: no per-entry allocation on success.
            check_values(value, values, Some(&expanded), depth + 1, mode).map_err(|e| {
                let Some(cid) = e.row else { return e };
                let Some(outer) = (0..arr.len()).find(|&r| {
                    own_valid[r]
                        && offsets[r] >= 0
                        && (cid as i32) >= offsets[r]
                        && (cid as i32) < offsets[r + 1]
                }) else {
                    return e;
                };
                let mut e = e;
                e.drop_boundary_row(cid);
                let mut segs = vec![Seg::Row(outer), Seg::Key(key_at(cid).to_string())];
                segs.extend(e.segs);
                LocErr {
                    message: e.message,
                    segs,
                    row: Some(outer),
                }
            })
        }
        _ => {
            if depth > MAX_NESTING_DEPTH {
                return Err(depth_err(depth));
            }
            Ok(())
        }
    }
}

fn validate_batch_with<'a, M: CustomTypeMapper>(
    validator: &Validator<'a, M>,
    batch: &RecordBatch,
    stamp_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<(), ValidationFailure> {
    let schema = batch.schema();
    validate_arrow_schema_inner(
        validator.spec(),
        validator.fingerprint_hex(),
        validator.mode(),
        validator.stamp_policy(),
        schema.as_ref(),
        stamp_lookup,
        validator.mapper(),
    )?;
    // Schema validation passed, so every present spec column resolves
    // (positionally, or by name when unordered / open). Top-level and
    // recursive null checks run over the values actually present.
    for column in validator.spec().columns.iter() {
        if let Ok(idx) = schema.index_of(&column.name) {
            check_column_values(column, batch.column(idx), None, 0, validator.mode())
                .map_err(|e| e.render(&column.name))?;
        }
    }
    Ok(())
}

impl<M: CustomTypeMapper> Validate<RecordBatch> for Validator<'_, M> {
    fn validate(&self, target: &RecordBatch) -> Result<(), ValidationFailure> {
        let schema = target.schema();
        let lookup = |key: &str| schema.metadata().get(key).cloned();
        validate_batch_with(self, target, &lookup)
    }
}

impl<M: CustomTypeMapper, S: MetadataMap> Validate<Stamped<'_, RecordBatch, S>>
    for Validator<'_, M>
{
    fn validate(&self, target: &Stamped<'_, RecordBatch, S>) -> Result<(), ValidationFailure> {
        let schema = target.inner.schema();
        let lookup = |key: &str| {
            target
                .metadata
                .get_meta(key)
                .map(str::to_owned)
                .or_else(|| schema.metadata().get(key).cloned())
        };
        validate_batch_with(self, target.inner, &lookup)
    }
}

/// First valid row whose keys are not strictly ascending, when the
/// caller asks to upgrade `keys_sorted` `false -> true`. Hostile
/// shapes (non-string keys, bad offsets) fail closed as row 0.
fn unsorted_map_row(map: &MapArray) -> Option<usize> {
    let keys = map.keys();
    let string_keys = keys.as_any().downcast_ref::<StringArray>();
    let large_keys = keys.as_any().downcast_ref::<LargeStringArray>();
    let key_at = |idx: usize| -> &str {
        match (string_keys, large_keys) {
            (Some(a), _) => a.value(idx),
            (_, Some(a)) => a.value(idx),
            (None, None) => unreachable!("key type checked by caller"),
        }
    };
    if string_keys.is_none() && large_keys.is_none() {
        return Some(0);
    }
    let offsets = map.value_offsets();
    if offsets.len() != map.len() + 1 {
        return Some(0);
    }
    for row in 0..map.len() {
        if map.is_null(row) {
            continue;
        }
        let (raw_start, raw_end) = (offsets[row], offsets[row + 1]);
        if raw_start < 0 || raw_end < raw_start || (raw_end as usize) > keys.len() {
            return Some(row);
        }
        let (start, end) = (raw_start as usize, raw_end as usize);
        // Strictly ascending (duplicates were already rejected by
        // `check_values`, but verify here so this guard stands alone).
        if (start + 1..end).any(|idx| !(key_at(idx - 1) < key_at(idx))) {
            return Some(row);
        }
    }
    None
}

/// Rebind `array` (already validated structurally compatible with
/// `expected`) to `expected`'s field names/`keys_sorted`, recursing
/// into `List`/`Map`/`Struct` children. Standard Arrow builders emit
/// producer spellings (`key_value`/`keys`/`values`) that this crate
/// tolerates at validation time but `RecordBatch::try_new` compares
/// exactly against the sealed schema's fields; the supplied schema
/// is authoritative for assembly, so compatible arrays are rebuilt
/// under its fields. Unchecked constructors are used because the
/// components were just validated (including nulls hidden under
/// null parents, which checked constructors reject); when the
/// data types already match the array is returned untouched.
///
/// `keys_sorted` is never forged: upgrading `false -> true` verifies
/// strictly ascending keys in every valid row first and fails
/// otherwise (downgrading `true -> false` is always sound, and an
/// already-`true` producer flag is trusted as-is).
fn rebind_array(
    array: &ArrayRef,
    expected: &arrow_schema::DataType,
    path: &str,
) -> Result<ArrayRef, ValidationFailure> {
    use arrow_schema::DataType;
    if array.data_type() == expected {
        return Ok(Arc::clone(array));
    }
    Ok(match expected {
        DataType::List(field) => {
            let Some(list) = array.as_any().downcast_ref::<ListArray>() else {
                return Ok(Arc::clone(array));
            };
            let values = rebind_array(list.values(), field.data_type(), path)?;
            // SAFETY: components come from the validated original
            // array (offsets/nulls/values); only the field changes.
            Arc::new(unsafe {
                ListArray::new_unchecked(
                    field.clone(),
                    list.offsets().clone(),
                    values,
                    list.nulls().cloned(),
                )
            }) as ArrayRef
        }
        DataType::Map(entries_field, keys_sorted) => {
            let Some(map) = array.as_any().downcast_ref::<MapArray>() else {
                return Ok(Arc::clone(array));
            };
            let DataType::Struct(entry_fields) = entries_field.data_type() else {
                return Ok(Arc::clone(array));
            };
            let entries = map.entries();
            if entry_fields.len() != 2 || entries.columns().len() != 2 {
                return Ok(Arc::clone(array));
            }
            let effective_sorted = if *keys_sorted && !map.ordered() {
                match unsorted_map_row(map) {
                    Some(row) => {
                        return Err(validation_failure(
                            format!("{path}[{row}]"),
                            "map keys are not sorted but schema requires keys_sorted",
                        ));
                    }
                    None => true,
                }
            } else {
                *keys_sorted
            };
            let cols = vec![
                rebind_array(&entries.columns()[0], entry_fields[0].data_type(), path)?,
                rebind_array(&entries.columns()[1], entry_fields[1].data_type(), path)?,
            ];
            // SAFETY: as above — validated lengths/nulls, new fields;
            // `effective_sorted` upheld per the guard above.
            let struct_arr = unsafe {
                StructArray::new_unchecked(entry_fields.clone(), cols, entries.nulls().cloned())
            };
            Arc::new(unsafe {
                MapArray::new_unchecked(
                    entries_field.clone(),
                    map.offsets().clone(),
                    struct_arr,
                    map.nulls().cloned(),
                    effective_sorted,
                )
            }) as ArrayRef
        }
        DataType::Struct(fields) => {
            let Some(s) = array.as_any().downcast_ref::<StructArray>() else {
                return Ok(Arc::clone(array));
            };
            if s.columns().len() != fields.len() {
                return Ok(Arc::clone(array));
            }
            let mut cols: Vec<ArrayRef> = Vec::with_capacity(s.columns().len());
            for (c, f) in s.columns().iter().zip(fields.iter()) {
                cols.push(rebind_array(c, f.data_type(), path)?);
            }
            // SAFETY: as above — validated lengths/nulls, new fields.
            Arc::new(unsafe {
                StructArray::new_unchecked(fields.clone(), cols, s.nulls().cloned())
            }) as ArrayRef
        }
        _ => Arc::clone(array),
    })
}

impl<'a, M: CustomTypeMapper> Validator<'a, M> {
    /// Assemble a [`RecordBatch`] from named `(column, array)` pairs,
    /// enforcing `spec` before assembly: `arrow_schema` is validated
    /// closed-world (strict column set/order, this validator's stamp
    /// policy, and its custom mapper; the cached fingerprint makes the
    /// stamp check exact), then each named array is type- and
    /// null-checked recursively. `arrow_schema` should be the sealed
    /// schema from [`crate::to_sealed_arrow_schema`] (with the same
    /// mapper, if any); assembly binds arrays in `arrow_schema` field
    /// order so unordered specs never transpose same-type columns.
    /// Structurally compatible arrays carrying producer `Map` field
    /// spellings are rebound to `arrow_schema`'s fields (see
    /// `rebind_array`); a schema demanding `keys_sorted = true` is
    /// only honored after verifying key order. `RecordBatch::try_new`
    /// still checks lengths.
    pub fn build_record_batch(
        &self,
        arrow_schema: Arc<ArrowSchema>,
        named_columns: Vec<(&str, ArrayRef)>,
    ) -> Result<RecordBatch, ValidationFailure> {
        let lookup = |key: &str| arrow_schema.metadata().get(key).cloned();
        validate_arrow_schema_inner(
            self.spec(),
            self.fingerprint_hex(),
            ValidationMode::Strict,
            self.stamp_policy(),
            arrow_schema.as_ref(),
            &lookup,
            self.mapper(),
        )?;
        let spec = self.spec();
        if named_columns.len() != spec.columns.len() {
            return Err(validation_failure(
                spec.id.clone(),
                format!(
                    "expected {} columns, got {}",
                    spec.columns.len(),
                    named_columns.len()
                ),
            ));
        }
        {
            let mut seen = HashSet::with_capacity(named_columns.len());
            for (name, _) in &named_columns {
                if !seen.insert(*name) {
                    return Err(validation_failure(
                        (*name).to_string(),
                        format!("duplicate column `{name}` in named columns"),
                    ));
                }
            }
        }

        let mut arrays: Vec<ArrayRef> = Vec::with_capacity(spec.columns.len());
        if spec.order_significant {
            for (idx, ((name, array), column)) in
                named_columns.into_iter().zip(&spec.columns).enumerate()
            {
                if name != column.name {
                    return Err(validation_failure(
                        column.name.clone(),
                        format!("column {idx} expected `{}`, got `{name}`", column.name),
                    ));
                }
                check_array(column, &array, self.mapper())?;
                arrays.push(rebind_array(
                    &array,
                    arrow_schema.fields()[idx].data_type(),
                    &column.name,
                )?);
            }
        } else {
            // Assemble in `arrow_schema.fields()` order, not spec order:
            // for an unordered spec the supplied schema may be any valid
            // permutation, and `RecordBatch::try_new` checks `DataType`
            // only, so spec-order arrays would silently transpose
            // same-type columns against the permuted fields.
            for field in arrow_schema.fields() {
                let column = spec
                    .columns
                    .iter()
                    .find(|c| &c.name == field.name())
                    .ok_or_else(|| {
                        validation_failure(
                            field.name().clone(),
                            format!("missing column `{}` in spec", field.name()),
                        )
                    })?;
                let array = named_columns
                    .iter()
                    .find(|(name, _)| *name == field.name())
                    .map(|(_, array)| array)
                    .ok_or_else(|| {
                        validation_failure(
                            field.name().clone(),
                            format!("missing column `{}`", field.name()),
                        )
                    })?;
                check_array(column, array, self.mapper())?;
                arrays.push(rebind_array(array, field.data_type(), field.name())?);
            }
        }

        RecordBatch::try_new(arrow_schema, arrays)
            .map_err(|e| validation_failure(spec.id.clone(), e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arrow_mapping::to_sealed_arrow_schema;
    use crate::{LogicalType, TableSchema};
    use arrow_array::{BooleanArray, StringArray};
    use arrow_schema::{DataType, Field};

    fn build_record_batch(
        spec: &TableSchema,
        arrow_schema: Arc<ArrowSchema>,
        cols: Vec<(&'static str, ArrayRef)>,
    ) -> Result<RecordBatch, ValidationFailure> {
        crate::Validator::strict(spec)
            .expect("valid spec")
            .build_record_batch(arrow_schema, cols)
    }

    fn validate_record_batch(
        spec: &TableSchema,
        batch: &RecordBatch,
    ) -> Result<(), ValidationFailure> {
        crate::Validator::strict(spec)
            .expect("valid spec")
            .validate(batch)
    }

    fn spec(order_significant: bool) -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant,
            columns: vec![
                ColumnSpec::new("ticker", LogicalType::Utf8, false, "T."),
                ColumnSpec::new("cik", LogicalType::Utf8, true, "C."),
                ColumnSpec::new("adequate", LogicalType::Boolean, false, "A."),
            ],
        }
    }

    fn sealed(spec: &TableSchema) -> Arc<ArrowSchema> {
        Arc::new(to_sealed_arrow_schema(spec).unwrap())
    }

    fn utf8(values: Vec<Option<&str>>) -> ArrayRef {
        Arc::new(StringArray::from(values)) as ArrayRef
    }

    /// Build a `MapArray` over `values` via unchecked constructors.
    ///
    /// Callers must guarantee `offsets` is monotone and ends at
    /// `values.len()` (== `keys.len()`); `nulls` (map-row validity)
    /// and `entries_validity` (entries-struct validity) must align
    /// with `offsets.len() - 1` rows / `values.len()` entries. The
    /// unchecked constructors are required because checked ones
    /// reject the null entries/keys/values under test (as read from
    /// a file), exactly like the list case in
    /// `nested_nulls_recurse_into_struct_and_list`.
    fn make_map_array(
        offsets: Vec<i32>,
        keys: Vec<Option<&str>>,
        values: ArrayRef,
        nulls: Option<Vec<bool>>,
        entries_validity: Option<Vec<bool>>,
    ) -> ArrayRef {
        make_map_array_nullable(offsets, keys, values, nulls, entries_validity, false)
    }

    fn make_map_array_nullable(
        offsets: Vec<i32>,
        keys: Vec<Option<&str>>,
        values: ArrayRef,
        nulls: Option<Vec<bool>>,
        entries_validity: Option<Vec<bool>>,
        value_nullable: bool,
    ) -> ArrayRef {
        let entries_fields = arrow_schema::Fields::from(vec![
            Field::new("key", DataType::Utf8, false),
            Field::new("value", values.data_type().clone(), value_nullable),
        ]);
        let entries = unsafe {
            StructArray::new_unchecked(
                entries_fields.clone(),
                vec![Arc::new(StringArray::from(keys)) as ArrayRef, values],
                entries_validity.map(|n| n.into_iter().collect::<arrow::buffer::NullBuffer>()),
            )
        };
        Arc::new(unsafe {
            MapArray::new_unchecked(
                Arc::new(Field::new(
                    "entries",
                    DataType::Struct(entries_fields),
                    false,
                )),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(offsets)),
                entries,
                nulls.map(|n| n.into_iter().collect::<arrow::buffer::NullBuffer>()),
                false,
            )
        }) as ArrayRef
    }

    fn map_spec(value: LogicalType) -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(value),
                },
                true,
                "L.",
            )],
        }
    }

    fn valid_columns() -> Vec<(&'static str, ArrayRef)> {
        vec![
            ("ticker", utf8(vec![Some("AAPL")])),
            ("cik", utf8(vec![Some("0000320193")])),
            (
                "adequate",
                Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
            ),
        ]
    }

    #[test]
    fn build_and_validate_happy_path() {
        let spec = spec(true);
        let batch = build_record_batch(&spec, sealed(&spec), valid_columns()).unwrap();
        assert_eq!(batch.num_rows(), 1);
        validate_record_batch(&spec, &batch).unwrap();
        let stamped = crate::Stamped {
            inner: &batch,
            metadata: [("schema_seal.fingerprint", Some("00"))].as_slice(),
        };
        let err = crate::Validator::strict(&spec)
            .unwrap()
            .validate(&stamped)
            .unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
    }

    #[test]
    fn build_rejects_swaps_wrong_types_nulls_and_short_input() {
        let spec = spec(true);
        let schema = sealed(&spec);

        let mut swapped = valid_columns();
        swapped.swap(0, 1);
        let err = build_record_batch(&spec, Arc::clone(&schema), swapped).unwrap_err();
        assert!(
            err.to_string()
                .contains("column 0 expected `ticker`, got `cik`"),
            "{err}"
        );

        let mut wrong_type = valid_columns();
        wrong_type[1].1 = Arc::new(BooleanArray::from(vec![true])) as ArrayRef;
        let err = build_record_batch(&spec, Arc::clone(&schema), wrong_type).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `cik` expected Utf8, got Boolean"),
            "{err}"
        );

        let mut nulled = valid_columns();
        nulled[0].1 = utf8(vec![None]);
        let err = build_record_batch(&spec, Arc::clone(&schema), nulled).unwrap_err();
        assert!(
            err.to_string()
                .contains("non-nullable column `ticker` contains 1 null(s)"),
            "{err}"
        );

        let mut short = valid_columns();
        short.pop();
        let err = build_record_batch(&spec, schema, short).unwrap_err();
        assert!(
            err.to_string().contains("expected 3 columns, got 2"),
            "{err}"
        );
    }

    #[test]
    fn build_unordered_assembles_in_spec_order() {
        let spec = spec(false);
        let mut cols = valid_columns();
        cols.reverse();
        let batch = build_record_batch(&spec, sealed(&spec), cols).unwrap();
        let schema = batch.schema();
        let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(names, vec!["ticker", "cik", "adequate"]);
        validate_record_batch(&spec, &batch).unwrap();
    }

    #[test]
    fn build_unordered_binds_arrays_in_arrow_schema_order() {
        // A valid unordered permutation ([cik, ticker, adequate]) must
        // bind each named array to its field: assembling in spec order
        // would silently transpose the same-type ticker/cik values.
        let spec = spec(false);
        let sealed_schema = sealed(&spec);
        let mut fields: Vec<Field> = sealed_schema
            .fields()
            .iter()
            .map(|f| (**f).clone())
            .collect();
        fields.swap(0, 1);
        let permuted = Arc::new(ArrowSchema::new_with_metadata(
            fields,
            sealed_schema.metadata().clone(),
        ));
        let batch = build_record_batch(&spec, permuted, valid_columns()).unwrap();
        let schema = batch.schema();
        let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(names, vec!["cik", "ticker", "adequate"]);
        let cik_idx = schema.index_of("cik").unwrap();
        let ticker_idx = schema.index_of("ticker").unwrap();
        let cik = batch
            .column(cik_idx)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let ticker = batch
            .column(ticker_idx)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(cik.value(0), "0000320193");
        assert_eq!(ticker.value(0), "AAPL");
        validate_record_batch(&spec, &batch).unwrap();
    }

    #[test]
    fn build_rejects_unsealed_and_nullability_mismatched_schema() {
        let spec = spec(true);

        // Unsealed (unstamped) schema: must fail in build, not only in
        // a later validate_record_batch call.
        let bare = Arc::new(ArrowSchema::new(vec![
            Field::new("ticker", DataType::Utf8, false),
            Field::new("cik", DataType::Utf8, true),
            Field::new("adequate", DataType::Boolean, false),
        ]));
        let err = build_record_batch(&spec, bare, valid_columns()).unwrap_err();
        assert!(err.to_string().contains("schema_seal.id"), "{err}");

        // Nullability relaxed on a non-nullable spec column.
        let sealed_schema = sealed(&spec);
        let mut fields: Vec<Field> = sealed_schema
            .fields()
            .iter()
            .map(|f| (**f).clone())
            .collect();
        let f = &fields[0];
        fields[0] =
            Field::new(f.name(), f.data_type().clone(), true).with_metadata(f.metadata().clone());
        let relaxed = Arc::new(ArrowSchema::new_with_metadata(
            fields,
            sealed_schema.metadata().clone(),
        ));
        let err = build_record_batch(&spec, relaxed, valid_columns()).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `ticker` nullability mismatch"),
            "{err}"
        );
    }

    #[test]
    fn build_rejects_duplicate_named_columns_and_bad_fingerprint() {
        let unordered = spec(false);
        let mut cols = valid_columns();
        cols[1].0 = "ticker";
        let err = build_record_batch(&unordered, sealed(&unordered), cols).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");

        let ordered = spec(true);
        let batch = build_record_batch(&ordered, sealed(&ordered), valid_columns()).unwrap();
        validate_record_batch(&ordered, &batch).unwrap();
        let sealed_schema = sealed(&ordered);
        let mut meta = sealed_schema.metadata().clone();
        meta.insert(
            crate::META_SCHEMA_SEAL_FINGERPRINT.to_string(),
            "00".to_string(),
        );
        let tampered = Arc::new(ArrowSchema::new_with_metadata(
            sealed_schema.fields().clone(),
            meta,
        ));
        let err = build_record_batch(&ordered, tampered, valid_columns()).unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
    }

    #[test]
    fn validate_rejects_nulls_in_non_nullable_and_unsealed_batches() {
        let spec = spec(true);

        // Nulls present despite a correct (non-nullable) field declaration.
        let batch = build_record_batch(
            &spec,
            sealed(&spec),
            vec![
                ("ticker", utf8(vec![None])),
                ("cik", utf8(vec![Some("0000320193")])),
                (
                    "adequate",
                    Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
                ),
            ],
        );
        assert!(batch.is_err(), "build must reject nulls in ticker");

        // Hand-assembled batch against an unstamped schema: schema
        // validation rejects it on the seal, before any null check.
        let bare = Arc::new(ArrowSchema::new(vec![
            Field::new("ticker", DataType::Utf8, false),
            Field::new("cik", DataType::Utf8, true),
            Field::new("adequate", DataType::Boolean, false),
        ]));
        let batch = RecordBatch::try_new(
            bare,
            vec![
                utf8(vec![Some("AAPL")]),
                utf8(vec![Some("0000320193")]),
                Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
            ],
        )
        .unwrap();
        let err = validate_record_batch(&spec, &batch).unwrap_err();
        assert!(err.to_string().contains("schema_seal.id"), "{err}");

        // Null in a non-nullable column under a sealed schema.
        // `RecordBatch::try_new` rejects this itself (arrow 60 checks
        // field nullability), so construct unchecked (equal column
        // lengths) to exercise the validator's own null-count check,
        // which covers batches from readers/other constructors too.
        let sealed_schema = sealed(&spec);
        // SAFETY: schema fields match column types/order and all three
        // columns have length 1 (row_count).
        let batch = unsafe {
            RecordBatch::new_unchecked(
                Arc::clone(&sealed_schema),
                vec![
                    utf8(vec![None]),
                    utf8(vec![Some("0000320193")]),
                    Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
                ],
                1,
            )
        };
        let err = validate_record_batch(&spec, &batch).unwrap_err();
        assert!(
            err.to_string()
                .contains("non-nullable column `ticker` contains 1 null(s)"),
            "{err}"
        );
    }

    #[test]
    fn open_batch_rejects_duplicate_actual_columns() {
        let spec = spec(true);
        let open = crate::Validator::open(&spec).unwrap();
        let sealed_schema = sealed(&spec);
        let mut fields: Vec<Field> = sealed_schema
            .fields()
            .iter()
            .map(|f| (**f).clone())
            .collect();
        fields.push(Field::new("ticker", DataType::Int64, false));
        let dup_schema = Arc::new(ArrowSchema::new_with_metadata(
            fields,
            sealed_schema.metadata().clone(),
        ));
        let batch = RecordBatch::try_new(
            dup_schema,
            vec![
                utf8(vec![Some("AAPL")]),
                utf8(vec![Some("0000320193")]),
                Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
                Arc::new(arrow_array::Int64Array::from(vec![7])) as ArrayRef,
            ],
        )
        .unwrap();
        let err = open.validate(&batch).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(err.to_string().contains("ticker"), "{err}");
    }

    #[test]
    fn nested_nulls_recurse_into_struct_and_list() {
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                ColumnSpec::new(
                    "address",
                    LogicalType::Table {
                        fields: vec![
                            ColumnSpec::new("street", LogicalType::Utf8, true, "S."),
                            ColumnSpec::new("zip", LogicalType::Utf8, false, "Z."),
                        ],
                    },
                    true,
                    "A.",
                ),
                ColumnSpec::new(
                    "tags",
                    LogicalType::List {
                        element: Box::new(LogicalType::Utf8),
                    },
                    true,
                    "T.",
                ),
            ],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        let addr_fields = || {
            arrow_schema::Fields::from(vec![
                Field::new("street", DataType::Utf8, true),
                Field::new("zip", DataType::Utf8, false),
            ])
        };
        let list_field = || Arc::new(Field::new("element", DataType::Utf8, false));
        let tags_ok = || {
            Arc::new(ListArray::new(
                list_field(),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![0, 1])),
                Arc::new(StringArray::from(vec!["x"])) as ArrayRef,
                None,
            )) as ArrayRef
        };

        // Valid struct row with a null in the non-nullable `zip` fails.
        // SAFETY: fields match the columns and all lengths are 1; the
        // unchecked constructor is required because `StructArray::new`
        // itself rejects unmasked nulls in non-nullable fields, which
        // is exactly the invalid data under test (as read from a file).
        let addr_bad = Arc::new(unsafe {
            StructArray::new_unchecked(
                addr_fields(),
                vec![
                    Arc::new(StringArray::from(vec![Some("Main")])) as ArrayRef,
                    Arc::new(StringArray::from(vec![None::<&str>])) as ArrayRef,
                ],
                None,
            )
        }) as ArrayRef;
        let err = validator
            .build_record_batch(
                Arc::clone(&sealed_schema),
                vec![("address", addr_bad), ("tags", tags_ok())],
            )
            .unwrap_err();
        assert!(err.to_string().contains("zip"), "{err}");

        // Null struct row: nested nulls are ignored, like JSON.
        let addr_null = Arc::new(StructArray::new(
            addr_fields(),
            vec![
                Arc::new(StringArray::from(vec![None::<&str>])) as ArrayRef,
                Arc::new(StringArray::from(vec![None::<&str>])) as ArrayRef,
            ],
            Some([false].into_iter().collect()),
        )) as ArrayRef;
        let batch = validator
            .build_record_batch(
                Arc::clone(&sealed_schema),
                vec![("address", addr_null), ("tags", tags_ok())],
            )
            .unwrap();
        validator.validate(&batch).unwrap();

        // Null element inside a valid list row fails (JSON parity).
        // SAFETY: offsets are monotone and in bounds for the 2 values;
        // unchecked because `ListArray::new` rejects the null element
        // under test (as read from a file).
        let tags_bad = Arc::new(unsafe {
            ListArray::new_unchecked(
                list_field(),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![0, 2])),
                Arc::new(StringArray::from(vec![Some("x"), None])) as ArrayRef,
                None,
            )
        }) as ArrayRef;
        let addr_ok = Arc::new(StructArray::new(
            addr_fields(),
            vec![
                Arc::new(StringArray::from(vec![Some("Main")])) as ArrayRef,
                Arc::new(StringArray::from(vec!["12345"])) as ArrayRef,
            ],
            None,
        )) as ArrayRef;
        let err = validator
            .build_record_batch(
                sealed_schema,
                vec![("address", addr_ok), ("tags", tags_bad)],
            )
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");
    }

    #[test]
    fn map_values_recurse_and_reject_null_keys_and_values() {
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                true,
                "L.",
            )],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        // Valid rows: a two-entry map and an empty map. Arrays are
        // built with the shared `make_map_array` helper (unchecked
        // constructors, as read from a file).
        let ok = make_map_array(
            vec![0, 2, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(918234), Some(7)])) as ArrayRef,
            None,
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", ok)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // Null value inside a valid row fails (JSON parity).
        let bad_value = make_map_array(
            vec![0, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None])) as ArrayRef,
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad_value)])
            .unwrap_err();
        assert!(err.to_string().contains("null map value"), "{err}");

        // Null key inside a valid row fails.
        let bad_key = make_map_array(
            vec![0, 1],
            vec![None],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1)])) as ArrayRef,
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad_key)])
            .unwrap_err();
        assert!(err.to_string().contains("null map key"), "{err}");

        // Entries under a null map row are ignored, like JSON: the null
        // value in the second row must not fail.
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None])) as ArrayRef,
            Some(vec![true, false]),
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // Null entries-struct row inside a valid map row fails, even
        // though the key/value buffers are non-null (SEV-1).
        let bad_entry = make_map_array(
            vec![0, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            None,
            Some(vec![true, false]),
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad_entry)])
            .unwrap_err();
        assert!(err.to_string().contains("null map entry"), "{err}");
        assert_eq!(err.path, "languages[0]", "{err}");

        // ...but a null entry under a null map row is ignored.
        let null_entry_null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            Some(vec![false, true]),
            Some(vec![false, true]),
        );
        let batch = validator
            .build_record_batch(
                Arc::clone(&sealed_schema),
                vec![("languages", null_entry_null_row)],
            )
            .unwrap();
        validator.validate(&batch).unwrap();

        // Duplicate keys within one row cannot round-trip to a JSON
        // object and fail (JSON/Arrow parity).
        let dup = make_map_array(
            vec![0, 2],
            vec![Some("Rust"), Some("Rust")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", dup)])
            .unwrap_err();
        assert!(
            err.to_string().contains("duplicate map key `Rust`"),
            "{err}"
        );
        assert_eq!(err.path, "languages[0][\"Rust\"]", "{err}");

        // The same key in different rows is fine...
        let across_rows = make_map_array(
            vec![0, 1, 2],
            vec![Some("Rust"), Some("Rust")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            None,
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", across_rows)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // ...and duplicates under a null map row are ignored.
        let dup_null_row = make_map_array(
            vec![0, 2, 3],
            vec![Some("Rust"), Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![
                Some(1),
                Some(2),
                Some(3),
            ])) as ArrayRef,
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(sealed_schema, vec![("languages", dup_null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn map_container_values_recurse_with_row_validity() {
        // SEV-2: the `expanded` mask must carry a valid map row's
        // validity into container values (`Table`/`List`/`Map`), so
        // nulls inside a value under a valid row fail while the same
        // nulls under a null map row are ignored (JSON parity). The
        // scalar `UInt64` cases above only hit the fallthrough arm.

        // --- Map(Table { street?, zip! }) ---
        let table_spec = map_spec(LogicalType::Table {
            fields: vec![
                ColumnSpec::new("street", LogicalType::Utf8, true, "S."),
                ColumnSpec::new("zip", LogicalType::Utf8, false, "Z."),
            ],
        });
        let validator = crate::Validator::strict(&table_spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&table_spec).unwrap());
        let addr_fields = || {
            arrow_schema::Fields::from(vec![
                Field::new("street", DataType::Utf8, true),
                Field::new("zip", DataType::Utf8, false),
            ])
        };
        // SAFETY (per arrays below): child lengths match; unchecked
        // because checked constructors reject the null `zip` under
        // test in a non-nullable field (as read from a file).
        let table_values = |streets: Vec<Option<&str>>, zips: Vec<Option<&str>>| -> ArrayRef {
            Arc::new(unsafe {
                StructArray::new_unchecked(
                    addr_fields(),
                    vec![
                        Arc::new(StringArray::from(streets)) as ArrayRef,
                        Arc::new(StringArray::from(zips)) as ArrayRef,
                    ],
                    None,
                )
            }) as ArrayRef
        };
        // Null in the non-nullable `zip` under a valid map row fails.
        let bad = make_map_array(
            vec![0, 2],
            vec![Some("home"), Some("work")],
            table_values(vec![Some("Main"), Some("1st")], vec![Some("12345"), None]),
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("zip"), "{err}");

        // The same null under a null map row is ignored; the valid
        // second row still validates.
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("home"), Some("work")],
            table_values(vec![Some("Main"), Some("1st")], vec![None, Some("12345")]),
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // --- Map(List<Utf8>) ---
        let list_spec = map_spec(LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        });
        let validator = crate::Validator::strict(&list_spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&list_spec).unwrap());
        let list_field = || Arc::new(Field::new("element", DataType::Utf8, false));
        // SAFETY: offsets monotone/in-bounds for `elements`; unchecked
        // because the checked constructor rejects the null element
        // under test (as read from a file).
        let list_values = |offsets: Vec<i32>, elements: Vec<Option<&str>>| -> ArrayRef {
            Arc::new(unsafe {
                ListArray::new_unchecked(
                    list_field(),
                    arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(offsets)),
                    Arc::new(StringArray::from(elements)) as ArrayRef,
                    None,
                )
            }) as ArrayRef
        };
        // Null element inside a valid map row's list fails.
        let bad = make_map_array(
            vec![0, 1],
            vec![Some("tags")],
            list_values(vec![0, 2], vec![Some("x"), None]),
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");

        // The same null element under a null map row is ignored.
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("tags"), Some("more")],
            list_values(vec![0, 2, 3], vec![Some("x"), None, Some("y")]),
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // --- Map(Map<UInt64>) ---
        let map_spec_inner = map_spec(LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::UInt64),
        });
        let validator = crate::Validator::strict(&map_spec_inner).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&map_spec_inner).unwrap());
        // Inner values via the shared helper (itself unchecked).
        // Null value inside a valid outer row's inner map fails.
        let inner_bad = make_map_array(
            vec![0, 2],
            vec![Some("a"), Some("b")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None])) as ArrayRef,
            None,
            None,
        );
        let bad = make_map_array(vec![0, 1], vec![Some("outer")], inner_bad, None, None);
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null map value"), "{err}");

        // The same null under a null outer row is ignored (inner row
        // 0 sits under outer row 0; inner row 1 is fully valid).
        let inner = make_map_array(
            vec![0, 2, 3],
            vec![Some("a"), Some("b"), Some("a")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None, Some(2)])) as ArrayRef,
            None,
            None,
        );
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("outer"), Some("outer2")],
            inner,
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(sealed_schema, vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn nullable_map_values_accept_nulls_but_present_containers_recurse() {
        // `nullable: true` opts map values into nullability: a null
        // value passes and skips recursion, while a present container
        // value is still checked recursively.
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    value: Box::new(LogicalType::UInt64),
                    nullable: true,
                },
                true,
                "L.",
            )],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        let ok = make_map_array_nullable(
            vec![0, 3],
            vec![Some("a"), Some("b"), Some("c")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None, Some(3)])) as ArrayRef,
            None,
            None,
            true,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", ok)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // Map(List): entry `a` is a null list (passes); entry `b` is
        // a present list with a null element (fails).
        let list_spec = TableSchema {
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    value: Box::new(LogicalType::List {
                        element: Box::new(LogicalType::Utf8),
                    }),
                    nullable: true,
                },
                true,
                "L.",
            )],
            ..spec.clone()
        };
        let validator = crate::Validator::strict(&list_spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&list_spec).unwrap());
        let list_field = Arc::new(Field::new("element", DataType::Utf8, false));
        // SAFETY: offsets monotone/in-bounds; row 0 is the null list.
        let lists = |elements: Vec<Option<&str>>| -> ArrayRef {
            Arc::new(unsafe {
                ListArray::new_unchecked(
                    list_field.clone(),
                    arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![
                        0, 0, 2,
                    ])),
                    Arc::new(StringArray::from(elements)) as ArrayRef,
                    Some(
                        vec![false, true]
                            .into_iter()
                            .collect::<arrow::buffer::NullBuffer>(),
                    ),
                )
            }) as ArrayRef
        };
        let ok = make_map_array_nullable(
            vec![0, 2],
            vec![Some("a"), Some("b")],
            lists(vec![Some("x"), Some("y")]),
            None,
            None,
            true,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", ok)])
            .unwrap();
        validator.validate(&batch).unwrap();
        let bad = make_map_array_nullable(
            vec![0, 2],
            vec![Some("a"), Some("b")],
            lists(vec![Some("x"), None]),
            None,
            None,
            true,
        );
        let err = validator
            .build_record_batch(sealed_schema, vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");
    }

    #[test]
    fn map_hostile_buffers_fail_closed_and_paths_keep_provenance() {
        // Non-string keys, negative/overrun offsets, and mismatched
        // child lengths must return ValidationFailure, never panic
        // or silently skip duplicate-key enforcement.
        let entries_field = |key_dt: DataType| {
            Arc::new(Field::new(
                "entries",
                DataType::Struct(
                    vec![
                        Field::new("key", key_dt, false),
                        Field::new("value", DataType::UInt64, false),
                    ]
                    .into(),
                ),
                false,
            ))
        };
        // SAFETY (per call): buffers are length-consistent as noted;
        // unchecked because the hostile shapes under test are exactly
        // what checked constructors reject (as read from a file).
        let hostile = |offsets: Vec<i32>, keys: ArrayRef, values: ArrayRef| -> ArrayRef {
            let key_dt = keys.data_type().clone();
            let entries = unsafe {
                StructArray::new_unchecked(
                    arrow_schema::Fields::from(vec![
                        Field::new("key", key_dt.clone(), false),
                        Field::new("value", DataType::UInt64, false),
                    ]),
                    vec![keys, values],
                    None,
                )
            };
            Arc::new(unsafe {
                MapArray::new_unchecked(
                    entries_field(key_dt),
                    // Unchecked: negative/non-monotone hostile offsets
                    // are the point of this helper.
                    arrow::buffer::OffsetBuffer::new_unchecked(arrow::buffer::ScalarBuffer::from(
                        offsets,
                    )),
                    entries,
                    None,
                    false,
                )
            }) as ArrayRef
        };
        let lt = LogicalType::Map {
            value: Box::new(LogicalType::UInt64),
            nullable: false,
        };
        let one_uint = || Arc::new(arrow_array::UInt64Array::from(vec![1])) as ArrayRef;

        // Integer keys: duplicate enforcement cannot run, fail closed.
        let err = check_values(
            &lt,
            &hostile(
                vec![0, 1],
                Arc::new(arrow_array::Int32Array::from(vec![7])) as ArrayRef,
                one_uint(),
            ),
            None,
            0,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("m");
        assert!(err.to_string().contains("utf8 or large_utf8"), "{err}");

        // Negative start offset.
        let err = check_values(
            &lt,
            &hostile(vec![-1, 1], utf8(vec![Some("a")]), one_uint()),
            None,
            0,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("m");
        assert!(err.to_string().contains("out of bounds"), "{err}");

        // End offset beyond the values buffer.
        let err = check_values(
            &lt,
            &hostile(vec![0, 5], utf8(vec![Some("a")]), one_uint()),
            None,
            0,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("m");
        assert!(err.to_string().contains("out of bounds"), "{err}");

        // Keys/values length mismatch.
        let err = check_values(
            &lt,
            &hostile(vec![0, 1], utf8(vec![Some("a"), Some("b")]), one_uint()),
            None,
            0,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("m");
        assert!(err.to_string().contains("length mismatch"), "{err}");

        // Provenance: a null element in row 1's `k3` list reports the
        // outer row and key, not flattened list index 2.
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    value: Box::new(LogicalType::List {
                        element: Box::new(LogicalType::Utf8),
                    }),
                    nullable: false,
                },
                true,
                "L.",
            )],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        // SAFETY: offsets monotone/in-bounds; unchecked for the null
        // element under test.
        let lists = Arc::new(unsafe {
            ListArray::new_unchecked(
                Arc::new(Field::new("element", DataType::Utf8, false)),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![
                    0, 1, 2, 4,
                ])),
                Arc::new(StringArray::from(vec![
                    Some("a"),
                    Some("b"),
                    Some("c"),
                    None,
                ])) as ArrayRef,
                None,
            )
        }) as ArrayRef;
        let bad = make_map_array(
            vec![0, 2, 3],
            vec![Some("k1"), Some("k2"), Some("k3")],
            lists,
            None,
            None,
        );
        let err = validator
            .build_record_batch(sealed_schema, vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");
        // The null is element 1 of `k3`'s list (`[Some("c"), None]`) —
        // never a bogus `[0]` slice row index.
        assert_eq!(err.path, "languages[1][\"k3\"][1]", "{err}");
    }

    #[test]
    fn empty_map_still_validates_child_types_and_depth() {
        // Zero active entries must not skip child validation: the
        // bulk recursion always runs, so a mistyped or over-depth
        // `values` array fails even for `{}` maps.
        let lt = LogicalType::Map {
            value: Box::new(LogicalType::List {
                element: Box::new(LogicalType::Utf8),
            }),
            nullable: false,
        };
        let empty_mistyped = make_map_array(
            vec![0, 0],
            vec![],
            Arc::new(arrow_array::UInt64Array::from(Vec::<u64>::new())) as ArrayRef,
            None,
            None,
        );
        let err = check_values(&lt, &empty_mistyped, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("m");
        assert!(err.to_string().contains("expected list array"), "{err}");

        // Over-depth: Map + 16 lists = 17 containers over an empty
        // (but correctly nested) values array.
        let mut deep = LogicalType::Utf8;
        for _ in 0..MAX_NESTING_DEPTH {
            deep = LogicalType::List {
                element: Box::new(deep),
            };
        }
        let lt_deep = LogicalType::Map {
            value: Box::new(deep),
            nullable: false,
        };
        let mut vals: ArrayRef =
            Arc::new(StringArray::from(Vec::<Option<&str>>::new())) as ArrayRef;
        for _ in 0..MAX_NESTING_DEPTH {
            let field = Arc::new(Field::new("element", vals.data_type().clone(), false));
            // SAFETY: zero rows over `vals` (zero-entry map values);
            // unchecked to build the deep fixture uniformly.
            vals = Arc::new(unsafe {
                ListArray::new_unchecked(
                    field,
                    arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![0])),
                    vals,
                    None,
                )
            }) as ArrayRef;
        }
        let empty_deep = make_map_array(vec![0, 0], vec![], vals, None, None);
        let err = check_values(&lt_deep, &empty_deep, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("m");
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn hostile_struct_field_column_mismatch_fails_closed() {
        // Unchecked structs whose `fields` disagree with `columns`
        // (or with the spec) must return failures, never panic on
        // positional indexing (Open) or silently skip trailing
        // fields (Strict zip).
        let lt = LogicalType::Table {
            fields: vec![
                ColumnSpec::new("a", LogicalType::Utf8, true, "A."),
                ColumnSpec::new("b", LogicalType::Utf8, false, "B."),
            ],
        };
        let fields_ab = arrow_schema::Fields::from(vec![
            Field::new("a", DataType::Utf8, true),
            Field::new("b", DataType::Utf8, false),
        ]);
        // SAFETY: the mismatch is the fixture under test.
        let short_columns = Arc::new(unsafe {
            StructArray::new_unchecked(fields_ab, vec![utf8(vec![Some("x")])], None)
        }) as ArrayRef;
        for mode in [ValidationMode::Strict, ValidationMode::Open] {
            let err = check_values(&lt, &short_columns, None, 0, mode)
                .unwrap_err()
                .render("t");
            assert!(err.to_string().contains("length mismatch"), "{err}");
        }

        // Fields/columns agree with each other (one column) but not
        // with the two-field spec.
        let fields_a = arrow_schema::Fields::from(vec![Field::new("a", DataType::Utf8, true)]);
        // SAFETY: internally consistent one-column struct.
        let one_column = Arc::new(unsafe {
            StructArray::new_unchecked(fields_a, vec![utf8(vec![Some("x")])], None)
        }) as ArrayRef;
        let err = check_values(&lt, &one_column, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("t");
        assert!(err.to_string().contains("column count mismatch"), "{err}");
        let err = check_values(&lt, &one_column, None, 0, ValidationMode::Open)
            .unwrap_err()
            .render("t");
        assert!(err.to_string().contains("not found"), "{err}");
    }

    #[test]
    fn build_record_batch_rebinds_default_map_builder_output() {
        use arrow_array::builder::{MapBuilder, StringBuilder, UInt64Builder};

        // Default `MapBuilder` output (`entries`/`keys`/`values`)
        // validates structurally against the sealed schema
        // (`entries`/`key`/`value`); assembly rebinds the array to
        // the schema fields instead of failing in `RecordBatch::try_new`.
        let spec = map_spec(LogicalType::UInt64);
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        let mut builder = MapBuilder::new(None, StringBuilder::new(), UInt64Builder::new())
            .with_values_field(Field::new("values", DataType::UInt64, false));
        builder.keys().append_value("Rust");
        builder.values().append_value(918234);
        builder.append(true).unwrap();
        let map = builder.finish();
        let expected_dt = sealed_schema.field(0).data_type().clone();
        assert_ne!(map.data_type(), &expected_dt, "producer spellings differ");
        let validator = crate::Validator::strict(&spec).unwrap();
        let batch = validator
            .build_record_batch(
                sealed_schema,
                vec![("languages", Arc::new(map) as ArrayRef)],
            )
            .unwrap();
        assert_eq!(batch.column(0).data_type(), &expected_dt);
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn build_record_batch_never_forges_keys_sorted() {
        use arrow_array::builder::{MapBuilder, StringBuilder, UInt64Builder};

        // A schema declaring `keys_sorted = true` must only produce
        // `MapArray`s that actually carry sorted keys: unsorted
        // producer output is rejected, sorted output is rebound.
        let spec = map_spec(LogicalType::UInt64);
        let sealed = crate::to_sealed_arrow_schema(&spec).unwrap();
        let sorted_schema = Arc::new(ArrowSchema::new_with_metadata(
            vec![Field::new_map(
                "languages",
                "entries",
                Field::new("key", DataType::Utf8, false),
                Field::new("value", DataType::UInt64, false),
                true,
                true,
            )],
            sealed.metadata().clone(),
        ));
        let build = |keys: [&str; 2]| -> ArrayRef {
            let mut builder = MapBuilder::new(None, StringBuilder::new(), UInt64Builder::new())
                .with_values_field(Field::new("values", DataType::UInt64, false));
            for (i, k) in keys.iter().enumerate() {
                builder.keys().append_value(*k);
                builder.values().append_value(i as u64);
            }
            builder.append(true).unwrap();
            Arc::new(builder.finish()) as ArrayRef
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let err = validator
            .build_record_batch(
                Arc::clone(&sorted_schema),
                vec![("languages", build(["Rust", "Go"]))],
            )
            .unwrap_err();
        assert!(err.to_string().contains("not sorted"), "{err}");
        assert_eq!(err.path, "languages[0]", "{err}");

        let batch = validator
            .build_record_batch(sorted_schema, vec![("languages", build(["Go", "Rust"]))])
            .unwrap();
        let map = batch.column(0).as_any().downcast_ref::<MapArray>().unwrap();
        assert!(map.ordered(), "verified sorted keys rebound as sorted");
    }

    #[test]
    fn open_missing_field_message_matches_rendered_path() {
        // `ValidationFailure.path` and `.message` must agree at any
        // nesting depth (the message is formatted from the rendered
        // path at render time).
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "m",
                LogicalType::Map {
                    value: Box::new(LogicalType::Table {
                        fields: vec![ColumnSpec::new(
                            "inner",
                            LogicalType::Table {
                                fields: vec![ColumnSpec::new(
                                    "zip",
                                    LogicalType::Utf8,
                                    false,
                                    "Z.",
                                )],
                            },
                            true,
                            "I.",
                        )],
                    }),
                    nullable: false,
                },
                true,
                "M.",
            )],
        };
        let validator = crate::Validator::open(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        // Inner struct carries `other` instead of the required `zip`.
        // SAFETY: lengths are consistent (one row throughout); the
        // field mismatch is the fixture under test.
        let inner = unsafe {
            StructArray::new_unchecked(
                arrow_schema::Fields::from(vec![Field::new("other", DataType::Utf8, true)]),
                vec![utf8(vec![Some("x")])],
                None,
            )
        };
        let inner_dt = inner.data_type().clone();
        let outer = Arc::new(unsafe {
            StructArray::new_unchecked(
                arrow_schema::Fields::from(vec![Field::new("inner", inner_dt, true)]),
                vec![Arc::new(inner) as ArrayRef],
                None,
            )
        }) as ArrayRef;
        let map = make_map_array(vec![0, 1], vec![Some("k")], outer, None, None);
        // SAFETY: one column of length 1; its dtype deliberately
        // disagrees with the sealed schema (missing `zip`) to reach
        // the Open walker, exactly as a reader-side batch could.
        let batch = unsafe { RecordBatch::new_unchecked(sealed_schema, vec![map], 1) };
        let err = validator.validate(&batch).unwrap_err();
        assert_eq!(err.path, "m.inner.zip", "{err}");
        assert!(err.message.contains("`m.inner.zip`"), "{err}");
        assert!(
            err.message
                .contains("expected field `zip` exactly once: not found"),
            "{err}"
        );
    }

    #[test]
    fn build_with_custom_mapper_uses_it_for_schema_and_arrays() {
        fn cik_mapper(
            name: &str,
            _params: &std::collections::BTreeMap<String, String>,
        ) -> Option<DataType> {
            (name == "cik").then_some(DataType::Int64)
        }
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "cik",
                LogicalType::custom_with_params("cik", [("digits", "10")]),
                true,
                "C.",
            )],
        };
        let schema = crate::to_sealed_arrow_schema_with_custom(&spec, cik_mapper).unwrap();
        let validator = crate::Validator::strict(&spec)
            .unwrap()
            .with_custom_mapper(cik_mapper);
        let batch = validator
            .build_record_batch(
                Arc::new(schema),
                vec![(
                    "cik",
                    Arc::new(arrow_array::Int64Array::from(vec![42])) as ArrayRef,
                )],
            )
            .unwrap();
        validator.validate(&batch).unwrap();

        // The default (Utf8) mapper rejects the Int64-mapped schema.
        let plain = crate::Validator::strict(&spec).unwrap();
        let schema = crate::to_sealed_arrow_schema_with_custom(&spec, cik_mapper).unwrap();
        let err = plain
            .build_record_batch(
                Arc::new(schema),
                vec![(
                    "cik",
                    Arc::new(arrow_array::Int64Array::from(vec![42])) as ArrayRef,
                )],
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("expected Utf8, got Int64"),
            "{err}"
        );
    }

    #[test]
    fn defensive_guards_fire_on_forced_mismatched_arrays() {
        // Unreachable through `Validator` (construction + schema checks
        // fire first), so exercise the private workers directly: depth
        // cap and container downcasts must fail closed, never panic.
        let array: ArrayRef = Arc::new(BooleanArray::from(vec![true])) as ArrayRef;
        let mut deep = LogicalType::Utf8;
        for _ in 0..=MAX_NESTING_DEPTH {
            deep = LogicalType::List {
                element: Box::new(deep),
            };
        }
        let column = ColumnSpec::new("deep", deep, true, "D.");
        let err = check_array(&column, &array, &crate::DefaultMapper).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        let err = check_values(
            &LogicalType::Utf8,
            &array,
            None,
            MAX_NESTING_DEPTH + 1,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("deep");
        assert!(err.to_string().contains("exceeds max"), "{err}");
        let table = LogicalType::Table {
            fields: vec![ColumnSpec::new("x", LogicalType::Utf8, true, "X.")],
        };
        let err = check_values(&table, &array, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("t");
        assert!(err.to_string().contains("expected struct array"), "{err}");
        let list = LogicalType::List {
            element: Box::new(LogicalType::Int32),
        };
        let err = check_values(&list, &array, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("l");
        assert!(err.to_string().contains("expected list array"), "{err}");
        let map = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Int32),
        };
        let err = check_values(&map, &array, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("m");
        assert!(err.to_string().contains("expected map array"), "{err}");
    }

    #[test]
    fn open_struct_walk_rejects_duplicates_and_skips_missing_nullable() {
        // Direct-worker coverage (schema validation fires first on
        // the public path): an Open struct walk must fail closed on
        // a duplicated field name and skip a missing nullable field.
        let lt = LogicalType::Table {
            fields: vec![
                ColumnSpec::new("a", LogicalType::Utf8, true, "A."),
                ColumnSpec::new("b", LogicalType::Int64, false, "B."),
            ],
        };
        let dup_fields = arrow_schema::Fields::from(vec![
            Field::new("a", DataType::Utf8, true),
            Field::new("a", DataType::Utf8, true),
            Field::new("b", DataType::Int64, false),
        ]);
        // SAFETY: lengths are consistent (one row throughout); the
        // duplicated field name is the fixture under test.
        let dup = Arc::new(unsafe {
            StructArray::new_unchecked(
                dup_fields,
                vec![
                    utf8(vec![Some("x")]),
                    utf8(vec![Some("y")]),
                    Arc::new(arrow_array::Int64Array::from(vec![1])) as ArrayRef,
                ],
                None,
            )
        }) as ArrayRef;
        let err = check_values(&lt, &dup, None, 0, ValidationMode::Open)
            .unwrap_err()
            .render("t");
        assert_eq!(err.path, "t.a", "{err}");
        assert!(
            err.message
                .contains("expected field `a` exactly once: duplicate field"),
            "{err}"
        );

        let only_b = Arc::new(unsafe {
            StructArray::new_unchecked(
                arrow_schema::Fields::from(vec![Field::new("b", DataType::Int64, false)]),
                vec![Arc::new(arrow_array::Int64Array::from(vec![1])) as ArrayRef],
                None,
            )
        }) as ArrayRef;
        assert!(check_values(&lt, &only_b, None, 0, ValidationMode::Open).is_ok());
    }

    #[test]
    fn list_hostile_offsets_and_nested_error_translation() {
        use arrow::buffer::{OffsetBuffer, ScalarBuffer};

        let lt = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        // SAFETY: the overrun end offset is the fixture under test;
        // the constructor itself performs no bounds validation.
        let hostile = Arc::new(unsafe {
            ListArray::new_unchecked(
                Arc::new(Field::new("element", DataType::Utf8, false)),
                OffsetBuffer::new_unchecked(ScalarBuffer::from(vec![0, 5])),
                utf8(vec![Some("a")]),
                None,
            )
        }) as ArrayRef;
        let err = check_values(&lt, &hostile, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("l");
        assert_eq!(err.path, "l[0]", "{err}");
        assert!(err.message.contains("list offsets out of bounds"), "{err}");

        // A null in a non-nullable struct field inside row 1 must be
        // translated back to (row, element offset), not reported at
        // the flattened values index.
        let fields = arrow_schema::Fields::from(vec![Field::new("x", DataType::Utf8, false)]);
        // SAFETY: lengths are consistent (2 rows throughout); the
        // unmasked null in the non-nullable field is the fixture
        // under test, exactly as a file reader could produce it.
        let values = Arc::new(unsafe {
            StructArray::new_unchecked(fields.clone(), vec![utf8(vec![Some("a"), None])], None)
        }) as ArrayRef;
        let lists = Arc::new(ListArray::new(
            Arc::new(Field::new("element", DataType::Struct(fields), false)),
            OffsetBuffer::new(ScalarBuffer::from(vec![0, 1, 2])),
            values,
            None,
        )) as ArrayRef;
        let lt = LogicalType::List {
            element: Box::new(LogicalType::Table {
                fields: vec![ColumnSpec::new("x", LogicalType::Utf8, false, "X.")],
            }),
        };
        let err = check_values(&lt, &lists, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("vals");
        assert_eq!(err.path, "vals[1][0].x", "{err}");
        assert!(
            err.message
                .contains("non-nullable column `x` contains 1 null(s)"),
            "{err}"
        );
    }

    #[test]
    fn container_entry_depth_guards_fire_directly() {
        // A `Table`/`Map` entered at the depth bound fails on entry
        // even before any child (or downcast) is examined.
        let array: ArrayRef = Arc::new(BooleanArray::from(vec![true])) as ArrayRef;
        let table = LogicalType::Table { fields: vec![] };
        let err = check_values(
            &table,
            &array,
            None,
            MAX_NESTING_DEPTH,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("t");
        assert!(err.message.contains("exceeds max"), "{err}");

        let map = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Utf8),
        };
        let err = check_values(
            &map,
            &array,
            None,
            MAX_NESTING_DEPTH,
            ValidationMode::Strict,
        )
        .unwrap_err()
        .render("m");
        assert!(err.message.contains("exceeds max"), "{err}");
    }

    #[test]
    fn non_nullable_column_reports_first_null_row() {
        let column = ColumnSpec::new("c", LogicalType::Utf8, false, "C.");
        // Two nulls: attribution must stay on the first (row 2) while
        // the count covers both.
        let array = utf8(vec![Some("a"), Some("b"), None, None]);
        let loc =
            check_column_values(&column, &array, None, 0, ValidationMode::Strict).unwrap_err();
        assert_eq!(loc.row, Some(2));
        let err = loc.render("c");
        assert_eq!(err.path, "c", "{err}");
        assert!(
            err.message
                .contains("non-nullable column `c` contains 2 null(s)"),
            "{err}"
        );
    }

    #[test]
    fn large_utf8_map_keys_duplicate_reports_key() {
        // The `LargeStringArray` key arm must resolve keys for
        // duplicate detection and error provenance exactly like the
        // `StringArray` arm.
        let entries_fields = arrow_schema::Fields::from(vec![
            Field::new("key", DataType::LargeUtf8, false),
            Field::new("value", DataType::UInt64, false),
        ]);
        // SAFETY: lengths are consistent (2 entries, offsets [0, 2]);
        // unchecked only to pair `LargeUtf8` keys with entries.
        let entries = unsafe {
            StructArray::new_unchecked(
                entries_fields.clone(),
                vec![
                    Arc::new(arrow_array::LargeStringArray::from(vec![
                        Some("a"),
                        Some("a"),
                    ])) as ArrayRef,
                    Arc::new(arrow_array::UInt64Array::from(vec![1, 2])) as ArrayRef,
                ],
                None,
            )
        };
        let map = Arc::new(unsafe {
            MapArray::new_unchecked(
                Arc::new(Field::new(
                    "entries",
                    DataType::Struct(entries_fields),
                    false,
                )),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![0, 2])),
                entries,
                None,
                false,
            )
        }) as ArrayRef;
        let lt = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::UInt64),
        };
        let err = check_values(&lt, &map, None, 0, ValidationMode::Strict)
            .unwrap_err()
            .render("m");
        assert_eq!(err.path, "m[0][\"a\"]", "{err}");
        assert!(err.message.contains("duplicate map key `a`"), "{err}");
    }

    #[test]
    fn rebind_guards_leave_mismatched_arrays_untouched_and_rebind_containers() {
        use arrow::buffer::{OffsetBuffer, ScalarBuffer};

        fn struct_dt(fields: Vec<Field>) -> DataType {
            DataType::Struct(arrow_schema::Fields::from(fields))
        }

        // List: a non-list array against a List expectation is cloned
        // untouched; a list under a producer element name is rebound
        // to the expected field.
        let expected_list = DataType::List(Arc::new(Field::new("element", DataType::Int32, false)));
        let text = utf8(vec![Some("x")]);
        let rebound = rebind_array(&text, &expected_list, "c").unwrap();
        assert_eq!(rebound.data_type(), &DataType::Utf8);

        let producer_list = Arc::new(ListArray::new(
            Arc::new(Field::new("item", DataType::Int32, false)),
            OffsetBuffer::new(ScalarBuffer::from(vec![0, 2])),
            Arc::new(arrow_array::Int32Array::from(vec![1, 2])) as ArrayRef,
            None,
        )) as ArrayRef;
        let rebound = rebind_array(&producer_list, &expected_list, "c").unwrap();
        assert_eq!(rebound.data_type(), &expected_list);
        let rebound_list = rebound.as_any().downcast_ref::<ListArray>().unwrap();
        assert_eq!(rebound_list.values().len(), 2);

        // Map guards: non-map array, non-struct entries expectation,
        // and a one-field entries expectation all clone untouched.
        let map = make_map_array(
            vec![0, 1],
            vec![Some("a")],
            Arc::new(arrow_array::UInt64Array::from(vec![7])) as ArrayRef,
            None,
            None,
        );
        let map_dt = map.data_type().clone();
        let rebound = rebind_array(&text, &map_dt, "m").unwrap();
        assert_eq!(rebound.data_type(), &DataType::Utf8);

        let bad_entries = DataType::Map(
            Arc::new(Field::new("entries", DataType::Utf8, false)),
            false,
        );
        let rebound = rebind_array(&map, &bad_entries, "m").unwrap();
        assert_eq!(rebound.data_type(), &map_dt);

        let one_field = DataType::Map(
            Arc::new(Field::new(
                "entries",
                struct_dt(vec![Field::new("key", DataType::Utf8, false)]),
                false,
            )),
            false,
        );
        let rebound = rebind_array(&map, &one_field, "m").unwrap();
        assert_eq!(rebound.data_type(), &map_dt);

        // Struct: renamed fields rebind; a field-count mismatch
        // clones untouched.
        let strukt = Arc::new(StructArray::new(
            arrow_schema::Fields::from(vec![Field::new("a", DataType::Utf8, true)]),
            vec![utf8(vec![Some("x")])],
            None,
        )) as ArrayRef;
        let renamed = struct_dt(vec![Field::new("x", DataType::Utf8, true)]);
        let rebound = rebind_array(&strukt, &renamed, "t").unwrap();
        assert_eq!(rebound.data_type(), &renamed);

        let two_fields = struct_dt(vec![
            Field::new("x", DataType::Utf8, true),
            Field::new("y", DataType::Utf8, true),
        ]);
        let rebound = rebind_array(&strukt, &two_fields, "t").unwrap();
        assert_eq!(rebound.data_type(), strukt.data_type());

        // A non-struct array against a Struct expectation is also
        // cloned untouched.
        let rebound = rebind_array(&text, &renamed, "t").unwrap();
        assert_eq!(rebound.data_type(), &DataType::Utf8);

        // Scalar expectations never rewrite the array.
        let rebound = rebind_array(&text, &DataType::Int64, "c").unwrap();
        assert_eq!(rebound.data_type(), &DataType::Utf8);
    }

    #[test]
    fn unsorted_map_row_guards_via_rebind() {
        // `keys_sorted` may only be upgraded after verifying order:
        // large-string keys verify through their own arm, non-string
        // keys and out-of-bounds offsets fail closed at row 0, and a
        // null row is skipped rather than inspected.
        let hostile = |offsets: Vec<i32>, keys: ArrayRef, nulls: Option<Vec<bool>>| -> ArrayRef {
            let key_dt = keys.data_type().clone();
            let n = keys.len();
            // SAFETY: buffers are length-consistent except for the
            // offsets under test; unchecked as in `make_map_array`.
            let entries = unsafe {
                StructArray::new_unchecked(
                    arrow_schema::Fields::from(vec![
                        Field::new("key", key_dt.clone(), false),
                        Field::new("value", DataType::UInt64, false),
                    ]),
                    vec![
                        keys,
                        Arc::new(arrow_array::UInt64Array::from(vec![1u64; n])) as ArrayRef,
                    ],
                    None,
                )
            };
            Arc::new(unsafe {
                MapArray::new_unchecked(
                    Arc::new(Field::new(
                        "entries",
                        DataType::Struct(arrow_schema::Fields::from(vec![
                            Field::new("key", key_dt.clone(), false),
                            Field::new("value", DataType::UInt64, false),
                        ])),
                        false,
                    )),
                    arrow::buffer::OffsetBuffer::new_unchecked(arrow::buffer::ScalarBuffer::from(
                        offsets,
                    )),
                    entries,
                    nulls.map(|v| v.into_iter().collect::<arrow::buffer::NullBuffer>()),
                    false,
                )
            }) as ArrayRef
        };
        let sorted_dt = |key_dt: DataType| {
            DataType::Map(
                Arc::new(Field::new(
                    "key_value",
                    DataType::Struct(arrow_schema::Fields::from(vec![
                        Field::new("keys", key_dt, false),
                        Field::new("values", DataType::UInt64, false),
                    ])),
                    false,
                )),
                true,
            )
        };

        // LargeUtf8 keys, descending: rejected.
        let map = hostile(
            vec![0, 2],
            Arc::new(arrow_array::LargeStringArray::from(vec!["b", "a"])) as ArrayRef,
            None,
        );
        let err = rebind_array(&map, &sorted_dt(DataType::LargeUtf8), "m").unwrap_err();
        assert_eq!(err.path, "m[0]", "{err}");
        assert!(err.message.contains("not sorted"), "{err}");

        // Integer keys cannot be order-verified: fail closed.
        let map = hostile(
            vec![0, 2],
            Arc::new(arrow_array::Int32Array::from(vec![2, 1])) as ArrayRef,
            None,
        );
        let err = rebind_array(&map, &sorted_dt(DataType::Int32), "m").unwrap_err();
        assert_eq!(err.path, "m[0]", "{err}");

        // End offset beyond the keys buffer: fail closed at row 0.
        let map = hostile(vec![0, 3], utf8(vec![Some("a"), Some("b")]), None);
        let err = rebind_array(&map, &sorted_dt(DataType::Utf8), "m").unwrap_err();
        assert_eq!(err.path, "m[0]", "{err}");

        // Null first row skipped; the valid second row is sorted, so
        // the upgrade succeeds and rebinds as ordered.
        let map = hostile(
            vec![0, 1, 3],
            utf8(vec![Some("x"), Some("a"), Some("b")]),
            Some(vec![false, true]),
        );
        let rebound = rebind_array(&map, &sorted_dt(DataType::Utf8), "m").unwrap();
        let rebound_map = rebound.as_any().downcast_ref::<MapArray>().unwrap();
        assert!(
            rebound_map.ordered(),
            "verified sorted keys rebound as sorted"
        );
    }
}
