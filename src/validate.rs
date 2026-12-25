//! Runtime value validation: check a `serde_json::Value` against a [`TableSchema`].
//!
//! This is the read/write-path counterpart to [`diff`]/[`require_backward_compatible`]:
//! those gate *schema evolution*, this gates *data* — every non-nullable
//! column present, JSON types matching [`LogicalType`], nested `Table`s
//! recursed. Extra object fields are allowed (forward-compatible readers
//! ignore what they don't know); missing non-nullable fields and type
//! mismatches fail.
//!
//! Representation rules (JSON has no dates, bytes, or decimals):
//! - integer widths are range-checked (`as_i64`/`as_u64` plus bounds),
//! - floats accept any JSON number,
//! - `Utf8`/`LargeUtf8`/`Binary`/`LargeBinary` accept JSON strings
//!   (bytes travel base64-encoded; validation checks the carrier, not the payload),
//! - dates/times/timestamps/durations/intervals accept strings or numbers
//!   (ISO-8601 text or epoch numerics — the lockfile pins the logical type,
//!   not the wire representation),
//! - `Decimal128`/`Decimal256` accept strings or numbers,
//! - `Custom` accepts strings (the documented default physical storage),
//! - `Table` requires a JSON object and recurses into its fields,
//! - `List { element }` requires a JSON array and validates every element
//!   against `element` (null elements are rejected; nullability is a
//!   column-level property, not an element-level one),
//! - `Map { value, nullable }` requires a JSON object and validates
//!   every value against `value` (null values are rejected by default,
//!   like list elements, and accepted when `nullable: true`).
//!   Map keys are data, not columns: arbitrary keys pass in both modes
//!   and the strict undeclared-field check never applies inside a map
//!   (it still applies to `Table` values nested inside the map).
//!
//! Directional split ([`ValidationMode`]): readers use
//! [`Validator::open`] ([`ValidationMode::Open`], unknown keys ignored so
//! old binaries keep parsing newer artifacts); writers and
//! struct-conformance tests use [`Validator::strict`]
//! ([`ValidationMode::Strict`], undeclared keys fail, so adding a struct
//! field without updating the [`TableSchema`] fails immediately). Both
//! modes share one single-pass walker; strict adds an `O(1)` matched-key
//! count per object, with the linear extra-key search running only on the
//! cold error path.
//!
//! The same [`Validator`] validates every format through the [`Validate`]
//! trait (JSON values here, Arrow schemas/batches under the `arrow` /
//! `arrow-array` features), with the mode, stamp policy
//! ([`StampPolicy`]), and custom-type mapper carried as data instead of
//! function-name suffixes. JSON validation above is structural wire
//! checking (decimals, temporals, and binaries travel as strings/numbers
//! and are not format-checked); Arrow validation is exact physical-type
//! checking. That boundary is intentional: JSON has no native
//! decimal/timestamp/binary types to check against.
//!
//! Recursion depth is capped at [`MAX_NESTING_DEPTH`]: `List`, `Map`, and
//! `Table` levels each count as one unit, matching the seal-time bound,
//! so validated values can never nest deeper than a sealed lockfile.
//!
//! [`TableSchema`]: crate::TableSchema
//! [`MAX_NESTING_DEPTH`]: crate::MAX_NESTING_DEPTH
//! [`diff`]: crate::diff
//! [`require_backward_compatible`]: crate::require_backward_compatible
//! [`ValidationMode`]: crate::validate::ValidationMode
//! [`ValidationMode::Open`]: crate::validate::ValidationMode::Open
//! [`ValidationMode::Strict`]: crate::validate::ValidationMode::Strict
//! [`Validator`]: crate::validate::Validator
//! [`Validator::open`]: crate::validate::Validator::open
//! [`Validator::strict`]: crate::validate::Validator::strict
//! [`Validate`]: crate::validate::Validate
//! [`StampPolicy`]: crate::validate::StampPolicy

use crate::{ColumnSpec, LogicalType, TableSchema};

/// One validation failure: dot-separated `path` plus human `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationFailure {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for ValidationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ValidationFailure {}

/// Directional validation mode: the read/write split every consumer needs.
///
/// * [`ValidationMode::Open`]: readers ignore unknown keys, so old
///   binaries keep parsing newer artifacts and unmigrated logs.
/// * [`ValidationMode::Strict`]: writers and struct-conformance tests
///   reject undeclared keys, so adding a struct field without updating
///   the [`TableSchema`] fails immediately.
///
/// Both modes share one single-pass walker; strict adds an `O(1)`
/// matched-key count per object, with the linear extra-key search running
/// only on the cold error path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    Open,
    Strict,
}

/// How the `schema_seal.*` stamp (schema `id` / `version` / `fingerprint`
/// metadata) is treated when validating Arrow schemas and batches. JSON
/// targets carry no stamp and ignore this policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampPolicy {
    /// Require the stamp to be present and match the spec.
    Required,
    /// Allow a wholly unstamped external schema (for example a Parquet
    /// file written without the stamp), but a stamped one must carry
    /// all three `schema_seal.*` keys matching the spec: partial or
    /// stripped stamps fail.
    Optional,
    /// Ignore schema metadata entirely; check names/types/nullability
    /// only. Replaces ad-hoc field-shape comparisons for containers
    /// whose readers drop top-level schema metadata.
    Ignore,
}

/// Default [`Validator`] mapper slot: no `Custom` mapping, so custom
/// scalars use the documented default `Utf8` physical storage. Under the
/// `arrow` feature it implements `CustomTypeMapper` that way.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultMapper;

/// Validate `target` against a compiled [`Validator`]. Implemented for
/// every format that can be checked against a [`TableSchema`]: JSON
/// values (core), Arrow schemas and record batches (`arrow` /
/// `arrow-array`), and `Stamped` wrappers pairing a target with an
/// external metadata source (for example a Parquet footer).
pub trait Validate<T: ?Sized> {
    fn validate(&self, target: &T) -> Result<(), ValidationFailure>;
}

/// Compiled, reusable contract validator for one [`TableSchema`].
///
/// Construction validates the spec once (clean id/version/column names,
/// per-level uniqueness, custom names, decimal bounds, nesting depth,
/// the same checks `SealedFile::seal` applies) and caches
/// `fingerprint_hex`, so per-call validation pays no SHA-256 and there
/// is no caller-supplied fingerprint string to keep in sync. Build one
/// at startup (or in test setup) and reuse it for every row, schema,
/// and batch:
///
/// ```no_run
/// # use schema_seal::{TableSchema, Validator};
/// # fn demo(spec: &TableSchema) -> Result<(), Box<dyn std::error::Error>> {
/// let strict = Validator::strict(spec)?;
/// let open = Validator::open(spec)?.with_stamp(schema_seal::StampPolicy::Optional);
/// # let _ = (strict, open);
/// # Ok(())
/// # }
/// ```
///
/// The generic `M` is the custom-type mapper slot (see
/// `CustomTypeMapper` under the `arrow` feature); JSON validation
/// ignores it.
pub struct Validator<'a, M = DefaultMapper> {
    spec: &'a TableSchema,
    fingerprint: String,
    mode: ValidationMode,
    stamp: StampPolicy,
    // Read only by the Arrow `Validate` impls (`arrow` feature); in core
    // builds JSON validation ignores it, but the slot must exist so
    // `with_custom_mapper` has the same shape in every feature set.
    #[cfg_attr(not(feature = "arrow"), allow(dead_code))]
    mapper: M,
}

impl<M> std::fmt::Debug for Validator<'_, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validator")
            .field("spec", &self.spec.id)
            .field("fingerprint", &self.fingerprint)
            .field("mode", &self.mode)
            .field("stamp", &self.stamp)
            .finish_non_exhaustive()
    }
}

impl<'a> Validator<'a, DefaultMapper> {
    /// Closed-world validator: exact column set (and order, when the
    /// spec is order-significant), undeclared fields/columns fail.
    pub fn strict(spec: &'a TableSchema) -> Result<Self, crate::SealError> {
        Self::with_mode(spec, ValidationMode::Strict)
    }

    /// Open-world reader validator: tolerates extra fields/columns
    /// (newer writer) and missing nullable fields/columns (older
    /// writer), matching backward-transitive evolution.
    pub fn open(spec: &'a TableSchema) -> Result<Self, crate::SealError> {
        Self::with_mode(spec, ValidationMode::Open)
    }

    fn with_mode(spec: &'a TableSchema, mode: ValidationMode) -> Result<Self, crate::SealError> {
        crate::validate_schema(spec)?;
        Ok(Self {
            spec,
            fingerprint: spec.fingerprint_hex(),
            mode,
            stamp: StampPolicy::Required,
            mapper: DefaultMapper,
        })
    }
}

impl<'a, M> Validator<'a, M> {
    /// Override how the `schema_seal.*` Arrow stamp is treated.
    pub fn with_stamp(mut self, stamp: StampPolicy) -> Self {
        self.stamp = stamp;
        self
    }

    /// Swap in a custom-type mapper (for example a closure mapping
    /// `Custom` scalars to physical Arrow types). The cached
    /// fingerprint and mode carry over.
    pub fn with_custom_mapper<U>(self, mapper: U) -> Validator<'a, U> {
        Validator {
            spec: self.spec,
            fingerprint: self.fingerprint,
            mode: self.mode,
            stamp: self.stamp,
            mapper,
        }
    }

    /// The spec this validator was compiled from.
    pub fn spec(&self) -> &'a TableSchema {
        self.spec
    }

    /// `SHA-256` fingerprint (hex) of the spec, computed once at
    /// construction.
    pub fn fingerprint_hex(&self) -> &str {
        &self.fingerprint
    }

    /// The validation mode this validator was constructed with.
    pub fn mode(&self) -> ValidationMode {
        self.mode
    }

    /// The stamp policy in effect for Arrow targets.
    pub fn stamp_policy(&self) -> StampPolicy {
        self.stamp
    }

    #[cfg(feature = "arrow")]
    pub(crate) fn mapper(&self) -> &M {
        &self.mapper
    }

    /// Serialize-and-validate a Rust struct closed-world: the sample is
    /// serialized to a JSON value and checked in
    /// [`ValidationMode::Strict`] regardless of this validator's mode,
    /// so adding a struct field without updating the spec fails. This
    /// is the struct-conformance entry point the strict free functions
    /// used to serve.
    pub fn validate_struct<T: serde::Serialize>(
        &self,
        sample: &T,
    ) -> Result<(), ValidationFailure> {
        let value = serde_json::to_value(sample).map_err(|e| ValidationFailure {
            path: self.spec.id.clone(),
            message: format!("serialize {} sample: {e}", self.spec.id),
        })?;
        validate_prevalidated(self.spec, &value, ValidationMode::Strict)
    }
}

impl<M> Validate<serde_json::Value> for Validator<'_, M> {
    fn validate(&self, target: &serde_json::Value) -> Result<(), ValidationFailure> {
        validate_prevalidated(self.spec, target, self.mode)
    }
}

/// Validating entry point retained for tests that exercise the schema
/// gates on bare specs/types: re-runs the uniqueness and depth checks
/// `Validator` construction already enforced, then delegates to the
/// pre-validated walker.
#[cfg(test)]
fn validate_with_mode(
    spec: &TableSchema,
    value: &serde_json::Value,
    mode: ValidationMode,
) -> Result<(), ValidationFailure> {
    // Reject duplicate top-level names before `matched_keys < obj.len()` is
    // trusted: duplicates would let one JSON key satisfy two loop
    // iterations and mask an undeclared key in strict mode.
    check_unique_columns(&spec.id, &spec.columns)?;
    for col in &spec.columns {
        check_schema_depth(&format!("{}.{}", spec.id, col.name), &col.logical_type)?;
    }
    validate_prevalidated(spec, value, mode)
}

/// Top-level JSON walker backing the `Validate<Value>` impl and
/// `validate_struct` (strict), for specs already validated once at
/// `Validator` construction (`crate::validate_schema`: per-level column
/// uniqueness and the `MAX_NESTING_DEPTH` cap). Those invariants are
/// what make the strict `matched_keys < obj.len()` check and the
/// per-value depth guards below sound, so the hot path re-runs neither
/// the uniqueness scan nor the schema-depth walk.
fn validate_prevalidated(
    spec: &TableSchema,
    value: &serde_json::Value,
    mode: ValidationMode,
) -> Result<(), ValidationFailure> {
    // Deterministic in both modes: non-objects fail here, never silently.
    let obj = value.as_object().ok_or_else(|| ValidationFailure {
        path: spec.id.clone(),
        message: "top level must be a JSON object".into(),
    })?;
    let mut matched_keys = 0usize;
    for col in &spec.columns {
        let slot = obj.get(&col.name);
        if slot.is_some() {
            matched_keys += 1;
        }
        validate_column_with_mode_depth(&spec.id, col, slot, mode, 0)?;
    }
    if mode == ValidationMode::Strict && matched_keys < obj.len() {
        // Hot path (`matched_keys == obj.len()`) already proved zero extra
        // keys with one integer comparison and zero allocations. This cold
        // path only locates the first offender for the error message.
        let extra = obj
            .keys()
            .find(|k| !spec.columns.iter().any(|c| &c.name == *k));
        if let Some(key) = extra {
            return Err(ValidationFailure {
                path: format!("{}.{key}", spec.id),
                message: "undeclared field (add it to the schema and bump the version)".into(),
            });
        }
    }
    Ok(())
}

/// Nullability preamble + dispatch shared by top-level and nested columns.
fn validate_column_with_mode_depth(
    spec_id: &str,
    col: &ColumnSpec,
    slot: Option<&serde_json::Value>,
    mode: ValidationMode,
    depth: usize,
) -> Result<(), ValidationFailure> {
    let ctx = format!("{spec_id}.{}", col.name);
    let Some(v) = slot else {
        if col.nullable {
            return Ok(());
        }
        return Err(ValidationFailure {
            path: ctx,
            message: "missing non-nullable field".into(),
        });
    };
    if v.is_null() {
        if col.nullable {
            return Ok(());
        }
        return Err(ValidationFailure {
            path: ctx,
            message: "null for non-nullable field".into(),
        });
    }
    validate_logical_type_with_mode_depth(&ctx, &col.logical_type, v, mode, depth)
}

/// Per-level column-name uniqueness gate: strict mode trusts
/// `matched_keys < obj.len()`, which holds only when names are pairwise
/// distinct. Production specs get this from `crate::validate_schema` at
/// `Validator` construction; retained under `cfg(test)` for the test
/// shims that validate bare specs/types without a compiled `Validator`.
#[cfg(test)]
fn check_unique_columns(ctx: &str, cols: &[ColumnSpec]) -> Result<(), ValidationFailure> {
    if cols.len() <= 32 {
        for (i, a) in cols.iter().enumerate() {
            for b in &cols[..i] {
                if a.name == b.name {
                    return Err(ValidationFailure {
                        path: ctx.into(),
                        message: format!("duplicate column name `{}`", a.name),
                    });
                }
            }
        }
        return Ok(());
    }
    let mut seen = std::collections::HashSet::with_capacity(cols.len());
    for c in cols {
        if !seen.insert(c.name.as_str()) {
            return Err(ValidationFailure {
                path: ctx.into(),
                message: format!("duplicate column name `{}`", c.name),
            });
        }
    }
    Ok(())
}

/// Iterative schema-depth gate: heap-stack walk over `List`/`Map`/`Table`
/// layers, zero recursive frames. Returns `Err` the moment nesting
/// exceeds [`MAX_NESTING_DEPTH`](crate::MAX_NESTING_DEPTH), so a 50,000-deep
/// adversarial schema fails in bounded steps instead of overflowing the
/// thread stack. Production specs get this from `crate::validate_schema`
/// at `Validator` construction (the per-value walker keeps its own
/// depth guards); retained under `cfg(test)` for the test shims that
/// validate bare types without a compiled `Validator`.
#[cfg(test)]
fn check_schema_depth(ctx: &str, lt: &LogicalType) -> Result<(), ValidationFailure> {
    let mut stack: Vec<(&LogicalType, usize)> = vec![(lt, 0)];
    while let Some((node, depth)) = stack.pop() {
        match node {
            LogicalType::List { element } => {
                let next = depth + 1;
                if next > crate::MAX_NESTING_DEPTH {
                    return Err(ValidationFailure {
                        path: ctx.into(),
                        message: format!(
                            "nesting depth {next} exceeds max {}",
                            crate::MAX_NESTING_DEPTH
                        ),
                    });
                }
                stack.push((element, next));
            }
            LogicalType::Map { value, .. } => {
                let next = depth + 1;
                if next > crate::MAX_NESTING_DEPTH {
                    return Err(ValidationFailure {
                        path: ctx.into(),
                        message: format!(
                            "nesting depth {next} exceeds max {}",
                            crate::MAX_NESTING_DEPTH
                        ),
                    });
                }
                stack.push((value, next));
            }
            LogicalType::Table { fields } => {
                let next = depth + 1;
                if next > crate::MAX_NESTING_DEPTH {
                    return Err(ValidationFailure {
                        path: ctx.into(),
                        message: format!(
                            "nesting depth {next} exceeds max {}",
                            crate::MAX_NESTING_DEPTH
                        ),
                    });
                }
                // Uniqueness per table level, once per entry point: keeps
                // `matched_keys < obj.len()` sound in strict mode without
                // paying per value.
                check_unique_columns(ctx, fields)?;
                for f in fields {
                    stack.push((&f.logical_type, next));
                }
            }
            // Leaf scalars carry no nesting: enumerated exhaustively (no
            // wildcard) so a future composite `LogicalType` variant fails
            // to compile here until depth handling is defined for it.
            LogicalType::Null
            | LogicalType::Boolean
            | LogicalType::Int8
            | LogicalType::Int16
            | LogicalType::Int32
            | LogicalType::Int64
            | LogicalType::UInt8
            | LogicalType::UInt16
            | LogicalType::UInt32
            | LogicalType::UInt64
            | LogicalType::Float16
            | LogicalType::Float32
            | LogicalType::Float64
            | LogicalType::Decimal128 { .. }
            | LogicalType::Decimal256 { .. }
            | LogicalType::Utf8
            | LogicalType::LargeUtf8
            | LogicalType::Binary
            | LogicalType::LargeBinary
            | LogicalType::Date32
            | LogicalType::Date64
            | LogicalType::Time32Seconds
            | LogicalType::Time32Millis
            | LogicalType::Time64Micros
            | LogicalType::Time64Nanos
            | LogicalType::TimestampSecondsUtc
            | LogicalType::TimestampMillisUtc
            | LogicalType::TimestampMicrosUtc
            | LogicalType::TimestampNanosUtc
            | LogicalType::DurationSeconds
            | LogicalType::DurationMillis
            | LogicalType::DurationMicros
            | LogicalType::DurationNanos
            | LogicalType::IntervalYearMonth
            | LogicalType::IntervalDayTime
            | LogicalType::IntervalMonthDayNano
            | LogicalType::Custom { .. } => {}
        }
    }
    Ok(())
}

/// JSON-type check for one scalar or nested table value (non-null;
/// nullability is handled by the column preamble).
fn validate_logical_type_with_mode_depth(
    ctx: &str,
    lt: &LogicalType,
    v: &serde_json::Value,
    mode: ValidationMode,
    depth: usize,
) -> Result<(), ValidationFailure> {
    if depth > crate::MAX_NESTING_DEPTH {
        return Err(ValidationFailure {
            path: ctx.into(),
            message: format!(
                "nesting depth {depth} exceeds max {}",
                crate::MAX_NESTING_DEPTH
            ),
        });
    }
    let err = |message: &str| ValidationFailure {
        path: ctx.into(),
        message: message.into(),
    };
    let ranged_int = |v: &serde_json::Value, min: i128, max: i128, label: &str| {
        let n = v.as_i64().ok_or_else(|| err(label))? as i128;
        if (min..=max).contains(&n) {
            Ok(())
        } else {
            Err(err(label))
        }
    };
    let ranged_uint = |v: &serde_json::Value, max: u128, label: &str| {
        let n = v.as_u64().ok_or_else(|| err(label))? as u128;
        if n <= max {
            Ok(())
        } else {
            Err(err(label))
        }
    };
    match lt {
        LogicalType::Null => {
            if v.is_null() {
                Ok(())
            } else {
                Err(err("expected null"))
            }
        }
        LogicalType::Boolean => {
            if v.is_boolean() {
                Ok(())
            } else {
                Err(err("expected boolean"))
            }
        }
        LogicalType::Int8 => ranged_int(v, i8::MIN as i128, i8::MAX as i128, "expected int8"),
        LogicalType::Int16 => ranged_int(v, i16::MIN as i128, i16::MAX as i128, "expected int16"),
        LogicalType::Int32 => ranged_int(v, i32::MIN as i128, i32::MAX as i128, "expected int32"),
        LogicalType::Int64 => {
            if v.as_i64().is_some() {
                Ok(())
            } else {
                Err(err("expected JSON integer"))
            }
        }
        LogicalType::UInt8 => ranged_uint(v, u8::MAX as u128, "expected uint8"),
        LogicalType::UInt16 => ranged_uint(v, u16::MAX as u128, "expected uint16"),
        LogicalType::UInt32 => ranged_uint(v, u32::MAX as u128, "expected uint32"),
        LogicalType::UInt64 => {
            if v.as_u64().is_some() {
                Ok(())
            } else {
                Err(err("expected JSON non-negative integer"))
            }
        }
        LogicalType::Float16 | LogicalType::Float32 | LogicalType::Float64 => {
            if v.is_number() {
                Ok(())
            } else {
                Err(err("expected JSON number"))
            }
        }
        LogicalType::Decimal128 { .. } | LogicalType::Decimal256 { .. } => {
            if v.is_string() || v.is_number() {
                Ok(())
            } else {
                Err(err("expected decimal as string or number"))
            }
        }
        LogicalType::Utf8
        | LogicalType::LargeUtf8
        | LogicalType::Binary
        | LogicalType::LargeBinary => {
            if v.is_string() {
                Ok(())
            } else {
                Err(err("expected string"))
            }
        }
        // JSON has no temporal type: accept ISO-8601 text or epoch numerics.
        LogicalType::Date32
        | LogicalType::Date64
        | LogicalType::Time32Seconds
        | LogicalType::Time32Millis
        | LogicalType::Time64Micros
        | LogicalType::Time64Nanos
        | LogicalType::TimestampSecondsUtc
        | LogicalType::TimestampMillisUtc
        | LogicalType::TimestampMicrosUtc
        | LogicalType::TimestampNanosUtc
        | LogicalType::DurationSeconds
        | LogicalType::DurationMillis
        | LogicalType::DurationMicros
        | LogicalType::DurationNanos
        | LogicalType::IntervalYearMonth
        | LogicalType::IntervalDayTime
        | LogicalType::IntervalMonthDayNano => {
            if v.is_string() || v.is_number() {
                Ok(())
            } else {
                Err(err("expected string or number"))
            }
        }
        // Domain scalar, Utf8 physical storage by default.
        LogicalType::Custom { .. } => {
            if v.is_string() {
                Ok(())
            } else {
                Err(err("expected string"))
            }
        }
        LogicalType::List { element } => {
            let next_depth = depth + 1;
            if next_depth > crate::MAX_NESTING_DEPTH {
                return Err(ValidationFailure {
                    path: ctx.into(),
                    message: format!(
                        "nesting depth {next_depth} exceeds max {}",
                        crate::MAX_NESTING_DEPTH
                    ),
                });
            }
            let arr = v
                .as_array()
                .ok_or_else(|| err("expected JSON array (list)"))?;
            for (i, item) in arr.iter().enumerate() {
                if item.is_null() {
                    return Err(ValidationFailure {
                        path: format!("{ctx}[{i}]"),
                        message: "null list element".into(),
                    });
                }
                validate_logical_type_with_mode_depth(
                    &format!("{ctx}[{i}]"),
                    element,
                    item,
                    mode,
                    next_depth,
                )?;
            }
            Ok(())
        }
        LogicalType::Map { value, nullable } => {
            let next_depth = depth + 1;
            if next_depth > crate::MAX_NESTING_DEPTH {
                return Err(ValidationFailure {
                    path: ctx.into(),
                    message: format!(
                        "nesting depth {next_depth} exceeds max {}",
                        crate::MAX_NESTING_DEPTH
                    ),
                });
            }
            let obj = v
                .as_object()
                .ok_or_else(|| err("expected JSON object (map)"))?;
            // Keys are data, not columns: no strict undeclared-key check
            // at this level (the mode still propagates into nested values,
            // so a `Table` value inside the map is strict-checked).
            // Error paths use bracket-quoted key notation (`ctx["a.b"]`):
            // arbitrary keys may contain `.` or be empty, so dot notation
            // would be ambiguous with nested `Table` field paths. The
            // keyed path string is allocated only for container values
            // (which recurse and may need it at any depth); leaf scalars
            // validate against the parent `ctx` and allocate the keyed
            // path only on the error path.
            let value_is_container = matches!(
                value.as_ref(),
                LogicalType::Table { .. } | LogicalType::List { .. } | LogicalType::Map { .. }
            );
            for (key, item) in obj {
                if item.is_null() {
                    // Optional values (`nullable: true`) accept JSON
                    // `null` and skip recursion, like a null nested
                    // `Table` field; required values reject it.
                    if *nullable {
                        continue;
                    }
                    return Err(ValidationFailure {
                        path: format!("{ctx}[{key:?}]"),
                        message: "null map value".into(),
                    });
                }
                if value_is_container {
                    let item_ctx = format!("{ctx}[{key:?}]");
                    validate_logical_type_with_mode_depth(
                        &item_ctx, value, item, mode, next_depth,
                    )?;
                } else {
                    validate_logical_type_with_mode_depth(ctx, value, item, mode, next_depth)
                        .map_err(|mut failure| {
                            failure.path = format!("{ctx}[{key:?}]");
                            failure
                        })?;
                }
            }
            Ok(())
        }
        LogicalType::Table { fields } => {
            let next_depth = depth + 1;
            if next_depth > crate::MAX_NESTING_DEPTH {
                return Err(ValidationFailure {
                    path: ctx.into(),
                    message: format!(
                        "nesting depth {next_depth} exceeds max {}",
                        crate::MAX_NESTING_DEPTH
                    ),
                });
            }
            // Deterministic in both modes: non-objects fail here, so the
            // strict extra-key check below never runs on a mistyped value.
            let obj = v
                .as_object()
                .ok_or_else(|| err("expected JSON object (table)"))?;
            let mut matched_keys = 0usize;
            for f in fields {
                let slot = obj.get(&f.name);
                if slot.is_some() {
                    matched_keys += 1;
                }
                validate_column_with_mode_depth(ctx, f, slot, mode, next_depth)?;
            }
            if mode == ValidationMode::Strict && matched_keys < obj.len() {
                let extra = obj.keys().find(|k| !fields.iter().any(|c| &c.name == *k));
                if let Some(key) = extra {
                    return Err(ValidationFailure {
                        path: format!("{ctx}.{key}"),
                        message: "undeclared field (add it to the schema and bump the version)"
                            .into(),
                    });
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ColumnSpec, TableSchema};
    use std::collections::BTreeMap;

    fn col(name: &str, lt: LogicalType, nullable: bool) -> ColumnSpec {
        ColumnSpec {
            name: name.into(),
            logical_type: lt,
            nullable,
            description: None,
            attrs: BTreeMap::new(),
        }
    }

    fn spec() -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                col("id", LogicalType::Utf8, false),
                col("n", LogicalType::UInt64, false),
                col("flag", LogicalType::Boolean, true),
                col("small", LogicalType::Int8, false),
                ColumnSpec {
                    name: "sub".into(),
                    logical_type: LogicalType::Table {
                        fields: vec![col("x", LogicalType::Utf8, false)],
                    },
                    nullable: false,
                    description: None,
                    attrs: BTreeMap::new(),
                },
            ],
        }
    }

    // Test-local shims over the unified Validator/depth workers so the
    // assertions below keep their original call shapes.
    fn validate_json_against_schema(
        spec: &TableSchema,
        v: &serde_json::Value,
    ) -> Result<(), ValidationFailure> {
        Validator::open(spec).expect("valid spec").validate(v)
    }

    fn validate_json_against_schema_strict(
        spec: &TableSchema,
        v: &serde_json::Value,
    ) -> Result<(), ValidationFailure> {
        Validator::strict(spec).expect("valid spec").validate(v)
    }

    fn validate_json_against_schema_with_mode(
        spec: &TableSchema,
        v: &serde_json::Value,
        mode: ValidationMode,
    ) -> Result<(), ValidationFailure> {
        match mode {
            ValidationMode::Open => validate_json_against_schema(spec, v),
            ValidationMode::Strict => validate_json_against_schema_strict(spec, v),
        }
    }

    fn validate_column(
        spec_id: &str,
        col: &ColumnSpec,
        slot: Option<&serde_json::Value>,
    ) -> Result<(), ValidationFailure> {
        check_schema_depth(&format!("{spec_id}.{}", col.name), &col.logical_type)?;
        validate_column_with_mode_depth(spec_id, col, slot, ValidationMode::Open, 0)
    }

    fn validate_column_strict(
        spec_id: &str,
        col: &ColumnSpec,
        slot: Option<&serde_json::Value>,
    ) -> Result<(), ValidationFailure> {
        check_schema_depth(&format!("{spec_id}.{}", col.name), &col.logical_type)?;
        validate_column_with_mode_depth(spec_id, col, slot, ValidationMode::Strict, 0)
    }

    fn validate_column_with_mode(
        spec_id: &str,
        col: &ColumnSpec,
        slot: Option<&serde_json::Value>,
        mode: ValidationMode,
    ) -> Result<(), ValidationFailure> {
        check_schema_depth(&format!("{spec_id}.{}", col.name), &col.logical_type)?;
        validate_column_with_mode_depth(spec_id, col, slot, mode, 0)
    }

    fn validate_logical_type(
        ctx: &str,
        lt: &LogicalType,
        v: &serde_json::Value,
    ) -> Result<(), ValidationFailure> {
        check_schema_depth(ctx, lt)?;
        validate_logical_type_with_mode_depth(ctx, lt, v, ValidationMode::Open, 0)
    }

    fn validate_logical_type_strict(
        ctx: &str,
        lt: &LogicalType,
        v: &serde_json::Value,
    ) -> Result<(), ValidationFailure> {
        check_schema_depth(ctx, lt)?;
        validate_logical_type_with_mode_depth(ctx, lt, v, ValidationMode::Strict, 0)
    }

    fn validate_logical_type_with_mode(
        ctx: &str,
        lt: &LogicalType,
        v: &serde_json::Value,
        mode: ValidationMode,
    ) -> Result<(), ValidationFailure> {
        check_schema_depth(ctx, lt)?;
        validate_logical_type_with_mode_depth(ctx, lt, v, mode, 0)
    }

    #[test]
    fn valid_value_passes() {
        let v = serde_json::json!({
            "id": "a", "n": 3, "flag": true, "small": -5, "sub": {"x": "y"},
            "extra": "allowed"
        });
        validate_json_against_schema(&spec(), &v).unwrap();
    }

    #[test]
    fn missing_non_nullable_fails() {
        let mut v = serde_json::json!({"id": "a", "n": 3, "small": 1, "sub": {"x": "y"}});
        validate_json_against_schema(&spec(), &v).unwrap();
        v.as_object_mut().unwrap().remove("n");
        assert!(validate_json_against_schema(&spec(), &v).is_err());
    }

    #[test]
    fn nullable_missing_or_null_passes() {
        let mut v = serde_json::json!({"id": "a", "n": 3, "small": 1, "sub": {"x": "y"}});
        validate_json_against_schema(&spec(), &v).unwrap();
        v["flag"] = serde_json::Value::Null;
        validate_json_against_schema(&spec(), &v).unwrap();
    }

    #[test]
    fn type_mismatch_and_range_fail() {
        let base = || serde_json::json!({"id": "a", "n": 3, "small": 1, "sub": {"x": "y"}});
        let mut v = base();
        v["n"] = serde_json::json!("three");
        assert!(validate_json_against_schema(&spec(), &v).is_err());
        let mut v = base();
        v["small"] = serde_json::json!(1000);
        assert!(validate_json_against_schema(&spec(), &v).is_err());
        let mut v = base();
        v["sub"] = serde_json::json!({"x": 1});
        assert!(validate_json_against_schema(&spec(), &v).is_err());
    }

    #[test]
    fn nesting_beyond_max_depth_fails() {
        // 20 nested tables exceed MAX_NESTING_DEPTH, so validation must
        // fail instead of recursing without bound.
        let mut lt = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        for _ in 0..20 {
            lt = LogicalType::Table {
                fields: vec![ColumnSpec {
                    name: "n".into(),
                    logical_type: lt,
                    nullable: false,
                    description: None,
                    attrs: BTreeMap::new(),
                }],
            };
        }
        let spec = TableSchema {
            id: "d".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "c".into(),
                logical_type: lt,
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        let mut inner = serde_json::json!({});
        for _ in 0..20 {
            inner = serde_json::json!({"n": inner});
        }
        let _v = serde_json::json!({"c": inner});
        let err = Validator::open(&spec).expect_err("over-deep spec must fail construction");
        assert!(err.to_string().contains("exceeds max"), "{err}");
    }

    #[test]
    fn over_depth_empty_list_still_fails() {
        // Depth is enforced on container entry, so `[]` cannot smuggle a
        // depth-17 `List` past validation.
        let mut lt = LogicalType::Utf8;
        for _ in 0..crate::MAX_NESTING_DEPTH + 1 {
            lt = LogicalType::List {
                element: Box::new(lt),
            };
        }
        let spec = TableSchema {
            id: "d".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col("c", lt, false)],
        };
        let err = Validator::open(&spec).expect_err("depth-17 list spec must fail construction");
        assert!(err.to_string().contains("exceeds max"), "{err}");
    }

    #[test]
    fn depth_guards_fire_on_forced_over_depth() {
        // Defense-in-depth: the `depth > MAX` entry guard and the
        // container-entry `next_depth` guards are unreachable through the
        // public API (the iterative gate fires first), so exercise them
        // directly with forced depths.
        let err = validate_logical_type_with_mode_depth(
            "t",
            &LogicalType::Utf8,
            &serde_json::json!("x"),
            ValidationMode::Open,
            crate::MAX_NESTING_DEPTH + 1,
        )
        .expect_err("entry guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
        let list = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        let err = validate_logical_type_with_mode_depth(
            "t",
            &list,
            &serde_json::json!([]),
            ValidationMode::Open,
            crate::MAX_NESTING_DEPTH,
        )
        .expect_err("list guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
        let table = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        let err = validate_logical_type_with_mode_depth(
            "t",
            &table,
            &serde_json::json!({}),
            ValidationMode::Open,
            crate::MAX_NESTING_DEPTH,
        )
        .expect_err("table guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
        let map = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Utf8),
        };
        let err = validate_logical_type_with_mode_depth(
            "t",
            &map,
            &serde_json::json!({}),
            ValidationMode::Open,
            crate::MAX_NESTING_DEPTH,
        )
        .expect_err("map guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
    }

    #[test]
    fn scalar_arms_accept_and_reject() {
        use serde_json::json;
        let cases: Vec<(LogicalType, serde_json::Value, serde_json::Value)> = vec![
            (LogicalType::Null, json!(null), json!("x")),
            (LogicalType::Boolean, json!(true), json!(1)),
            (LogicalType::Int8, json!(-128), json!(128)),
            (LogicalType::Int16, json!(-32768), json!(32768)),
            (
                LogicalType::Int32,
                json!(-2147483648i64),
                json!(2147483648i64),
            ),
            (LogicalType::Int64, json!(-5), json!("5")),
            (LogicalType::UInt8, json!(255), json!(256)),
            (LogicalType::UInt16, json!(65535), json!(65536)),
            (
                LogicalType::UInt32,
                json!(4294967295u64),
                json!(4294967296u64),
            ),
            (LogicalType::UInt64, json!(7), json!(-1)),
            (LogicalType::Float16, json!(1.5), json!("x")),
            (LogicalType::Float32, json!(1.5), json!(true)),
            (LogicalType::Float64, json!(1.5), json!(null)),
            (
                LogicalType::Decimal128 {
                    precision: 10,
                    scale: 2,
                },
                json!("10.5"),
                json!(true),
            ),
            (
                LogicalType::Decimal256 {
                    precision: 20,
                    scale: 2,
                },
                json!(10.5),
                json!(false),
            ),
            (LogicalType::Utf8, json!("a"), json!(1)),
            (LogicalType::LargeUtf8, json!("a"), json!(1)),
            (LogicalType::Binary, json!("a"), json!(1)),
            (LogicalType::LargeBinary, json!("a"), json!(1)),
            (LogicalType::Date32, json!("2026-01-01"), json!(false)),
            (LogicalType::Date64, json!(0), json!(false)),
            (LogicalType::Time32Seconds, json!(0), json!(false)),
            (LogicalType::Time32Millis, json!(0), json!(false)),
            (LogicalType::Time64Micros, json!(0), json!(false)),
            (LogicalType::Time64Nanos, json!(0), json!(false)),
            (
                LogicalType::TimestampSecondsUtc,
                json!("2026-01-01T00:00:00Z"),
                json!(false),
            ),
            (LogicalType::TimestampMillisUtc, json!(0), json!(false)),
            (LogicalType::TimestampMicrosUtc, json!(0), json!(false)),
            (LogicalType::TimestampNanosUtc, json!(0), json!(false)),
            (LogicalType::DurationSeconds, json!(0), json!(false)),
            (LogicalType::DurationMillis, json!(0), json!(false)),
            (LogicalType::DurationMicros, json!(0), json!(false)),
            (LogicalType::DurationNanos, json!(0), json!(false)),
            (LogicalType::IntervalYearMonth, json!(0), json!(false)),
            (LogicalType::IntervalDayTime, json!(0), json!(false)),
            (LogicalType::IntervalMonthDayNano, json!(0), json!(false)),
            (LogicalType::custom("tag"), json!("v"), json!(1)),
        ];
        for (lt, good, bad) in &cases {
            validate_logical_type("t", lt, good).expect("good value must pass");
            assert!(
                validate_logical_type("t", lt, bad).is_err(),
                "bad value must fail for {}",
                lt.as_str()
            );
        }
        // Range-helper edges: non-numeric input and below-min values.
        assert!(validate_logical_type("t", &LogicalType::Int8, &json!("x")).is_err());
        assert!(validate_logical_type("t", &LogicalType::UInt8, &json!(-1)).is_err());
        assert!(validate_logical_type("t", &LogicalType::UInt8, &json!("x")).is_err());
    }

    #[test]
    fn entry_points_and_shapes() {
        // Display renders `path: message`.
        let f = ValidationFailure {
            path: "s.c".into(),
            message: "boom".into(),
        };
        assert_eq!(format!("{f}"), "s.c: boom");
        // Top level must be an object.
        assert!(validate_json_against_schema(&spec(), &serde_json::json!([1])).is_err());
        // Public `validate_column`: missing and null handling.
        let c = col("c", LogicalType::Utf8, false);
        assert!(validate_column("s", &c, None).is_err());
        assert!(validate_column("s", &c, Some(&serde_json::Value::Null)).is_err());
        let cn = col("c", LogicalType::Utf8, true);
        validate_column("s", &cn, None).unwrap();
        validate_column("s", &cn, Some(&serde_json::Value::Null)).unwrap();
        // Public `validate_logical_type` dispatches.
        validate_logical_type("t", &LogicalType::Utf8, &serde_json::json!("a")).unwrap();
        // Table rejects non-objects, List rejects non-arrays.
        let t = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        assert!(validate_logical_type("t", &t, &serde_json::json!([1])).is_err());
        let l = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        assert!(validate_logical_type("t", &l, &serde_json::json!({"a": 1})).is_err());
    }

    #[test]
    fn list_validates_elements() {
        let spec = TableSchema {
            id: "l".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "tags".into(),
                logical_type: LogicalType::List {
                    element: Box::new(LogicalType::Utf8),
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        validate_json_against_schema(&spec, &serde_json::json!({"tags": ["a", "b"]})).unwrap();
        assert!(validate_json_against_schema(&spec, &serde_json::json!({"tags": "ab"})).is_err());
        assert!(
            validate_json_against_schema(&spec, &serde_json::json!({"tags": ["a", 1]})).is_err()
        );
        assert!(
            validate_json_against_schema(&spec, &serde_json::json!({"tags": ["a", null]})).is_err()
        );
        assert!(validate_json_against_schema(&spec, &serde_json::json!({})).is_err());
    }

    #[test]
    fn map_validates_values() {
        let spec = TableSchema {
            id: "m".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "languages".into(),
                logical_type: LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        // Arbitrary keys (including non-identifier ones) are data: both
        // modes accept any key set, empty maps included.
        for mode_val in [
            serde_json::json!({"languages": {"Rust": 918234, "Go": 7}}),
            serde_json::json!({"languages": {}}),
            serde_json::json!({"languages": {"a b.c/d": 1}}),
        ] {
            validate_json_against_schema(&spec, &mode_val).unwrap();
            validate_json_against_schema_strict(&spec, &mode_val).unwrap();
        }
        // Non-objects, mistyped values, and null values fail in both modes.
        for bad in [
            serde_json::json!({"languages": ["Rust"]}),
            serde_json::json!({"languages": {"Rust": "many"}}),
            serde_json::json!({"languages": {"Rust": -1}}),
            serde_json::json!({"languages": {"Rust": null}}),
            serde_json::json!({"languages": null}),
        ] {
            assert!(
                validate_json_against_schema(&spec, &bad).is_err(),
                "open must reject {bad}"
            );
            assert!(
                validate_json_against_schema_strict(&spec, &bad).is_err(),
                "strict must reject {bad}"
            );
        }
        assert!(validate_json_against_schema(&spec, &serde_json::json!({})).is_err());
        // The null-value failure names the offending key.
        let err = validate_json_against_schema_strict(
            &spec,
            &serde_json::json!({"languages": {"Rust": null}}),
        )
        .expect_err("null map value must fail");
        assert_eq!(err.path, "m.languages[\"Rust\"]", "{err}");
        assert_eq!(err.message, "null map value", "{err}");
        // A nullable map column accepts a missing/null whole map, but a
        // present map still rejects null values.
        let mut nullable_spec = spec.clone();
        nullable_spec.columns[0].nullable = true;
        validate_json_against_schema(&nullable_spec, &serde_json::json!({})).unwrap();
        validate_json_against_schema(&nullable_spec, &serde_json::json!({"languages": null}))
            .unwrap();
        assert!(validate_json_against_schema(
            &nullable_spec,
            &serde_json::json!({"languages": {"Rust": null}})
        )
        .is_err());
    }

    #[test]
    fn nullable_map_values_accept_json_null() {
        // `nullable: true` on the map opts values into `Option`
        // semantics: JSON `null` values pass (and skip recursion),
        // while mistyped non-null values still fail in both modes.
        let spec = TableSchema {
            id: "m".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "counts",
                LogicalType::Map {
                    value: Box::new(LogicalType::UInt64),
                    nullable: true,
                },
                false,
                "Counts.",
            )],
        };
        for good in [
            serde_json::json!({"counts": {"a": 1, "b": null}}),
            serde_json::json!({"counts": {"b": null}}),
            serde_json::json!({"counts": {}}),
        ] {
            validate_json_against_schema(&spec, &good).unwrap();
            validate_json_against_schema_strict(&spec, &good).unwrap();
        }
        for bad in [
            serde_json::json!({"counts": {"a": "many"}}),
            serde_json::json!({"counts": {"a": -1}}),
            serde_json::json!({"counts": null}),
        ] {
            assert!(
                validate_json_against_schema(&spec, &bad).is_err(),
                "open must reject {bad}"
            );
            assert!(
                validate_json_against_schema_strict(&spec, &bad).is_err(),
                "strict must reject {bad}"
            );
        }
        // Container values: a null list value passes, but nulls
        // inside a present list still fail (list elements stay
        // required — only the map value itself is optional).
        let mut list_spec = spec.clone();
        list_spec.columns[0].logical_type = LogicalType::Map {
            value: Box::new(LogicalType::List {
                element: Box::new(LogicalType::UInt64),
            }),
            nullable: true,
        };
        validate_json_against_schema_strict(
            &list_spec,
            &serde_json::json!({"counts": {"a": null, "b": [1, 2]}}),
        )
        .unwrap();
        assert!(validate_json_against_schema_strict(
            &list_spec,
            &serde_json::json!({"counts": {"a": [1, null]}})
        )
        .is_err());
    }

    #[test]
    fn map_error_paths_quote_arbitrary_keys() {
        // Keys containing `.`, quotes, or nothing at all stay
        // unambiguous: bracket-quoted notation, never dot-joined.
        let spec = TableSchema {
            id: "m".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "counts".into(),
                logical_type: LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        for (key, expected) in [
            ("a.b", "m.counts[\"a.b\"]"),
            ("", "m.counts[\"\"]"),
            ("a\"b", "m.counts[\"a\\\"b\"]"),
            ("a b", "m.counts[\"a b\"]"),
        ] {
            let doc = serde_json::json!({ "counts": { key: "many" } });
            let err = validate_json_against_schema_strict(&spec, &doc)
                .expect_err("mistyped map value must fail");
            assert_eq!(err.path, expected, "key {key:?}: {err}");
        }
    }

    #[test]
    fn strict_map_of_tables_checks_nested_tables_not_map_keys() {
        // Strict mode still applies *inside* map values: a `Table` value
        // nested in a map rejects undeclared fields, while the map keys
        // themselves are never undeclared.
        let table = LogicalType::Table {
            fields: vec![col("k", LogicalType::Utf8, false)],
        };
        let spec = TableSchema {
            id: "m".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "by_label".into(),
                logical_type: LogicalType::Map {
                    nullable: false,
                    value: Box::new(table),
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        let clean =
            serde_json::json!({"by_label": {"bug": {"k": "a"}, "anything else": {"k": "b"}}});
        validate_json_against_schema_strict(&spec, &clean).unwrap();
        let bad = serde_json::json!({"by_label": {"bug": {"k": "a", "sneaky": 1}}});
        validate_json_against_schema(&spec, &bad).unwrap();
        let err = validate_json_against_schema_strict(&spec, &bad)
            .expect_err("nested extra inside a map value must fail strict");
        assert_eq!(err.path, "m.by_label[\"bug\"].sneaky", "{err}");
        // Map inside a nested table: map keys stay free even in strict
        // mode, while the enclosing table stays closed-world.
        let spec = TableSchema {
            id: "m".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "sub".into(),
                logical_type: LogicalType::Table {
                    fields: vec![col(
                        "counts",
                        LogicalType::Map {
                            nullable: false,
                            value: Box::new(LogicalType::UInt32),
                        },
                        false,
                    )],
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        let clean = serde_json::json!({"sub": {"counts": {"x": 1, "y z": 2}}});
        validate_json_against_schema_strict(&spec, &clean).unwrap();
        let bad = serde_json::json!({"sub": {"counts": {"x": 1}, "sneaky": 1}});
        assert!(validate_json_against_schema_strict(&spec, &bad).is_err());
    }

    #[test]
    fn strict_rejects_undeclared_keys_everywhere() {
        // Clean values pass in both modes.
        let clean = serde_json::json!({
            "id": "a", "n": 3, "flag": true, "small": -5, "sub": {"x": "y"},
        });
        validate_json_against_schema(&spec(), &clean).unwrap();
        validate_json_against_schema_strict(&spec(), &clean).unwrap();
        // Top-level extra: open allows, strict fails.
        let mut extra = clean.clone();
        extra["brand_new"] = serde_json::json!("leak");
        validate_json_against_schema(&spec(), &extra).unwrap();
        let err = validate_json_against_schema_strict(&spec(), &extra)
            .expect_err("top-level extra must fail strict");
        assert_eq!(err.path, "demo.brand_new", "{err}");
        // Nested table extra carries the nested path.
        let mut nested = clean.clone();
        nested["sub"]["sneaky"] = serde_json::json!(1);
        validate_json_against_schema(&spec(), &nested).unwrap();
        let err = validate_json_against_schema_strict(&spec(), &nested)
            .expect_err("nested extra must fail strict");
        assert_eq!(err.path, "demo.sub.sneaky", "{err}");
        // Open-world type errors still fail identically in strict mode:
        // strict is open plus extra-key rejection, not a replacement.
        let mut mistyped = clean.clone();
        mistyped["n"] = serde_json::json!("three");
        assert!(validate_json_against_schema_strict(&spec(), &mistyped).is_err());
        let mut missing = clean.clone();
        missing.as_object_mut().unwrap().remove("n");
        assert!(validate_json_against_schema_strict(&spec(), &missing).is_err());
    }

    #[test]
    fn strict_list_of_tables_reports_indexed_paths() {
        let spec = TableSchema {
            id: "l".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "items".into(),
                logical_type: LogicalType::List {
                    element: Box::new(LogicalType::Table {
                        fields: vec![col("k", LogicalType::Utf8, false)],
                    }),
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        let clean = serde_json::json!({"items": [{"k": "a"}, {"k": "b"}]});
        validate_json_against_schema_strict(&spec, &clean).unwrap();
        let bad = serde_json::json!({"items": [{"k": "a"}, {"k": "b", "sneaky": 1}]});
        validate_json_against_schema(&spec, &bad).unwrap();
        let err = validate_json_against_schema_strict(&spec, &bad)
            .expect_err("indexed extra must fail strict");
        assert_eq!(err.path, "l.items[1].sneaky", "{err}");
    }

    #[test]
    fn strict_non_objects_fail_deterministically() {
        // Non-object top level and non-object table values fail in both
        // modes without reaching the extra-key check.
        assert!(validate_json_against_schema_strict(&spec(), &serde_json::json!([1])).is_err());
        let t = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        assert!(validate_logical_type_strict("t", &t, &serde_json::json!([1])).is_err());
        validate_logical_type_strict("t", &LogicalType::Utf8, &serde_json::json!("a")).unwrap();
        let c = col("c", LogicalType::Utf8, false);
        assert!(validate_column_strict("s", &c, None).is_err());
        assert!(validate_column_strict("s", &c, Some(&serde_json::Value::Null)).is_err());
    }

    #[test]
    fn strict_nested_nullable_missing_passes() {
        // A missing nullable field inside a nested table takes the
        // `slot.is_none()` path of the nested-table walker.
        let spec = TableSchema {
            id: "n".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "sub".into(),
                logical_type: LogicalType::Table {
                    fields: vec![
                        col("req", LogicalType::Utf8, false),
                        col("opt", LogicalType::Utf8, true),
                    ],
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        validate_json_against_schema_strict(&spec, &serde_json::json!({"sub": {"req": "x"}}))
            .unwrap();
    }

    #[test]
    fn large_schemas_take_hashset_uniqueness_path() {
        // More than 32 columns forces `check_unique_columns` onto its
        // `HashSet` path instead of the small-slice scan.
        let mut cols = Vec::new();
        for i in 0..40 {
            cols.push(col(&format!("c{i:02}"), LogicalType::Utf8, false));
        }
        let big = TableSchema {
            id: "big".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: cols,
        };
        let mut obj = serde_json::Map::new();
        for i in 0..40 {
            obj.insert(format!("c{i:02}"), serde_json::json!("x"));
        }
        let value = serde_json::Value::Object(obj.clone());
        validate_json_against_schema_strict(&big, &value).unwrap();
        // A duplicate buried past index 32 still fails instead of masking
        // undeclared keys through the `HashSet` path.
        let mut dup = big.clone();
        dup.columns[39].name = dup.columns[0].name.clone();
        let err =
            Validator::strict(&dup).expect_err("large duplicate schema must fail construction");
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn validator_modes_are_consistent() {
        let clean = serde_json::json!({
            "id": "a", "n": 3, "flag": true, "small": -5, "sub": {"x": "y"},
        });
        let extra = serde_json::json!({
            "id": "a", "n": 3, "flag": true, "small": -5,
            "sub": {"x": "y"}, "brand_new": "leak",
        });
        validate_json_against_schema_with_mode(&spec(), &clean, ValidationMode::Open).unwrap();
        validate_json_against_schema_with_mode(&spec(), &clean, ValidationMode::Strict).unwrap();
        validate_with_mode(&spec(), &clean, ValidationMode::Strict).unwrap();
        assert!(
            validate_json_against_schema_with_mode(&spec(), &extra, ValidationMode::Strict)
                .is_err()
        );
        validate_json_against_schema_with_mode(&spec(), &extra, ValidationMode::Open).unwrap();
        let c = col("c", LogicalType::Utf8, false);
        validate_column_with_mode(
            "s",
            &c,
            Some(&serde_json::json!("a")),
            ValidationMode::Strict,
        )
        .unwrap();
        assert!(validate_logical_type_with_mode(
            "t",
            &LogicalType::Utf8,
            &serde_json::json!("a"),
            ValidationMode::Strict
        )
        .is_ok());
        assert!(validate_logical_type_with_mode(
            "t",
            &LogicalType::Utf8,
            &serde_json::json!(1),
            ValidationMode::Strict
        )
        .is_err());
    }

    #[test]
    fn strict_rejects_duplicate_columns_masking_undeclared_keys() {
        // Two declarations of "a" must not let "a" count twice and hide
        // "sneaky" from the `matched_keys < obj.len()` check.
        let dup = TableSchema {
            id: "d".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                col("a", LogicalType::Utf8, false),
                col("a", LogicalType::Utf8, false),
            ],
        };
        let err = Validator::strict(&dup)
            .expect_err("duplicate columns must fail construction, never mask undeclared keys");
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(Validator::open(&dup).is_err());
        // Nested duplicate field names fail through the strict table path.
        let nested_dup = LogicalType::Table {
            fields: vec![
                col("x", LogicalType::Utf8, false),
                col("x", LogicalType::Utf8, false),
            ],
        };
        let nested_masked = serde_json::json!({"x": "y", "sneaky": 1});
        let err = validate_logical_type_strict("t", &nested_dup, &nested_masked)
            .expect_err("nested duplicates must fail, never mask undeclared keys");
        assert!(err.message.contains("duplicate"), "{err}");
        assert!(validate_logical_type_with_mode(
            "t",
            &nested_dup,
            &nested_masked,
            ValidationMode::Strict
        )
        .is_err());
    }

    #[test]
    fn schema_gates_cover_hashset_uniqueness_and_depth_branches() {
        // The `>32` HashSet path in `check_unique_columns`: unique set
        // passes whole-loop, a buried duplicate fails inside the loop.
        let cols: Vec<ColumnSpec> = (0..40)
            .map(|i| col(&format!("c{i:02}"), LogicalType::Utf8, false))
            .collect();
        check_unique_columns("big", &cols).unwrap();
        let mut dup = cols.clone();
        dup[39].name = dup[0].name.clone();
        let err = check_unique_columns("big", &dup).expect_err("buried duplicate must fail");
        assert!(err.message.contains("duplicate column name `c00`"), "{err}");

        // `check_schema_depth` over-depth guards for both containers, so
        // the bare-type shims reject before the value walker runs.
        let mut deep_list = LogicalType::Utf8;
        for _ in 0..=crate::MAX_NESTING_DEPTH {
            deep_list = LogicalType::List {
                element: Box::new(deep_list),
            };
        }
        let err = check_schema_depth("t", &deep_list).expect_err("depth-17 list must fail");
        assert!(err.message.contains("exceeds max"), "{err}");
        let mut deep_table = LogicalType::Utf8;
        for _ in 0..=crate::MAX_NESTING_DEPTH {
            deep_table = LogicalType::Table {
                fields: vec![col("x", deep_table, false)],
            };
        }
        let err = check_schema_depth("t", &deep_table).expect_err("depth-17 table must fail");
        assert!(err.message.contains("exceeds max"), "{err}");
        let mut deep_map = LogicalType::Utf8;
        for _ in 0..=crate::MAX_NESTING_DEPTH {
            deep_map = LogicalType::Map {
                nullable: false,
                value: Box::new(deep_map),
            };
        }
        let err = check_schema_depth("t", &deep_map).expect_err("depth-17 map must fail");
        assert!(err.message.contains("exceeds max"), "{err}");
        // Shallow containers pass the gate.
        check_schema_depth(
            "t",
            &LogicalType::List {
                element: Box::new(LogicalType::Utf8),
            },
        )
        .unwrap();
        check_schema_depth(
            "t",
            &LogicalType::Table {
                fields: vec![col("x", LogicalType::Utf8, false)],
            },
        )
        .unwrap();
    }
}
