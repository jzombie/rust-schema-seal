#![cfg_attr(docsrs, feature(doc_cfg))]
//! `schema-seal`: canonical schema locks + Ed25519 seals.
//!
//! Core idea: code (e.g. `TENK_*` consts + Arrow `schema()`) materializes a
//! canonical [`TableSchema`]. The canonical JSON bytes are hashed
//! (SHA-256 fingerprint) and signed. Both the lockfile and the signature are
//! committed. Tests/CI/runtime re-derive the spec from code and refuse to
//! proceed on mismatch or bad signature.
//!
//! The core is backend-agnostic on purpose: [`ColumnSpec`] stores a
//! [`LogicalType`], never `arrow_schema::DataType`. Callers map to Arrow /
//! CSV / SQL via small `to_*` converters so the lockfile stays stable across
//! `arrow-rs` upgrades. The shared Arrow converter lives in
//! `arrow_mapping` (optional `arrow` feature, `--features arrow`); the
//! dependency-free [`arrow_type_name`] string renderer is always available.

//! The `README.md` example is part of the test suite: it is included below
//! so `cargo test` runs its rust snippet as a doctest
//! (seal → verify → pinned verification).

/// README example, executed as a doctest by `cargo test`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod _readme {}

use std::collections::{BTreeMap, HashMap};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer};
// Re-exported so sealers/verifiers can name key types without adding their
// own `ed25519-dalek` dependency (version-drift would be a type mismatch).
pub use ed25519_dalek::{SigningKey, VerifyingKey};

// ── Hash backend (swappable implementation, pinned algorithm) ────────────────
//
// The SPEC pins the *algorithm* (SHA-256, FIPS 180-4), never the crate.
// This module is the single place that computes digests, so swapping the
// `sha2` crate for another SHA-256 implementation later cannot change any
// hash: `tests/arch.rs` pins NIST vectors plus the v1 fingerprint, and the
// public API exposes only `[u8; 32]` / lowercase hex — no backend types leak.
mod hash {
    use sha2::{Digest, Sha256};

    pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().into()
    }
}

// ── Docs-only renderers (never fingerprinted) ──────────────────────────────────
// `Render` exporters (`renderers::Markdown` / `renderers::Svg`) turn a schema
// into a markdown table or an SVG diagram. The free functions are re-exported
// here so `schema_seal::schema_to_markdown` / `schema_seal::schema_to_svg`
// (tests, examples, docs) keep working unchanged. `schema_seal::markdown`
// moved to `schema_seal::renderers::markdown`; the deprecated alias below
// keeps old imports resolving.
pub mod renderers;
#[deprecated(
    note = "use `schema_seal::renderers::markdown` or `schema_seal::schema_to_markdown`"
)]
pub use renderers::markdown;
pub use renderers::{schema_to_markdown, schema_to_svg};

/// Test helper: read-only drift gates for committed locks (verify a
/// committed lock in `cargo test`; mint explicitly from a generator
/// entrypoint). See [`testing`] for the workflow.
pub mod testing;

/// Runtime value validation: check a `serde_json::Value` against a
/// [`TableSchema`] (read/write-path counterpart to [`diff`]). See
/// [`validate`] for representation rules.
pub mod validate;
pub use validate::{DefaultMapper, StampPolicy, Validate, ValidationMode, Validator};

// ── Optional Arrow mapping (default-off `arrow` feature) ─────────────────────
// The shared `LogicalType -> arrow-schema` converter. Kept in its own module
// (and behind a feature) so the core stays `arrow-rs`-free; see the module
// docs for semantics.
#[cfg(feature = "arrow")]
pub mod arrow_mapping;
#[cfg(feature = "arrow")]
pub use arrow_mapping::{
    to_arrow_field, to_arrow_field_with_custom, to_arrow_schema, to_arrow_schema_with_custom,
    to_arrow_type, to_arrow_type_with_custom, to_sealed_arrow_schema,
    to_sealed_arrow_schema_with_custom, CustomTypeMapper, MetadataMap, Stamped,
    FIELD_METADATA_DESCRIPTION, META_SCHEMA_SEAL_FINGERPRINT, META_SCHEMA_SEAL_ID,
    META_SCHEMA_SEAL_VERSION,
};
/// Re-exported so downstream crates can name `DataType`/`Field`/`Schema`
/// without adding (and version-drifting) their own `arrow-schema` dependency.
#[cfg(feature = "arrow")]
pub use arrow_schema;

// ── Optional Arrow batch mapping (`arrow-array` feature) ─────────────────────
// `RecordBatch` validation/construction on top of the `arrow` converters, so
// producers don't each reimplement named-column assembly and write-time
// enforcement. See the module docs for semantics.
#[cfg(feature = "arrow-array")]
pub mod arrow_batch;

/// Optional Parquet footer glue (`parquet` feature): stamp-aware
/// `MetadataMap` for `FileMetaData` plus `seal_writer_properties`.
#[cfg(feature = "parquet")]
pub mod parquet_glue;

// ── Logical types ────────────────────────────────────────────────────────────

/// Maximum nesting depth for the container types (`Table`, `List`, `Map`;
/// the outermost container is depth 1).
///
/// Bound justification: each `Table` level serializes as 4 nested JSON
/// containers (`{"table":{"fields":[{...}]}}`; a `List`/`Map` level adds
/// only 2, so the all-`Table` worst case below still bounds mixed trees),
/// on top of 4 outer envelope
/// containers (`SealedFile` → `schema` → `columns` → `ColumnSpec`) plus up to
/// 3 for a leaf `Custom` with `params`. At `MAX_NESTING_DEPTH = 16` the
/// deepest lockfile nests at most `4 + 4*16 + 3 = 71` containers, safely
/// below `serde_json`'s default recursion limit of 128 — so every sealed file
/// `seal()` emits can be read back by `from_json()`. The cap also bounds all
/// derived recursive impls (`Debug`, `Clone`, `PartialEq`, `Serialize`,
/// `Drop`) and the recursive `as_str` / `arrow_type_name` renderers to at
/// most 16 frames on every platform.
pub const MAX_NESTING_DEPTH: usize = 16;

/// Backend-agnostic column type. Broad scalar base, mappable 1:1 to Arrow.
/// Serialized snake_case (`"utf8"`, `"date32"`, `"decimal128"`, `"table"`).
///
/// Nested tables are allowed via `Table { fields }`: a column holds exactly
/// one struct record (single-row `Struct` semantics, not a list of rows —
/// one embedded sub-table per parent row), itself a list of full
/// sub-columns that may nest further up to [`MAX_NESTING_DEPTH`]. The name
/// `Table` is kept because the top-level schema is a table and a nested
/// value is an embedded sub-table with the same `ColumnSpec` contract; it
/// maps to Arrow `Struct`. The type is a finite tree (no cycles possible),
/// and validation/diff enforce `depth <= MAX_NESTING_DEPTH`, so every
/// traversal terminates. Adding a variant is a crate-minor change;
/// removing/renaming one is crate-major. Existing variants never change
/// serialization, so old sealed files keep verifying.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LogicalType {
    Null,
    Boolean,
    Int8,
    Int16,
    Int32,
    Int64,
    #[serde(rename = "uint8")]
    UInt8,
    #[serde(rename = "uint16")]
    UInt16,
    #[serde(rename = "uint32")]
    UInt32,
    #[serde(rename = "uint64")]
    UInt64,
    Float16,
    Float32,
    Float64,
    Decimal128 {
        precision: u8,
        scale: i8,
    },
    Decimal256 {
        precision: u8,
        scale: i8,
    },
    Utf8,
    LargeUtf8,
    Binary,
    LargeBinary,
    Date32,
    Date64,
    Time32Seconds,
    Time32Millis,
    Time64Micros,
    Time64Nanos,
    TimestampSecondsUtc,
    TimestampMillisUtc,
    TimestampMicrosUtc,
    TimestampNanosUtc,
    DurationSeconds,
    DurationMillis,
    DurationMicros,
    DurationNanos,
    IntervalYearMonth,
    IntervalDayTime,
    IntervalMonthDayNano,
    /// Domain-defined scalar, e.g. `cik` (validated 10-digit string) or
    /// `accession`. Stored canonically as
    /// `{"custom": {"name": ..., "params": {...}}}`. Compared by
    /// name + params equality. Defaults to `Utf8` physical storage unless
    /// the caller maps it explicitly.
    Custom {
        /// Lowercase alphanumeric/underscores, e.g. `"cik"`.
        name: String,
        /// Type parameters, e.g. `{"digits": "10"}`. Sorted via `BTreeMap`.
        /// Duplicate JSON keys are rejected (see
        /// `deserialize_unique_btreemap`).
        #[serde(
            default,
            skip_serializing_if = "BTreeMap::is_empty",
            deserialize_with = "deserialize_unique_btreemap"
        )]
        params: BTreeMap<String, String>,
    },
    /// Nested table (single struct record per cell): an ordered list of
    /// sub-columns, each a full `ColumnSpec` (name, type, nullable,
    /// description, attrs). Stored canonically as
    /// `{"table": {"fields": [...]}}`. May nest up to [`MAX_NESTING_DEPTH`]
    /// (`table` inside `table`); field order inside `fields` is significant
    /// (`Struct` semantics: exactly one record per parent row, never a
    /// list of rows). Any difference inside `fields` counts as a
    /// `logical_type` change (conservative `Major` in `diff`): evolve nested
    /// shapes via a new top-level `id`, not in place.
    Table {
        /// Sub-columns of the nested table. Must be non-empty; names must be
        /// clean non-empty identifiers, unique within this level.
        fields: Vec<ColumnSpec>,
    },
    /// Homogeneous repeated value (e.g. `Vec<String>`): an ordered JSON
    /// array whose elements all share one [`LogicalType`]. Stored
    /// canonically as `{"list": {"element": <logical_type>}}`. May nest up to
    /// [`MAX_NESTING_DEPTH`] (`list` inside `list`, `table` inside `list`
    /// and vice versa); each `List` level counts as one depth unit. Element
    /// nullability is not modeled — JSON `null` array items are rejected.
    /// Any difference inside `element` counts as a `logical_type` change
    /// (conservative `Major` in `diff`), like nested `Table` fields.
    List {
        /// Shared element type of every array item.
        element: Box<LogicalType>,
    },
    /// Homogeneous string-keyed map (e.g. `BTreeMap<String, u64>`): a JSON
    /// object whose keys are data (arbitrary strings, never column names)
    /// and whose values all share one [`LogicalType`]. Stored canonically
    /// as `{"map": {"value": <logical_type>}}`, plus `"nullable": true`
    /// when values may be `null` (omitted when required, so the default
    /// form's bytes never change). May nest up to
    /// [`MAX_NESTING_DEPTH`] alongside `List`/`Table` (`map` inside `list`,
    /// `list` inside `map`, `table` inside `map`, and so on); each `Map`
    /// level counts as one depth unit, like `List`. By default JSON
    /// `null` map values are rejected, exactly like `null` list elements;
    /// `nullable: true` opts in to optional values (keys are never
    /// optional). Keys are always strings, so the strict-mode
    /// undeclared-field check never applies inside a map: arbitrary keys
    /// pass in both validation modes while the enclosing columns stay
    /// fully locked. Any difference inside `value` — including the
    /// `nullable` flag — counts as a `logical_type` change (conservative
    /// `Major` in `diff`), like `List` elements and nested `Table` fields.
    Map {
        /// Shared type of every map value. Keys are always `Utf8`.
        value: Box<LogicalType>,
        /// Whether map values may be `null` (`Option<value>` semantics).
        /// Defaults to `false` on the wire (`skip_serializing_if`): the
        /// required form serializes byte-identically to a map without the
        /// flag, and old seals keep verifying.
        #[serde(default, skip_serializing_if = "is_false")]
        nullable: bool,
    },
}

impl LogicalType {
    /// Bare custom scalar, e.g. `LogicalType::custom("accession")`.
    pub fn custom(name: impl Into<String>) -> Self {
        Self::Custom {
            name: name.into(),
            params: BTreeMap::new(),
        }
    }

    /// Parameterized custom scalar, e.g.
    /// `LogicalType::custom_with_params("cik", [("digits", "10")])`.
    pub fn custom_with_params<const N: usize>(
        name: impl Into<String>,
        params: [(&str, &str); N],
    ) -> Self {
        Self::Custom {
            name: name.into(),
            params: params
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// Human string used in lockfiles (same as serde form).
    /// Parameterized variants render as e.g. `decimal128(10,2)`.
    /// Bounded by [`MAX_NESTING_DEPTH`]: tables nested deeper render as
    /// `"table(...)"` instead of recursing, so `as_str()` is safe on
    /// unvalidated over-depth inputs.
    pub fn as_str(&self) -> String {
        self.as_str_bounded(0)
    }

    /// Depth-capped renderer backing [`as_str`](Self::as_str).
    fn as_str_bounded(&self, depth: usize) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Boolean => "boolean".into(),
            Self::Int8 => "int8".into(),
            Self::Int16 => "int16".into(),
            Self::Int32 => "int32".into(),
            Self::Int64 => "int64".into(),
            Self::UInt8 => "uint8".into(),
            Self::UInt16 => "uint16".into(),
            Self::UInt32 => "uint32".into(),
            Self::UInt64 => "uint64".into(),
            Self::Float16 => "float16".into(),
            Self::Float32 => "float32".into(),
            Self::Float64 => "float64".into(),
            Self::Decimal128 { precision, scale } => {
                format!("decimal128({precision},{scale})")
            }
            Self::Decimal256 { precision, scale } => {
                format!("decimal256({precision},{scale})")
            }
            Self::Utf8 => "utf8".into(),
            Self::LargeUtf8 => "large_utf8".into(),
            Self::Binary => "binary".into(),
            Self::LargeBinary => "large_binary".into(),
            Self::Date32 => "date32".into(),
            Self::Date64 => "date64".into(),
            Self::Time32Seconds => "time32_seconds".into(),
            Self::Time32Millis => "time32_millis".into(),
            Self::Time64Micros => "time64_micros".into(),
            Self::Time64Nanos => "time64_nanos".into(),
            Self::TimestampSecondsUtc => "timestamp_seconds_utc".into(),
            Self::TimestampMillisUtc => "timestamp_millis_utc".into(),
            Self::TimestampMicrosUtc => "timestamp_micros_utc".into(),
            Self::TimestampNanosUtc => "timestamp_nanos_utc".into(),
            Self::DurationSeconds => "duration_seconds".into(),
            Self::DurationMillis => "duration_millis".into(),
            Self::DurationMicros => "duration_micros".into(),
            Self::DurationNanos => "duration_nanos".into(),
            Self::IntervalYearMonth => "interval_year_month".into(),
            Self::IntervalDayTime => "interval_day_time".into(),
            Self::IntervalMonthDayNano => "interval_month_day_nano".into(),
            Self::Custom { name, params } => {
                if params.is_empty() {
                    name.clone()
                } else {
                    let ps: Vec<String> = params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    format!("{name}({})", ps.join(","))
                }
            }
            // Capped renderer: at most MAX_NESTING_DEPTH frames even on
            // unvalidated inputs, so no stack overflow.
            Self::Table { fields } => {
                if depth >= MAX_NESTING_DEPTH {
                    return "table(...)".into();
                }
                let inner: Vec<String> = fields
                    .iter()
                    .map(|f| format!("{}: {}", f.name, f.logical_type.as_str_bounded(depth + 1)))
                    .collect();
                format!("table({})", inner.join(", "))
            }
            Self::List { element } => {
                if depth >= MAX_NESTING_DEPTH {
                    return "list(...)".into();
                }
                format!("list({})", element.as_str_bounded(depth + 1))
            }
            Self::Map { value, nullable } => {
                if depth >= MAX_NESTING_DEPTH {
                    return "map(...)".into();
                }
                let inner = value.as_str_bounded(depth + 1);
                if *nullable {
                    format!("map(utf8, {inner}?)")
                } else {
                    format!("map(utf8, {inner})")
                }
            }
        }
    }
}

// ── Spec structs (signed / fingerprinted) ────────────────────────────────────

/// One column/field. `attrs` carries backend hints (`csv.header`,
/// `parquet.compression`, ...) without affecting the logical contract.
/// `description` is optional human documentation: `None` (absent from the
/// wire) means undocumented; `Some` carries prose/seal-relevant docs.
/// Description-only edits are `Minor` at the top level (see [`diff`]).
///
/// Unknown fields are rejected: this struct is inside the signed envelope,
/// so everything in the envelope must be authenticated (SPEC §1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnSpec {
    pub name: String,
    pub logical_type: LogicalType,
    pub nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Duplicate JSON keys are rejected (see `deserialize_unique_btreemap`).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_unique_btreemap"
    )]
    pub attrs: BTreeMap<String, String>,
}

impl ColumnSpec {
    pub fn new(
        name: impl Into<String>,
        logical_type: LogicalType,
        nullable: bool,
        description: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            logical_type,
            nullable,
            description: Some(description.into()),
            attrs: BTreeMap::new(),
        }
    }

    /// Column without documentation (`description: None`, absent from JSON).
    pub fn new_without_description(
        name: impl Into<String>,
        logical_type: LogicalType,
        nullable: bool,
    ) -> Self {
        Self {
            name: name.into(),
            logical_type,
            nullable,
            description: None,
            attrs: BTreeMap::new(),
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_optional_description(mut self, description: Option<impl Into<String>>) -> Self {
        self.description = description.map(|d| d.into());
        self
    }

    pub fn without_description(mut self) -> Self {
        self.description = None;
        self
    }

    pub fn with_attr(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.attrs.insert(k.into(), v.into());
        self
    }
}

/// Ordered table contract. `columns` order is significant iff
/// `order_significant` (Parquet/Arrow: true; manifest CSV header-set: false).
///
/// Intentionally no wall-clock `date` in the content hash: creation time
/// lives in `Seal.sealed_at`, covered by the signature for posterity but
/// excluded from the fingerprint so re-derivation from code stays
/// deterministic. Logical dates (`effective_from`) belong here only if they
/// change on intentional bumps (see `SchemaMetadata` for unsigned
/// annotations).
///
/// Format stability: canonical v1 is frozen. Future fields must be
/// `#[serde(default, skip_serializing_if)]` optional on the *field* (never a
/// struct-level `#[serde(default)]`, which would silently accept missing
/// required fields such as a typo'd `"colums"`) so new crate versions stay
/// backward-compatible with old seals. Unknown fields inside this signed
/// envelope are rejected (`deny_unknown_fields`, SPEC §1): unset future
/// optionals are absent from the wire and stay compatible, while populated
/// signed future fields fail verification in older crates by design.
/// Unknown top-level / `metadata` fields remain ignored (unsigned boundary).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableSchema {
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub order_significant: bool,
    pub columns: Vec<ColumnSpec>,
}

impl TableSchema {
    /// Compact JSON with struct field order + sorted `attrs` keys, no
    /// whitespace and no trailing newline. This byte string is what gets
    /// hashed/sealed.
    /// (Canonical form v1. A future `serde_json_canonicalizer` switch must
    /// bump the `canonical` marker in the lockfile.)
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // `serde_json::to_vec` is deterministic given: struct field order is
        // declaration order, `BTreeMap` keys are sorted, `Vec` order is kept.
        serde_json::to_vec(self).expect("TableSchema is serializable")
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        hash::sha256(&self.canonical_bytes())
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint())
    }

    /// Column index by name (respects `order_significant` callers).
    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    /// Compile a strict [`Validator`] for this spec (validates the spec
    /// and caches the fingerprint once). Equivalent to
    /// `Validator::strict(self)`; use `Validator::open(self)` for
    /// reader-side open-world validation.
    pub fn validator(&self) -> Result<Validator<'_>, SealError> {
        Validator::strict(self)
    }

    /// Verify this compiled spec against a committed lockfile's JSON: the
    /// bare-`TableSchema` `schemas/<id>.v<version>.json` form (keyless drift
    /// locking, no signature). Fingerprint equality covers `id`, `version`,
    /// and every column, since the canonical bytes include all of them.
    /// Unparseable JSON is [`SealError::InvalidSchema`]; a fingerprint
    /// mismatch is [`SealError::LockfileDrift`].
    ///
    /// ```no_run
    /// let spec = schema_seal::TableSchema {
    ///     id: "example".into(),
    ///     version: "1".into(),
    ///     description: None,
    ///     order_significant: true,
    ///     columns: vec![],
    /// };
    /// let lockfile_json = String::from_utf8(spec.canonical_bytes()).unwrap();
    /// spec.verify_lockfile_json(&lockfile_json)
    ///     .expect("compiled spec drifted from committed lockfile");
    /// ```
    pub fn verify_lockfile_json(&self, lockfile_json: &str) -> Result<(), SealError> {
        let locked: TableSchema = serde_json::from_str(lockfile_json).map_err(|e| {
            SealError::InvalidSchema(format!("corrupt lockfile for `{}`: {e}", self.id))
        })?;
        let compiled = self.fingerprint_hex();
        let locked_fp = locked.fingerprint_hex();
        if compiled != locked_fp {
            return Err(SealError::LockfileDrift {
                id: self.id.clone(),
                version: self.version.clone(),
                compiled,
                locked: locked_fp,
            });
        }
        Ok(())
    }
}

// ── Spec lockfile writing (downstream generator entrypoints) ─────────────────

/// Lockfile path for one spec inside `dir`: `<dir>/<id>.v<version>.json`.
pub fn lockfile_path(dir: &std::path::Path, spec: &TableSchema) -> std::path::PathBuf {
    dir.join(format!("{}.v{}.json", spec.id, spec.version))
}

/// True if `s` is safe to use as one part of a lockfile name.
///
/// Safe means: not empty, only ASCII letters/digits and `_`, `-`, `.`,
/// with no leading/trailing `.` and no `..`. Rejecting `:` and other
/// characters stops a crafted id or version from escaping `dir` on
/// Windows (drive prefixes, NTFS alternate data streams) as well as
/// on POSIX.
fn is_portable_segment(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Write each spec in `specs` to `dir/<id>.v<version>.json` as pretty
/// JSON with a trailing newline, creating `dir` if needed.
///
/// Call this from a generator (`xtask`, example, or binary) to turn
/// in-code specs into files you commit. The CLI cannot do this job:
/// it only reads files already on disk.
///
/// `rolling` controls old versions of the same id:
///
/// - `false`: old `<id>.v<older>.json` files stay in `dir` beside
///   the new one.
/// - `true`: after writing, delete bare lockfiles for a dumped id at
///   any other version, leaving only the current file per id. Sealed
///   (`*.sealed.json`) files and other ids are not touched. Passing
///   two versions of one id is an error in this mode.
pub fn dump_specs_to_dir(
    specs: &[TableSchema],
    dir: &std::path::Path,
    rolling: bool,
) -> Result<(), SealError> {
    // Validate everything before writing anything: unsealable specs
    // (empty columns, over-depth, bad decimals, reserved custom
    // names, non-canonical versions) and path-traversal segments in
    // `id`/`version` must never reach the filesystem.
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    // Current version per id in this dump. Rolling pruning keeps
    // exactly these files per id; an id carried at two versions in
    // one rolling dump would prune against itself, so it is
    // rejected in validation below.
    let mut current: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for spec in specs {
        validate_schema(spec)?;
        if !is_portable_segment(&spec.id) || !is_portable_segment(&spec.version) {
            return Err(SealError::InvalidSchema(format!(
                "spec `{}`: id/version must be portable filename segments \
                 (ASCII alphanumeric, `_`, `-`, `.`; no leading/trailing `.` or `..`)",
                spec.id
            )));
        }
        let file_name = format!("{}.v{}.json", spec.id, spec.version);
        let mut components = std::path::Path::new(&file_name).components();
        let single_normal = matches!(components.next(), Some(std::path::Component::Normal(_)))
            && components.next().is_none();
        if !single_normal {
            return Err(SealError::InvalidSchema(format!(
                "spec `{}`: lockfile name `{file_name}` is not a single path segment",
                spec.id
            )));
        }
        if !seen.insert((spec.id.clone(), spec.version.clone())) {
            return Err(SealError::InvalidSchema(format!(
                "duplicate spec `{} v{}`: lockfiles must not clobber each other",
                spec.id, spec.version
            )));
        }
        if rolling {
            let previous = current.insert(spec.id.as_str(), spec.version.as_str());
            if previous.is_some_and(|previous| previous != spec.version) {
                let previous = previous.unwrap();
                return Err(SealError::InvalidSchema(format!(
                    "rolling dump carries two versions of `{}` (v{previous} and v{}): \
                     dump the current version only, or use rolling: false to accumulate",
                    spec.id, spec.version
                )));
            }
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| SealError::Io(format!("{}: {e}", dir.display())))?;
    for spec in specs {
        let path = lockfile_path(dir, spec);
        let mut pretty = serde_json::to_string_pretty(spec)
            .map_err(|e| SealError::InvalidSchema(format!("{}: {e}", spec.id)))?;
        pretty.push('\n');
        write_file_atomically(&path, &pretty)?;
    }
    if rolling {
        // Prune superseded bare lockfiles for the dumped ids: any
        // `<id>.v<other version>.json` still in `dir` goes. Sealed
        // envelopes (`*.sealed.json`), other ids' files, and
        // anything that is not a bare versioned lockfile stay put.
        let entries =
            std::fs::read_dir(dir).map_err(|e| SealError::Io(format!("{}: {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| SealError::Io(format!("{}: {e}", e)))?;
            if !entry
                .file_type()
                .map_err(|e| SealError::Io(format!("{}: {e}", entry.path().display())))?
                .is_file()
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".sealed.json") {
                continue;
            }
            let Some(rest) = name.strip_suffix(".json") else {
                continue;
            };
            let Some((id, version)) = rest.rsplit_once(".v") else {
                continue;
            };
            if !is_canonical_version(version) {
                continue;
            }
            if current.get(id).is_some_and(|kept| *kept != version) {
                std::fs::remove_file(entry.path())
                    .map_err(|e| SealError::Io(format!("{}: {e}", entry.path().display())))?;
            }
        }
    }
    Ok(())
}

/// Write `contents` to `path` atomically: sibling temp file +
/// rename, so an interrupted generator never leaves a truncated
/// lockfile behind (which would break subsequent `mint_lock` runs).
/// The parent directory must already exist.
/// Monotonic counter disambiguating temp files within one process:
/// concurrent threads minting the same target must not collide on a
/// pid-only temp name.
static TEMP_FILE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_file_atomically(path: &std::path::Path, contents: &str) -> Result<(), SealError> {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "lockfile".to_string());
    let counter = TEMP_FILE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        ".{file_name}.tmp{}.{}",
        std::process::id(),
        counter
    ));
    std::fs::write(&tmp, contents).map_err(|e| SealError::Io(format!("{}: {e}", tmp.display())))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(SealError::Io(format!("{}: {e}", path.display())));
    }
    Ok(())
}

/// Mint `path` from `expected`: `seal` when the file is missing,
/// `seal_next` when it exists and the spec changed, writing the
/// signed lockfile (parent dirs created, atomically) — or, when the
/// existing seal already covers exactly `expected`, returning it
/// unchanged without rewriting. The idempotent re-run case is the
/// normal generator shape: re-running an `xtask` over several
/// schemas where only one bumped must not fail on the unchanged
/// ones (`seal_next` would reject the un-bumped version). The
/// file-writing counterpart to the read-only [`testing::check_lock`]:
/// call it from a generator entrypoint (`xtask`, example, binary)
/// when you intend to write, never from a per-run test gate.
pub fn mint_lock(
    path: &std::path::Path,
    expected: &TableSchema,
    signing_key: &SigningKey,
    sealed_at: &str,
) -> Result<SealedFile, SealError> {
    // Validate the caller's timestamp up front, so even an idempotent
    // hit below rejects a malformed `sealed_at` instead of returning
    // the existing seal unchecked.
    check_timestamp(sealed_at)?;
    let verifying = signing_key.verifying_key();
    let sealed = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SealedFile::seal(
            expected.clone(),
            signing_key,
            SchemaMetadata::default(),
            sealed_at,
        )?,
        Err(e) => {
            return Err(SealError::Io(format!("{}: {e}", path.display())));
        }
        Ok(raw) => {
            // `from_json` yields a `serde_json::Error` (there is no
            // `SealError` to preserve); `InvalidSchema` with the file
            // path and the underlying message is the typed mapping.
            let old = SealedFile::from_json(&raw)
                .map_err(|e| SealError::InvalidSchema(format!("{}: {e}", path.display())))?;
            // Verify before trusting the compare: a tampered file
            // that happens to carry the expected schema bytes must
            // fail on its signature, not short-circuit as a hit.
            old.verify(&verifying)?;
            if old.schema.canonical_bytes() == expected.canonical_bytes() {
                return Ok(old);
            }
            SealedFile::seal_next(
                &old,
                expected.clone(),
                signing_key,
                &verifying,
                SchemaMetadata::default(),
                sealed_at,
            )?
        }
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| SealError::Io(format!("{}: {e}", path.display())))?;
        }
    }
    write_file_atomically(path, &sealed.to_json_pretty())?;
    Ok(sealed)
}

// ── Unsigned metadata (never fingerprinted) ──────────────────────────────────

/// Human/ops annotations stored alongside the seal. Excluded from the
/// fingerprint so `note` edits don't invalidate the signature.
/// `supersedes` names the prior schema `version` (advisory only).
/// Key rotation uses `replaces_key_id`, never `supersedes`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SchemaMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_key_id: Option<String>,
}

// ── Seal envelope ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    pub key_id: String,
    /// Second-precision UTC creation time (`2026-01-01T00:00:00Z`), for
    /// posterity. Fractional seconds and `+00:00` offsets are rejected.
    pub sealed_at: String,
    /// Base64-encoded 64-byte Ed25519 signature over the canonical
    /// `SigningEnvelope`. Single rule: everything authenticated is in the
    /// envelope, everything in the envelope is authenticated.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedFile {
    #[serde(default, skip_serializing_if = "SchemaMetadata::is_empty")]
    pub metadata: SchemaMetadata,
    schema: TableSchema,
    pub seal: Seal,
}

impl SchemaMetadata {
    fn is_empty(&self) -> bool {
        self.supersedes.is_none()
            && self.note.is_none()
            && self.created_by.is_none()
            && self.replaces_key_id.is_none()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("bad signature: {0}")]
    BadSignature(String),
    #[error("bad key: {0}")]
    BadKey(String),
    #[error("invalid schema: {0}")]
    InvalidSchema(String),
    #[error("seal key_id mismatch: seal `{seal_key_id}` != derived `{derived_key_id}`")]
    SealKeyIdMismatch {
        seal_key_id: String,
        derived_key_id: String,
    },
    #[error("breaking change rejected (schema-seal is always backward-compatible): {0:?}")]
    BreakingChange(Vec<String>),
    #[error("trust file error: {0}")]
    TrustFile(String),
    #[error("key id mismatch for {file}: manifest {expected} != derived {derived}")]
    KeyIdMismatch {
        expected: String,
        derived: String,
        file: String,
    },
    #[error("unknown key_id `{0}` (no trusted_keys entry)")]
    UnknownKey(String),
    #[error("key `{0}` is retired (rotation: valid for historical chain links only)")]
    RetiredKey(String),
    #[error("key `{0}` is revoked (compromised: rejected everywhere)")]
    RevokedKey(String),
    #[error("key `{key_id}` is not scoped for schema `{schema}`")]
    OutOfScope { key_id: String, schema: String },
    #[error("evolution must keep id `{expected}`, got `{got}` (create a new id for an incompatible shape)")]
    IdChanged { expected: String, got: String },
    #[error("evolution must bump version (was `{old}`, got `{new}`)")]
    VersionNotBumped { old: String, new: String },
    #[error("evolution must advance sealed_at (was `{old}`, got `{new}`)")]
    StaleTimestamp { old: String, new: String },
    #[error(
        "pinned seal mismatch: expected `{expected}`, got `{got}` (stale or wrong version served?)"
    )]
    PinnedMismatch { expected: String, got: String },
    #[error(
        "lockfile drift for `{id}` v{version}: compiled fingerprint {compiled} != lockfile {locked}"
    )]
    LockfileDrift {
        id: String,
        version: String,
        compiled: String,
        locked: String,
    },
    #[error("bad logical type: {0}")]
    BadType(String),
    #[error("bad sealed_at timestamp (want second-precision YYYY-MM-DDTHH:MM:SSZ, e.g. 2026-01-01T00:00:00Z): {0}")]
    BadTimestamp(String),
    #[error("i/o error: {0}")]
    Io(String),
}

/// The single signed payload: schema content, creation time, and key id,
/// canonicalized as one JSON object. `version` and `id` are bound because
/// they are inside `schema`; `sealed_at` and `key_id` are bound because
/// they are envelope fields. One canonicalization, one signature, one rule.
#[derive(serde::Serialize)]
struct SigningEnvelope<'a> {
    schema: &'a TableSchema,
    sealed_at: &'a str,
    key_id: &'a str,
}

/// Exact bytes covered by the signature. The content fingerprint
/// (`TableSchema::fingerprint_hex`) stays a pure function of the schema for
/// deterministic drift checks; it is derived, never stored or trusted.
fn seal_input(schema: &TableSchema, sealed_at: &str, key_id: &str) -> Vec<u8> {
    serde_json::to_vec(&SigningEnvelope {
        schema,
        sealed_at,
        key_id,
    })
    .expect("SigningEnvelope is serializable")
}

/// `skip_serializing_if` predicate for default-`false` flags (currently
/// `Map::nullable`): unset means absent from the wire.
fn is_false(b: &bool) -> bool {
    !*b
}

/// Reject duplicate JSON object keys inside signed string maps (`attrs`,
/// `Custom.params`). Default `serde` `BTreeMap` collection applies
/// last-value-wins, which would let a tampered `.sealed.json` carrying
/// `{"unit":"dollars","unit":"cents"}` parse cleanly, drop a key during
/// `seal_input()` re-serialization, and still pass `verify()` — a
/// parser-differential against first-wins or streaming JSON readers.
fn deserialize_unique_btreemap<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct UniqueMapVisitor;
    impl<'de> serde::de::Visitor<'de> for UniqueMapVisitor {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object with unique string keys")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut access: M,
        ) -> Result<BTreeMap<String, String>, M::Error> {
            let mut map = BTreeMap::new();
            while let Some((k, v)) = access.next_entry::<String, String>()? {
                if map.insert(k.clone(), v).is_some() {
                    return Err(serde::de::Error::custom(format!("duplicate map key `{k}`")));
                }
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(UniqueMapVisitor)
}

/// A `Custom` type must not reuse a built-in type name, otherwise `as_str()`
/// collides (e.g. `Custom { name: "utf8" }` vs `Utf8` both render `"utf8"`)
/// and diffs read `type changed: utf8 -> utf8`.
/// Coupled to `LogicalType` via serde round-trip so adding a variant cannot
/// silently drift (crate-minor per SPEC §3).
fn is_builtin_type_name(name: &str) -> bool {
    if matches!(
        name,
        "decimal128" | "decimal256" | "custom" | "table" | "list" | "map"
    ) {
        return true;
    }
    serde_json::from_value::<LogicalType>(serde_json::Value::String(name.to_string())).is_ok()
}

/// Scalar check shared by the single validation pass: custom names must be
/// lowercase alphanumeric/underscore and must not collide with a built-in.
/// `path` is joined only in the `Err` branch, so valid nodes allocate nothing.
fn check_custom_name(path: &[&str], name: &str) -> Result<(), SealError> {
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        return Err(SealError::BadType(format!(
            "column `{}`: custom type name must be lowercase alphanumeric/underscore, got `{name}`",
            path.join(".")
        )));
    }
    if is_builtin_type_name(name) {
        return Err(SealError::BadType(format!(
            "column `{}`: custom type name `{name}` collides with a built-in type",
            path.join(".")
        )));
    }
    Ok(())
}

/// Scalar check shared by the single validation pass: decimal bounds per SPEC §3.
/// No-op for non-decimal types. `path` is joined only in the `Err` branch.
fn check_decimal_value(path: &[&str], lt: &LogicalType) -> Result<(), SealError> {
    match lt {
        LogicalType::Decimal128 { precision, scale } => {
            if *precision == 0 || *precision > 38 {
                return Err(SealError::BadType(format!(
                    "column `{}`: decimal128 precision must be 1..=38, got {precision}",
                    path.join(".")
                )));
            }
            if (*scale as i16) < -38 || (*scale as i16) > (*precision as i16) {
                return Err(SealError::BadType(format!(
                    "column `{}`: decimal128 scale must be -38..=precision, got {scale}",
                    path.join(".")
                )));
            }
        }
        LogicalType::Decimal256 { precision, scale } => {
            if *precision == 0 || *precision > 76 {
                return Err(SealError::BadType(format!(
                    "column `{}`: decimal256 precision must be 1..=76, got {precision}",
                    path.join(".")
                )));
            }
            if (*scale as i16) < -76 || (*scale as i16) > (*precision as i16) {
                return Err(SealError::BadType(format!(
                    "column `{}`: decimal256 scale must be -76..=precision, got {scale}",
                    path.join(".")
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Identifiers (`id`, column `name`, `scope` entries) must be non-empty with
/// no leading/trailing whitespace.
fn is_clean_identifier(s: &str) -> bool {
    !s.is_empty() && s.trim() == s
}

/// Canonical versions are positive base-10 integers without leading zeros,
/// `+` signs, or whitespace, bounded by `u64::MAX`:
/// `^[1-9][0-9]*$` and `s.parse::<u64>().is_ok()`. This rejects `"+11"`,
/// `"011"`, `"0"`, `"v1"`, `" 1 "`, and overflowing `"99999999999999999999999"`,
/// so downgrades cannot hide behind formatting or integer overflow.
fn parse_canonical_version(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty() || b[0] < b'1' || b[0] > b'9' || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn is_canonical_version(s: &str) -> bool {
    parse_canonical_version(s).is_some()
}

/// Structural validation enforced at `seal()` time: clean non-empty `id`,
/// canonical `version`, clean non-empty unique column names, plus
/// logical-type checks (nested `Table` fields up to [`MAX_NESTING_DEPTH`]).
///
/// Single pre-order iterative pass over the tree: one explicit heap stack of
/// `(column, path depth, nesting depth)` frames plus a single reused
/// `path: Vec<&str>` buffer. `path.truncate(path_depth); path.push(...)`
/// restores the ancestor chain on every pop (path depth counts enclosing
/// named `Table` columns; nesting depth counts `List`, `Map`, and `Table`
/// levels toward the cap), so path tracking performs
/// zero heap allocations on the happy path — segments are borrowed `&str`s
/// and `join(".")` runs only inside the helpers' `Err` branches.
/// Custom/decimal bounds are seal-time-only checks applied per node inside
/// this same pass via [`check_custom_name`] / [`check_decimal_value`].
pub(crate) fn validate_schema(schema: &TableSchema) -> Result<(), SealError> {
    if !is_clean_identifier(&schema.id) {
        return Err(SealError::InvalidSchema(
            "id must be non-empty with no leading/trailing whitespace".into(),
        ));
    }
    if !is_canonical_version(&schema.version) {
        return Err(SealError::InvalidSchema(format!(
            "version must be canonical ^[1-9][0-9]*$, got `{}`",
            schema.version
        )));
    }
    {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for c in &schema.columns {
            if !is_clean_identifier(&c.name) {
                return Err(SealError::InvalidSchema(
                    "column name must be non-empty with no leading/trailing whitespace".into(),
                ));
            }
            if !seen.insert(c.name.as_str()) {
                return Err(SealError::InvalidSchema(format!(
                    "duplicate column name `{}`",
                    c.name
                )));
            }
        }
    }
    // One pass: structural shape + custom names + decimal bounds + depth cap.
    // `stack` holds (column, path depth, nesting depth): `path` is a single
    // reused buffer of borrowed segments, truncated to `path_depth` on every
    // pop so it always holds exactly the current node's ancestor chain plus
    // its name. `path_depth` counts enclosing named columns (`Table` levels
    // only); `nesting_depth` counts `List`, `Map`, and `Table` levels toward
    // `MAX_NESTING_DEPTH`. The split matters because a `List`/`Map` layer
    // adds nesting without adding a path segment.
    use std::collections::HashSet;
    let mut stack: Vec<(&ColumnSpec, usize, usize)> = Vec::new();
    for c in schema.columns.iter().rev() {
        stack.push((c, 0, 0));
    }
    let mut path: Vec<&str> = Vec::new();
    while let Some((col, path_depth, nesting_depth)) = stack.pop() {
        path.truncate(path_depth);
        path.push(col.name.as_str());
        // Unwrap `List`/`Map` layers, counting each as one depth unit:
        // the element/value carries no name, so `path` stays the column's
        // path throughout (map keys are data, never path segments).
        let mut lt = &col.logical_type;
        let mut lt_depth = nesting_depth;
        loop {
            if let LogicalType::Custom { name, .. } = lt {
                check_custom_name(&path, name)?;
            }
            check_decimal_value(&path, lt)?;
            let inner = match lt {
                LogicalType::List { element } => Some(element.as_ref()),
                LogicalType::Map { value, .. } => Some(value.as_ref()),
                _ => None,
            };
            match inner {
                Some(next_lt) => {
                    lt_depth += 1;
                    if lt_depth > MAX_NESTING_DEPTH {
                        return Err(SealError::BadType(format!(
                            "column `{}`: nested depth {} exceeds max {}",
                            path.join("."),
                            lt_depth,
                            MAX_NESTING_DEPTH
                        )));
                    }
                    lt = next_lt;
                }
                None => break,
            }
        }
        if let LogicalType::Table { fields } = lt {
            let table_depth = lt_depth + 1;
            if table_depth > MAX_NESTING_DEPTH {
                return Err(SealError::BadType(format!(
                    "column `{}`: nested table depth {} exceeds max {}",
                    path.join("."),
                    table_depth,
                    MAX_NESTING_DEPTH
                )));
            }
            if fields.is_empty() {
                return Err(SealError::BadType(format!(
                    "column `{}`: table must have at least one field",
                    path.join(".")
                )));
            }
            let mut seen = HashSet::new();
            for f in fields {
                if !is_clean_identifier(&f.name) {
                    return Err(SealError::InvalidSchema(format!(
                        "nested field `{}` in table `{}` must be non-empty with no leading/trailing whitespace",
                        f.name,
                        path.join(".")
                    )));
                }
                if !seen.insert(f.name.as_str()) {
                    return Err(SealError::InvalidSchema(format!(
                        "duplicate nested field name `{}` in table `{}`",
                        f.name,
                        path.join(".")
                    )));
                }
            }
            for f in fields.iter().rev() {
                stack.push((f, path.len(), table_depth));
            }
        }
    }
    Ok(())
}

/// Minimal `YYYY-MM-DDTHH:MM:SSZ` shape + calendar range check (no date
/// library needed). Requires second-precision UTC (`YYYY-MM-DDTHH:MM:SSZ`);
/// fractional seconds and `+00:00` offsets are rejected.
/// Callers pass real UTC times (e.g. `date -u +%FT%TZ`); fixtures and tests
/// use fixed values so seals stay byte-reproducible.
fn check_timestamp(sealed_at: &str) -> Result<(), SealError> {
    let err = || SealError::BadTimestamp(sealed_at.to_string());
    let b = sealed_at.as_bytes();
    let ok_shape = b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && b.iter()
            .enumerate()
            .filter(|(i, _)| ![4, 7, 10, 13, 16, 19].contains(i))
            .all(|(_, c)| c.is_ascii_digit());
    if !ok_shape {
        return Err(err());
    }
    let parse = |lo: usize, hi: usize| -> u32 { sealed_at[lo..hi].parse().unwrap_or(999) };
    let year = parse(0, 4);
    let month = parse(5, 7);
    let day = parse(8, 10);
    let hour = parse(11, 13);
    let minute = parse(14, 16);
    let second = parse(17, 19);
    if !(1..=12).contains(&month) {
        return Err(err());
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    // `month` is range-checked to 1..=12 above, so the table index is exact.
    const DAYS_IN_MONTH: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let max_day = if month == 2 && leap {
        29
    } else {
        DAYS_IN_MONTH[(month - 1) as usize]
    };
    if day == 0 || day > max_day {
        return Err(err());
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(err());
    }
    Ok(())
}

impl SealedFile {
    /// Borrow the sealed schema without verification.
    ///
    /// This is explicit opt-in to unverified bytes. Prefer
    /// [`TrustStore::verify_into_schema`] as the primary entry point, or
    /// [`SealedFile::verify_into_schema`] for raw-key flows.
    pub fn unverified_schema(&self) -> &TableSchema {
        &self.schema
    }

    /// Mutably borrow the sealed schema without verification (e.g. to build
    /// tamper-test vectors). Any mutation invalidates the seal.
    pub fn unverified_schema_mut(&mut self) -> &mut TableSchema {
        &mut self.schema
    }

    /// Consume the envelope, returning the sealed schema without verification.
    ///
    /// # Warning: no verification
    ///
    /// This trusts the bytes as-is. Prefer [`TrustStore::verify_into_schema`]
    /// or [`SealedFile::verify_into_schema`] so a caller cannot accidentally
    /// skip signature, trust-anchor, and scope checks.
    pub fn into_unverified_schema(self) -> TableSchema {
        self.schema
    }

    /// Sign `schema` at `sealed_at` (second-precision UTC
    /// `YYYY-MM-DDTHH:MM:SSZ`). The signature covers the
    /// canonical envelope (schema + timestamp + key id) — but not `metadata`.
    /// Rejects unclean `id`, non-canonical `version`, unclean empty or
    /// duplicate column names, and invalid logical types.
    pub fn seal(
        schema: TableSchema,
        signing_key: &SigningKey,
        metadata: SchemaMetadata,
        sealed_at: &str,
    ) -> Result<Self, SealError> {
        check_timestamp(sealed_at)?;
        validate_schema(&schema)?;
        Self::seal_after_timestamp_check(schema, signing_key, metadata, sealed_at)
    }

    /// Shared constructor once `sealed_at` shape is verified: `seal()` checks
    /// it, and `seal_next()` checks it before the monotonicity comparison, so
    /// the signature step itself never re-checks.
    fn seal_after_timestamp_check(
        schema: TableSchema,
        signing_key: &SigningKey,
        metadata: SchemaMetadata,
        sealed_at: &str,
    ) -> Result<Self, SealError> {
        let verifying = signing_key.verifying_key();
        let key_id = key_id_for(&verifying);
        let sig: Signature = signing_key.sign(&seal_input(&schema, sealed_at, &key_id));
        Ok(Self {
            metadata,
            seal: Seal {
                key_id,
                sealed_at: sealed_at.to_string(),
                signature: B64.encode(sig.to_bytes()),
            },
            schema,
        })
    }

    /// Verify timestamp shape and signature against `verifying_key`.
    /// Also requires `seal.key_id` to equal the derived id of the key
    /// (closes the gap where a file signed outside `seal()` carries a
    /// mismatched `key_id`). Uses strict Ed25519 verification (rejects
    /// malleable signatures and weak/small-order keys).
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), SealError> {
        check_timestamp(&self.seal.sealed_at)?;
        let derived = key_id_for(verifying_key);
        if self.seal.key_id != derived {
            return Err(SealError::SealKeyIdMismatch {
                seal_key_id: self.seal.key_id.clone(),
                derived_key_id: derived,
            });
        }
        let sig_bytes = B64
            .decode(self.seal.signature.as_bytes())
            .map_err(|e| SealError::BadSignature(e.to_string()))?;
        let arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| SealError::BadSignature("signature must be 64 bytes".into()))?;
        let sig = Signature::from_bytes(&arr);
        verifying_key
            .verify_strict(
                &seal_input(&self.schema, &self.seal.sealed_at, &self.seal.key_id),
                &sig,
            )
            .map_err(|e| SealError::BadSignature(e.to_string()))?;
        Ok(())
    }

    /// Verify then borrow the envelope without consuming it.
    /// Returns a borrowed `&TableSchema` after verification, for callers that
    /// need both `&SealedFile` (e.g. `seal_next`, `metadata`) and the schema.
    pub fn verify_schema<'a>(
        &'a self,
        verifying_key: &VerifyingKey,
    ) -> Result<&'a TableSchema, SealError> {
        self.verify(verifying_key)?;
        Ok(&self.schema)
    }

    /// Verify then consume the envelope. Prefer
    /// [`TrustStore::verify_into_schema`] (checks anchor, status, scope)
    /// over this raw-key path.
    pub fn verify_into_schema(
        self,
        verifying_key: &VerifyingKey,
    ) -> Result<TableSchema, SealError> {
        self.verify(verifying_key)?;
        Ok(self.schema)
    }

    pub fn to_json_pretty(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("serializable");
        s.push('\n');
        s
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Evolve to `new_schema`, sealed at `sealed_at`. Always backward
    /// compatible: verifies the old seal, validates the new schema,
    /// rejects any `Major` diff, requires same `id` and a strictly bumped
    /// canonical version (`^[1-9][0-9]*$` in `1..=u64::MAX`, numeric
    /// `new > old`) plus a strictly newer `sealed_at`
    /// (`StaleTimestamp` otherwise — backdated evolutions are rejected even
    /// when the version was bumped). Non-canonical versions on either side return
    /// `InvalidSchema`; canonical versions failing `new > old` return
    /// `VersionNotBumped { old, new }`. For an incompatible shape,
    /// create a new `id` (e.g. `tenk_raw_v2`) via `seal()` instead —
    /// never evolve in place.
    pub fn seal_next(
        old: &Self,
        new_schema: TableSchema,
        signing_key: &SigningKey,
        verifying_key: &VerifyingKey,
        metadata: SchemaMetadata,
        sealed_at: &str,
    ) -> Result<Self, SealError> {
        old.verify(verifying_key)?;
        // Structural validation first so malformed new inputs report
        // `InvalidSchema`/`BadType`, not `BreakingChange`.
        validate_schema(&new_schema)?;
        // Legacy seals predate canonical-version enforcement: a non-canonical
        // old version cannot be ordered, so reject as invalid rather than
        // coercing to 0 and misclassifying the bump check.
        let old_v = parse_canonical_version(&old.schema.version).ok_or_else(|| {
            SealError::InvalidSchema(format!(
                "old version must be canonical ^[1-9][0-9]*$ in 1..=u64::MAX, got `{}`",
                old.schema.version
            ))
        })?;
        // `validate_schema` already enforced this, but re-parse without
        // `unwrap_or` so overflow can never coerce to 0.
        let new_v = parse_canonical_version(&new_schema.version).ok_or_else(|| {
            SealError::InvalidSchema(format!(
                "new version must be canonical ^[1-9][0-9]*$ in 1..=u64::MAX, got `{}`",
                new_schema.version
            ))
        })?;
        if new_schema.id != old.schema.id {
            return Err(SealError::IdChanged {
                expected: old.schema.id.clone(),
                got: new_schema.id.clone(),
            });
        }
        if new_v <= old_v {
            return Err(SealError::VersionNotBumped {
                old: old.schema.version.clone(),
                new: new_schema.version.clone(),
            });
        }
        // Construction-time monotonicity guard: `sealed_at` is second-precision
        // UTC (`YYYY-MM-DDTHH:MM:SSZ`), so lexicographic order is chronological
        // order once `check_timestamp` has accepted the shape. A new seal with
        // `sealed_at <= old.sealed_at` is rejected here as a backdated
        // evolution. This guards against clock skew at construction time; it
        // is not tamper resistance (`seal()` can mint any timestamp for any
        // holder of the signing key).
        check_timestamp(sealed_at)?;
        if sealed_at <= old.seal.sealed_at.as_str() {
            return Err(SealError::StaleTimestamp {
                old: old.seal.sealed_at.clone(),
                new: sealed_at.to_string(),
            });
        }
        if let Compatibility::Major { breaking } = diff(&old.schema, &new_schema) {
            return Err(SealError::BreakingChange(breaking));
        }
        Self::seal_after_timestamp_check(new_schema, signing_key, metadata, sealed_at)
    }
}

// Deliberately no `From<SealedFile> for TableSchema` and no unlabelled
// `into_schema()`: an implicit conversion makes it trivial to skip
// verification. Callers must choose explicitly between
// `unverified_schema()` / `into_unverified_schema()` (explicit opt-in) and
// verified `verify_into_schema()` / `TrustStore::verify_into_schema`.

// ── Keys ─────────────────────────────────────────────────────────────────────

/// Stable 16-hex-char key id: first 8 bytes of SHA-256(pubkey).
/// Same backend rule as fingerprints: algorithm pinned, crate swappable.
pub fn key_id_for(vk: &VerifyingKey) -> String {
    hex::encode(&hash::sha256(vk.as_bytes())[..8])
}

pub fn verifying_key_from_hex(hex_str: &str) -> Result<VerifyingKey, SealError> {
    let raw = hex::decode(hex_str).map_err(|e| SealError::BadKey(e.to_string()))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| SealError::BadKey("pubkey must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&arr).map_err(|e| SealError::BadKey(e.to_string()))?;
    if vk.is_weak() {
        return Err(SealError::BadKey("weak/small-order public key".into()));
    }
    Ok(vk)
}

// ── Compatibility / diff ─────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compatibility {
    /// Identical logical contract (ignoring canonical version number): seal
    /// nothing unless rotating keys at a bumped version via `seal_next` (SPEC §8).
    NoChange,
    /// Machine verdict (noun), not a size judgement (adjective): `diff`
    /// returned `Compatibility::Minor`, so the evolution is backward-compatible
    /// and `seal_next` will accept it as the next `version`. A `Minor`
    /// verdict still mints a new seal — prose/`attrs` edits live inside
    /// canonical bytes — and it says nothing about forward compatibility or
    /// semantic inertness (see [`diff`]).
    Minor,
    /// Machine verdict (noun): `diff` found a backward-incompatible step and
    /// `seal_next` rejects it with `BreakingChange`. There is no approved
    /// breaking-bump path; `Major` exists only to report *why* evolution was
    /// refused. Start a new `id` via `seal()` instead.
    Major { breaking: Vec<String> },
}

impl Compatibility {
    pub fn is_breaking(&self) -> bool {
        matches!(self, Self::Major { .. })
    }

    /// Backward-compatible (`BACKWARD_TRANSITIVE`) iff a new reader can still
    /// read every older version in the chain: `NoChange` or `Minor` only.
    /// `Major` always returns false. Not forward-compatible: relaxing
    /// nullable `false -> true` breaks old readers typed as non-optional,
    /// so upgrade consumers before producers.
    pub fn is_backward_compatible(&self) -> bool {
        !self.is_breaking()
    }
}

/// Enforce backward compatibility when required (strict gate for CI/runtime).
/// `Ok(())` for `NoChange`/`Minor`; `Err(breaking)` for `Major`.
pub fn require_backward_compatible(
    old: &TableSchema,
    new: &TableSchema,
) -> Result<(), Vec<String>> {
    match diff(old, new) {
        Compatibility::NoChange | Compatibility::Minor => Ok(()),
        Compatibility::Major { breaking } => Err(breaking),
    }
}

// ── Freshness / rollback protection (verifier-side pin + chain continuity) ──
//
// Exact guarantees: a single seal authenticates `{ schema, sealed_at,
// key_id }` under `key_id` (integrity + signer authenticity). It carries no
// hash of any predecessor and no external timestamp authority, so it proves
// neither multi-file continuity nor recency: a valid `v7` still verifies after
// `v10` exists, and `sealed_at` is self-asserted. Three verifier-side checks
// narrow that gap:
// * `seal_next` rejects backdated evolutions at construction time
//   (`StaleTimestamp`) — a clock-skew guard, not tamper resistance
//   (`seal()` can mint any timestamp for any holder of the signing key).
// * pinning (`verify_pinned`, `TrustStore::verify_sealed_pinned`,
//   `TrustStore::verify_matches`) fails a stale-but-valid bundle with
//   `PinnedMismatch` when loading from untrusted storage.
// * chain checks (`verify_chain`, `TrustStore::verify_chain`) verify
//   multi-file sequence continuity (same `id`, strictly increasing versions
//   and timestamps, no `Major` step) at verification time.

/// Verify `sealed` against `verifying_key`, then require the authenticated
/// schema to match the pinned expected version and fingerprint. A stale
/// (but validly signed) older version fails here with `PinnedMismatch`.
pub fn verify_pinned(
    sealed: &SealedFile,
    verifying_key: &VerifyingKey,
    expected_version: &str,
    expected_fingerprint_hex: &str,
) -> Result<TableSchema, SealError> {
    if !is_canonical_version(expected_version) {
        return Err(SealError::InvalidSchema(format!(
            "invalid expected_version `{expected_version}`"
        )));
    }
    if !is_fingerprint_hex(expected_fingerprint_hex) {
        return Err(SealError::InvalidSchema(format!(
            "invalid expected_fingerprint_hex `{expected_fingerprint_hex}`"
        )));
    }
    let schema = sealed.verify_schema(verifying_key)?;
    let actual_fp = schema.fingerprint_hex();
    if schema.version.as_str() != expected_version || actual_fp != expected_fingerprint_hex {
        return Err(SealError::PinnedMismatch {
            expected: format!("{expected_version}:{expected_fingerprint_hex}"),
            got: format!("{}:{actual_fp}", schema.version),
        });
    }
    Ok(schema.clone())
}

/// Shared chain-continuity state machine: validates every schema, verifies
/// every link through `verify_item` (which receives `is_tip` for status
/// policy), and enforces constant `id`, strictly increasing versions and
/// timestamps, and no `Major` step. Gaps are allowed (`1 -> 3` is fine).
/// Returns the verified tip schema.
fn verify_chain_with<F>(chain: &[SealedFile], mut verify_item: F) -> Result<&TableSchema, SealError>
where
    F: FnMut(&SealedFile, bool) -> Result<(), SealError>,
{
    let Some((first, rest)) = chain.split_first() else {
        return Err(SealError::InvalidSchema("empty chain".into()));
    };
    validate_schema(&first.schema)?;
    verify_item(first, rest.is_empty())?;
    let mut prev = first;
    let mut prev_v = parse_canonical_version(&prev.schema.version).ok_or_else(|| {
        SealError::InvalidSchema(format!(
            "old version must be canonical ^[1-9][0-9]*$ in 1..=u64::MAX, got `{}`",
            prev.schema.version
        ))
    })?;
    for (idx, next) in rest.iter().enumerate() {
        validate_schema(&next.schema)?;
        verify_item(next, idx + 1 == rest.len())?;
        if next.schema.id != prev.schema.id {
            return Err(SealError::IdChanged {
                expected: prev.schema.id.clone(),
                got: next.schema.id.clone(),
            });
        }
        let next_v = parse_canonical_version(&next.schema.version).ok_or_else(|| {
            SealError::InvalidSchema(format!(
                "new version must be canonical ^[1-9][0-9]*$ in 1..=u64::MAX, got `{}`",
                next.schema.version
            ))
        })?;
        if next_v <= prev_v {
            return Err(SealError::VersionNotBumped {
                old: prev.schema.version.clone(),
                new: next.schema.version.clone(),
            });
        }
        if next.seal.sealed_at.as_str() <= prev.seal.sealed_at.as_str() {
            return Err(SealError::StaleTimestamp {
                old: prev.seal.sealed_at.clone(),
                new: next.seal.sealed_at.clone(),
            });
        }
        if let Compatibility::Major { breaking } = diff(&prev.schema, &next.schema) {
            return Err(SealError::BreakingChange(breaking));
        }
        prev = next;
        prev_v = next_v;
    }
    Ok(&prev.schema)
}

/// Verify a full chain: every schema validates, every seal verifies, `id`
/// is constant, versions and `sealed_at` strictly increase, and no step is
/// `Major`. Gaps are allowed (`1 -> 3` is fine); reorders,
/// equal/downgraded versions, non-monotonic timestamps, invalid schemas,
/// and breaking steps fail.
///
/// This checks multi-file sequence continuity at verification time. It does
/// not create cryptographic lineage: v1 seals carry no hash of a
/// predecessor, so continuity holds only because the verifier checked every
/// link against its expected key.
pub fn verify_chain(chain: &[SealedFile], verifying_key: &VerifyingKey) -> Result<(), SealError> {
    verify_chain_with(chain, |sealed, _is_tip| sealed.verify(verifying_key)).map(|_| ())
}

/// Unwrap `List`/`Map` layers, returning the innermost type, the number
/// of container levels unwrapped, and a label naming the container kinds
/// seen (`"list"`, `"map"`, or `"list/map"` for mixed chains) for
/// depth-defect messages. Shared by the `diff` defect pass's top-level
/// and nested-field scans so the two cannot drift.
fn unwrap_containers(lt: &LogicalType) -> (&LogicalType, usize, &'static str) {
    let mut lt = lt;
    let mut depth = 0;
    let mut saw_list = false;
    let mut saw_map = false;
    loop {
        match lt {
            LogicalType::List { element } => {
                saw_list = true;
                depth += 1;
                lt = element;
            }
            LogicalType::Map { value, .. } => {
                saw_map = true;
                depth += 1;
                lt = value;
            }
            _ => break,
        }
    }
    let label = match (saw_list, saw_map) {
        (true, false) => "list",
        (false, true) => "map",
        _ => "list/map",
    };
    (lt, depth, label)
}

/// Compare two nested logical types at `path`, pushing specific `Major`
/// reasons. Any difference inside `Table` fields, `List` elements, or
/// `Map` values is `Major`; mismatched kinds fall back to the generic
/// type-change string.
/// Bounded by [`MAX_NESTING_DEPTH`]: deeper levels return silently (the
/// structural defect pass in [`diff`] already reports depth violations).
fn diff_nested_logical_types(
    old_lt: &LogicalType,
    new_lt: &LogicalType,
    path: &str,
    depth: usize,
    breaking: &mut Vec<String>,
) {
    match (old_lt, new_lt) {
        (LogicalType::Table { fields: of }, LogicalType::Table { fields: nf }) => {
            // Depth cap applies to containers only: the structural defect
            // pass in `diff` already reports over-depth tables, and deeper
            // levels return silently there. Leaf scalar comparisons below
            // always run so a type change immediately inside a valid
            // depth-16 `List`/`Map` (leaf at depth 17) is still `Major`.
            if depth > MAX_NESTING_DEPTH {
                return;
            }
            diff_nested_fields(of, nf, path, depth, breaking)
        }
        (LogicalType::List { element: oe }, LogicalType::List { element: ne }) => {
            if depth > MAX_NESTING_DEPTH {
                return;
            }
            diff_nested_logical_types(oe, ne, path, depth + 1, breaking)
        }
        (
            LogicalType::Map {
                value: ov,
                nullable: onull,
            },
            LogicalType::Map {
                value: nv,
                nullable: nnull,
            },
        ) => {
            if depth > MAX_NESTING_DEPTH {
                return;
            }
            if onull != nnull {
                breaking.push(format!(
                    "column `{path}` map value nullable changed: {onull} -> {nnull}"
                ));
            }
            diff_nested_logical_types(ov, nv, path, depth + 1, breaking)
        }
        _ if old_lt != new_lt => breaking.push(format!(
            "column `{path}` type changed: {} -> {}",
            old_lt.as_str(),
            new_lt.as_str()
        )),
        _ => {}
    }
}

/// Compare two nested `fields` lists at `path` (e.g. `addr`), pushing
/// specific `Major` reasons. Every nested difference is `Major` — including
/// nullable relaxation and description/attrs edits, which are `Minor` only at
/// the top level. Bounded by [`MAX_NESTING_DEPTH`]: deeper levels return
/// silently (the structural defect pass in [`diff`] already reports every
/// depth violation on both `old` and `new`), as do empty `fields` lists.
fn diff_nested_fields(
    old_fields: &[ColumnSpec],
    new_fields: &[ColumnSpec],
    path: &str,
    depth: usize,
    breaking: &mut Vec<String>,
) {
    if depth > MAX_NESTING_DEPTH {
        return;
    }
    if old_fields.is_empty() || new_fields.is_empty() {
        // Structural defect (empty table) is already reported by the defect
        // pass; skip value noise.
        return;
    }
    use std::collections::{HashMap, HashSet};
    let mut old_map: HashMap<&str, &ColumnSpec> = HashMap::new();
    for f in old_fields {
        if is_clean_identifier(&f.name) {
            old_map.entry(f.name.as_str()).or_insert(f);
        }
    }
    let mut new_map: HashMap<&str, &ColumnSpec> = HashMap::new();
    for f in new_fields {
        if is_clean_identifier(&f.name) {
            new_map.entry(f.name.as_str()).or_insert(f);
        }
    }
    // Removals and in-place changes, in old-field order.
    {
        let mut done = HashSet::new();
        for of in old_fields {
            if !is_clean_identifier(&of.name) || !done.insert(of.name.as_str()) {
                continue;
            }
            let fp = format!("{path}.{}", of.name);
            match new_map.get(of.name.as_str()) {
                None => breaking.push(format!("column `{fp}` removed (nested table field)")),
                Some(nf) => {
                    match (&of.logical_type, &nf.logical_type) {
                        (LogicalType::Table { .. }, LogicalType::Table { .. })
                        | (LogicalType::List { .. }, LogicalType::List { .. })
                        | (LogicalType::Map { .. }, LogicalType::Map { .. }) => {
                            diff_nested_logical_types(
                                &of.logical_type,
                                &nf.logical_type,
                                &fp,
                                depth + 1,
                                breaking,
                            )
                        }
                        _ if of.logical_type != nf.logical_type => breaking.push(format!(
                            "column `{fp}` type changed: {} -> {}",
                            of.logical_type.as_str(),
                            nf.logical_type.as_str()
                        )),
                        _ => {}
                    }
                    if of.nullable != nf.nullable {
                        breaking.push(format!(
                            "column `{fp}` nullable changed: {} -> {} (nested table field)",
                            of.nullable, nf.nullable
                        ));
                    }
                    if of.description != nf.description {
                        breaking.push(format!(
                            "column `{fp}` description changed (nested table field)"
                        ));
                    }
                    if of.attrs != nf.attrs {
                        breaking.push(format!("column `{fp}` attrs changed (nested table field)"));
                    }
                }
            }
        }
    }
    // Additions, in new-field order. Any nested addition is Major (nullable
    // appends are Minor only at the top level).
    {
        let mut done = HashSet::new();
        for nf in new_fields {
            if !is_clean_identifier(&nf.name) || !done.insert(nf.name.as_str()) {
                continue;
            }
            if !old_map.contains_key(nf.name.as_str()) {
                breaking.push(format!(
                    "column `{}.{}` added (nested table field)",
                    path, nf.name
                ));
            }
        }
    }
    // Reorder of surviving nested fields: nested order is always significant
    // (Struct semantics), so any surviving-order drift is Major.
    {
        let mut seen = HashSet::new();
        let old_names: Vec<&str> = old_fields
            .iter()
            .map(|c| c.name.as_str())
            .filter(|n| is_clean_identifier(n) && seen.insert(*n) && new_map.contains_key(*n))
            .collect();
        let mut seen = HashSet::new();
        let new_names: Vec<&str> = new_fields
            .iter()
            .map(|c| c.name.as_str())
            .filter(|n| is_clean_identifier(n) && seen.insert(*n) && old_map.contains_key(*n))
            .collect();
        if old_names != new_names {
            breaking.push(format!(
                "column `{path}` field order changed (nested order_significant)"
            ));
        }
    }
}

/// Classify `old -> new`. `Major` is always rejected by `seal_next`
/// (schema-seal is always backward-compatible); it exists only to report
/// *why* an evolution was refused. `Minor` below always means the noun
/// `Compatibility::Minor` (the machine verdict), never the adjective "small":
/// every `Minor` step is backward-compatible, every `Minor` step still
/// requires a bumped `version` plus `seal_next`, and a `Minor` step can still
/// be semantically breaking (e.g. `unit: "cents" -> "dollars"`). Rules:
/// * id change → `Major`; `order_significant` flag change → `Major` (ordinal
///   safety: `true -> false` would let a later `seal_next` reorder freely
///   and break v1 ordinal readers)
/// * duplicate or unclean (empty / whitespace-padded) column names,
///   unclean `id`, non-canonical `version` (not `1..=u64::MAX`), empty
///   `table.fields`, or nesting deeper than [`MAX_NESTING_DEPTH`] on either
///   side → `Major` (same inputs are rejected at `seal()` time; custom/decimal
///   bounds are seal-time-only and enforced in `validate_schema`, not here).
///   Nested `table` fields follow the same structural rule per level.
/// * removed column → `Major`
/// * logical_type change → `Major`. Any difference inside nested `table`
///   fields, `list` elements, or `map` values is `Major` and reported
///   with its exact nested path and cause (never an identical `X -> X`
///   string): removed/added/reordered nested field, nested type change
///   (including list element and map value changes), nested
///   nullable/description/attrs change.
/// * nullable true→false (tightening) → `Major` at top level; false→true →
///   `Minor` at top level. Inside nested tables every nullable change is `Major`.
/// * added column: non-nullable → `Major`; nullable appended at end → `Minor`.
///   When either side is `order_significant`, "appended" means no surviving
///   (old) column comes after the insertion point, so a mid-list insert
///   that shifts ordinals is `Major`. When both sides are unordered, position
///   is irrelevant and any nullable add is `Minor`. Any nested addition is `Major`.
/// * reorder of surviving columns (relative order differs) while either side
///   is `order_significant` → `Major`, else `Minor`. Nested surviving-order drift
///   is always `Major`.
/// * description/attrs-only → `Minor` at the top level only (including the
///   top-level schema `description`); any nested
///   description/attrs change is `Major`.
///
/// Breaking reasons are emitted in deterministic schema order (old-column
/// order, then new-column order; nested tables in pre-order schema sequence),
/// never `HashMap` iteration order.
pub fn diff(old: &TableSchema, new: &TableSchema) -> Compatibility {
    let mut breaking = Vec::new();
    let mut minor = false;

    if old.id != new.id {
        breaking.push(format!("id changed: {} -> {}", old.id, new.id));
    }
    if !is_clean_identifier(&old.id) {
        breaking.push("old id must be non-empty with no leading/trailing whitespace".into());
    }
    if !is_clean_identifier(&new.id) {
        breaking.push("new id must be non-empty with no leading/trailing whitespace".into());
    }
    if !is_canonical_version(&old.version) {
        breaking.push(format!(
            "old version must be canonical ^[1-9][0-9]*$, got `{}`",
            old.version
        ));
    }
    if !is_canonical_version(&new.version) {
        breaking.push(format!(
            "new version must be canonical ^[1-9][0-9]*$, got `{}`",
            new.version
        ));
    }
    if old.order_significant != new.order_significant {
        breaking.push(format!(
            "order_significant changed: {} -> {}",
            old.order_significant, new.order_significant
        ));
    }
    if old.description != new.description {
        minor = true;
    }

    // Duplicate / unclean names are seal-time errors; in diff they are breaking
    // so a hand-built `new_schema` can never slip through `seal_next`.
    // (Collect first so later loops can skip repeats deterministically.)
    // Both sides are checked symmetrically.
    {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        let mut reported: HashSet<&str> = HashSet::new();
        for c in &old.columns {
            if !is_clean_identifier(&c.name) {
                breaking.push("unclean column name in old schema".into());
            } else if !seen.insert(c.name.as_str()) && reported.insert(c.name.as_str()) {
                breaking.push(format!("duplicate column `{}` in old schema", c.name));
            }
        }
        let mut seen = HashSet::new();
        let mut reported: HashSet<&str> = HashSet::new();
        for c in &new.columns {
            if !is_clean_identifier(&c.name) {
                breaking.push("unclean column name in new schema".into());
            } else if !seen.insert(c.name.as_str()) && reported.insert(c.name.as_str()) {
                breaking.push(format!("duplicate column `{}` in new schema", c.name));
            }
        }
    }

    // Nested `table`/`list`/`map` defects are also breaking. Iterative
    // heap-stack walk in strict pre-order schema sequence: each level is
    // scanned forward (container-depth defects emit in schema order),
    // table frames are collected forward and pushed in reverse so `pop()`
    // visits them front-to-back; depth beyond
    // MAX_NESTING_DEPTH is a breaking reason and stops descent into that
    // subtree. `List`/`Map` layers are unwrapped (each counts as one
    // depth unit) to reach tables nested inside them.
    for (side, cols) in [("old", &old.columns), ("new", &new.columns)] {
        let mut stack: Vec<(&Vec<ColumnSpec>, String, usize)> = Vec::new();
        // Forward scan: container-depth defects emit in schema order at
        // each level; table frames are collected forward and pushed in
        // reverse so `pop()` still visits them front-to-back (strict
        // pre-order).
        let mut top_tables = Vec::new();
        for c in cols.iter() {
            let (lt, container_depth, container_label) = unwrap_containers(&c.logical_type);
            if let LogicalType::Table { fields } = lt {
                top_tables.push((fields, c.name.clone(), 1 + container_depth));
            } else if container_depth > MAX_NESTING_DEPTH {
                breaking.push(format!(
                    "nested {container_label} `{}` depth {container_depth} exceeds max {MAX_NESTING_DEPTH} in {side} schema",
                    c.name
                ));
            }
        }
        for t in top_tables.into_iter().rev() {
            stack.push(t);
        }
        while let Some((fields, path, depth)) = stack.pop() {
            if depth > MAX_NESTING_DEPTH {
                breaking.push(format!(
                    "nested table `{path}` depth {depth} exceeds max {MAX_NESTING_DEPTH} in {side} schema"
                ));
                continue;
            }
            if fields.is_empty() {
                breaking.push(format!("empty table `{path}` in {side} schema"));
                continue;
            }
            {
                use std::collections::HashSet;
                let mut seen = HashSet::new();
                let mut reported: HashSet<&str> = HashSet::new();
                for f in fields {
                    if !is_clean_identifier(&f.name) {
                        breaking.push(format!(
                            "unclean nested field name in table `{path}` in {side} schema"
                        ));
                    } else if !seen.insert(f.name.as_str()) && reported.insert(f.name.as_str()) {
                        breaking.push(format!(
                            "duplicate nested field `{}` in table `{path}` in {side} schema",
                            f.name
                        ));
                    }
                }
            }
            let mut child_tables = Vec::new();
            for f in fields.iter() {
                let (lt, container_depth, container_label) = unwrap_containers(&f.logical_type);
                if let LogicalType::Table { fields: inner } = lt {
                    child_tables.push((
                        inner,
                        format!("{path}.{}", f.name),
                        depth + 1 + container_depth,
                    ));
                } else if depth + container_depth > MAX_NESTING_DEPTH {
                    breaking.push(format!(
                        "nested {container_label} `{path}.{}` depth {} exceeds max {MAX_NESTING_DEPTH} in {side} schema",
                        f.name,
                        depth + container_depth
                    ));
                }
            }
            for t in child_tables.into_iter().rev() {
                stack.push(t);
            }
        }
    }

    // First occurrence wins, consistent with the deduplicating loops below.
    let mut old_map: HashMap<&str, (usize, &ColumnSpec)> = HashMap::new();
    for (i, c) in old.columns.iter().enumerate() {
        old_map.entry(c.name.as_str()).or_insert((i, c));
    }
    let mut new_map: HashMap<&str, (usize, &ColumnSpec)> = HashMap::new();
    for (i, c) in new.columns.iter().enumerate() {
        new_map.entry(c.name.as_str()).or_insert((i, c));
    }
    let order_matters = old.order_significant || new.order_significant;

    // Deterministic: walk old columns in order, first occurrence per name.
    {
        use std::collections::HashSet;
        let mut done: HashSet<&str> = HashSet::new();
        for oc in &old.columns {
            if !is_clean_identifier(&oc.name) || !done.insert(oc.name.as_str()) {
                continue;
            }
            let name = oc.name.as_str();
            match new_map.get(name) {
                None => breaking.push(format!("removed column `{name}`")),
                Some((_, nc)) => {
                    match (&oc.logical_type, &nc.logical_type) {
                        (LogicalType::Table { .. }, LogicalType::Table { .. })
                        | (LogicalType::List { .. }, LogicalType::List { .. })
                        | (LogicalType::Map { .. }, LogicalType::Map { .. }) => {
                            // Recurse for exact nested path/cause; never emit
                            // an identical `X -> X` generic type-change string.
                            // No `!=` pre-check: it would redundantly traverse
                            // the whole unvalidated subtree before the depth
                            // guard inside can run; the recursion below reports
                            // nothing when both sides are identical.
                            diff_nested_logical_types(
                                &oc.logical_type,
                                &nc.logical_type,
                                name,
                                1,
                                &mut breaking,
                            );
                        }
                        _ if oc.logical_type != nc.logical_type => {
                            breaking.push(format!(
                                "column `{name}` type changed: {} -> {}",
                                oc.logical_type.as_str(),
                                nc.logical_type.as_str()
                            ));
                        }
                        _ => {}
                    }
                    if oc.nullable && !nc.nullable {
                        breaking.push(format!("column `{name}` tightened nullable true->false"));
                    } else if oc.nullable != nc.nullable {
                        minor = true;
                    }
                    if oc.description != nc.description || oc.attrs != nc.attrs {
                        minor = true;
                    }
                }
            }
        }
    }

    // Added columns, in new-column order (first occurrence per name).
    {
        use std::collections::HashSet;
        let mut done: HashSet<&str> = HashSet::new();
        for (idx, nc) in new.columns.iter().enumerate() {
            if !is_clean_identifier(&nc.name) || !done.insert(nc.name.as_str()) {
                continue;
            }
            if old_map.contains_key(nc.name.as_str()) {
                continue;
            }
            if !nc.nullable {
                breaking.push(format!(
                    "added column `{}` (nullable={}, pos={idx})",
                    nc.name, nc.nullable
                ));
                continue;
            }
            if order_matters {
                // Appended at end: no surviving (old) column comes after idx.
                let appended_at_end = idx == new.columns.len() - 1
                    || new.columns[idx + 1..]
                        .iter()
                        .all(|c| !old_map.contains_key(c.name.as_str()));
                if appended_at_end {
                    minor = true;
                } else {
                    breaking.push(format!(
                        "added column `{}` (nullable={}, pos={idx})",
                        nc.name, nc.nullable
                    ));
                }
            } else {
                // Both unordered: position is irrelevant.
                minor = true;
            }
        }
    }

    // Reorder of surviving columns, independent of the add loop so
    // `[a,b] -> [b,a,c]` reports the reorder (not a misleading "added c").
    if order_matters {
        use std::collections::HashSet;
        let old_names: Vec<&str> = {
            let mut seen = HashSet::new();
            old.columns
                .iter()
                .map(|c| c.name.as_str())
                .filter(|n| is_clean_identifier(n) && seen.insert(*n) && new_map.contains_key(*n))
                .collect()
        };
        let new_names: Vec<&str> = {
            let mut seen = HashSet::new();
            new.columns
                .iter()
                .map(|c| c.name.as_str())
                .filter(|n| is_clean_identifier(n) && seen.insert(*n) && old_map.contains_key(*n))
                .collect()
        };
        if old_names != new_names {
            breaking.push("column order changed (order_significant)".into());
        }
    } else if old.columns.iter().map(|c| &c.name).collect::<Vec<_>>()
        != new.columns.iter().map(|c| &c.name).collect::<Vec<_>>()
    {
        // Unordered schemas: order drift is at most minor.
        minor = true;
    }

    if !breaking.is_empty() {
        Compatibility::Major { breaking }
    } else if minor {
        Compatibility::Minor
    } else {
        Compatibility::NoChange
    }
}

// ── Trust store: correlation between anchors and what produced them ──────────

/// Lifecycle of a trusted anchor. An enum (not a free-form string) so manifest
/// typos like `"Active"` or `"revoked"` fail loudly at [`TrustStore::load`]
/// instead of silently mapping to retired.
///
/// * `Active`: valid for new seals, chain tips, and historical links.
/// * `Retired`: rotated out for new seals. Rejected by single-file
///   [`TrustStore::verify_sealed`]; accepted only for non-tip historical
///   links inside [`TrustStore::verify_chain`] when a later `Active` key
///   takes over the tip (SPEC §8 rotation).
/// * `Revoked`: compromised. Rejected everywhere, including historical links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    Active,
    Retired,
    Revoked,
}

/// One entry in `trusted_keys/keys.json`: binds a `key_id` to the key file
/// that produced it, the schema ids it may sign, and its provenance.
/// This is the answer to "what produced `trusted_keys/*`": the manifest
/// says, and [`TrustStore::load`] enforces filename == manifest ==
/// derived key_id on every load. Unknown fields are rejected so mistyped or
/// unsupported policy keys (e.g. `expires_at`) fail loudly.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub key_id: String,
    pub algorithm: String,
    pub scope: Vec<String>,
    pub status: KeyStatus,
    pub origin: String,
    pub pubkey_file: String,
}

impl TrustedKey {
    pub fn is_active(&self) -> bool {
        self.status == KeyStatus::Active
    }

    /// Whether this key may sign `schema_id` (`"*"` matches any).
    pub fn covers(&self, schema_id: &str) -> bool {
        self.scope.iter().any(|s| s == "*" || s == schema_id)
    }
}

fn is_valid_key_id(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_fingerprint_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustManifest {
    pub keys: Vec<TrustedKey>,
}

/// Loaded `trusted_keys/` dir: manifest + verified pubkeys.
pub struct TrustStore {
    manifest: TrustManifest,
    keys: HashMap<String, VerifyingKey>,
}

impl TrustStore {
    /// Load and cross-check: directory entries are validated *before* any
    /// file contents are read (symlinks/subdirectories rejected before
    /// `read_to_string` dereferences them), `key_id` shape / `pubkey_file`
    /// / `origin` / `scope` validated before I/O, then derived `key_id`
    /// checked, and the on-disk file set must equal
    /// `{"keys.json"} ∪ {pubkey_files}` (orphan anchors rejected) per SPEC §8.
    pub fn load(dir: &std::path::Path) -> Result<Self, SealError> {
        // 1. Validate directory entries before reading file contents.
        // `symlink_metadata` does not follow symlinks: symlinked `keys.json`
        // or `pubkey_file`s are rejected here, before any `read_to_string`.
        let mut disk_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        let rd =
            std::fs::read_dir(dir).map_err(|e| SealError::TrustFile(format!("read_dir: {e}")))?;
        for ent in rd {
            let ent = ent.map_err(|e| SealError::TrustFile(format!("read_dir: {e}")))?;
            let md = std::fs::symlink_metadata(ent.path())
                .map_err(|e| SealError::TrustFile(format!("metadata: {e}")))?;
            if !md.is_file() {
                return Err(SealError::TrustFile(format!(
                    "unexpected non-file entry `{}` (symlinks and subdirectories rejected)",
                    ent.file_name().to_string_lossy()
                )));
            }
            disk_names.insert(ent.file_name().to_string_lossy().into_owned());
        }
        if !disk_names.contains("keys.json") {
            return Err(SealError::TrustFile("keys.json: missing".into()));
        }
        let raw = std::fs::read_to_string(dir.join("keys.json"))
            .map_err(|e| SealError::TrustFile(format!("keys.json: {e}")))?;
        let manifest: TrustManifest = serde_json::from_str(&raw)
            .map_err(|e| SealError::TrustFile(format!("keys.json: {e}")))?;
        let mut keys = HashMap::new();
        for entry in &manifest.keys {
            if !is_valid_key_id(&entry.key_id) {
                return Err(SealError::TrustFile(format!(
                    "{}: key_id must be 16 lowercase hex chars",
                    entry.key_id
                )));
            }
            let expected_file = format!("{}.pub.hex", entry.key_id);
            if entry.pubkey_file != expected_file {
                return Err(SealError::TrustFile(format!(
                    "{}: pubkey_file must be `{expected_file}`, got `{}`",
                    entry.key_id, entry.pubkey_file
                )));
            }
            if entry.algorithm != "ed25519" {
                return Err(SealError::TrustFile(format!(
                    "{}: unsupported algorithm {}",
                    entry.key_id, entry.algorithm
                )));
            }
            if entry.origin.trim().is_empty() {
                return Err(SealError::TrustFile(format!(
                    "{}: origin must be non-empty with no blank value",
                    entry.key_id
                )));
            }
            if entry.scope.is_empty() || entry.scope.iter().any(|s| !is_clean_identifier(s)) {
                return Err(SealError::TrustFile(format!(
                    "{}: scope must be a non-empty list of clean non-empty ids",
                    entry.key_id
                )));
            }
            let hex_str = std::fs::read_to_string(dir.join(&entry.pubkey_file))
                .map_err(|e| SealError::TrustFile(format!("{}: {e}", entry.pubkey_file)))?;
            let vk = verifying_key_from_hex(hex_str.trim())?;
            let derived = key_id_for(&vk);
            if derived != entry.key_id {
                return Err(SealError::KeyIdMismatch {
                    expected: entry.key_id.clone(),
                    derived,
                    file: entry.pubkey_file.clone(),
                });
            }
            if keys.insert(entry.key_id.clone(), vk).is_some() {
                return Err(SealError::TrustFile(format!(
                    "duplicate key_id {}",
                    entry.key_id
                )));
            }
        }
        // Orphan-anchor rejection: on-disk set must equal manifest set.
        // `keys.json` and every declared `pubkey_file` were already read above,
        // so only extra files remain reachable here; missing files would have
        // failed earlier with a read error.
        let mut expected: std::collections::HashSet<String> = manifest
            .keys
            .iter()
            .map(|k| k.pubkey_file.clone())
            .collect();
        expected.insert("keys.json".into());
        let mut extra: Vec<_> = disk_names.difference(&expected).collect();
        extra.sort();
        if !extra.is_empty() {
            return Err(SealError::TrustFile(format!(
                "orphan trust anchor(s) with no manifest entry: {}",
                extra
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        Ok(Self { manifest, keys })
    }

    pub fn manifest(&self) -> &TrustManifest {
        &self.manifest
    }

    /// Verify `sealed` against its `key_id` anchor: known + active +
    /// in-scope id + valid signature over canonical bytes.
    /// `Retired` and `Revoked` anchors are rejected here; historical links
    /// signed by a `Retired` key verify through [`TrustStore::verify_chain`].
    pub fn verify_sealed(&self, sealed: &SealedFile) -> Result<(), SealError> {
        let entry = self
            .manifest
            .keys
            .iter()
            .find(|k| k.key_id == sealed.seal.key_id)
            .ok_or_else(|| SealError::UnknownKey(sealed.seal.key_id.clone()))?;
        match entry.status {
            KeyStatus::Active => {}
            KeyStatus::Retired => return Err(SealError::RetiredKey(entry.key_id.clone())),
            KeyStatus::Revoked => return Err(SealError::RevokedKey(entry.key_id.clone())),
        }
        if !entry.covers(sealed.unverified_schema().id.as_str()) {
            return Err(SealError::OutOfScope {
                key_id: entry.key_id.clone(),
                schema: sealed.unverified_schema().id.clone(),
            });
        }
        sealed.verify(&self.keys[&entry.key_id])
    }

    /// Verify through the trust store and borrow the authenticated schema
    /// without consuming `sealed`. For callers that need both `&SealedFile`
    /// and `&TableSchema`.
    pub fn verify_schema<'a>(&self, sealed: &'a SealedFile) -> Result<&'a TableSchema, SealError> {
        self.verify_sealed(sealed)?;
        Ok(sealed.unverified_schema())
    }

    /// Verify through the trust store (checks anchor, `Active` status, and
    /// `scope`) and return the authenticated schema. This is the primary
    /// entry point — prefer it over raw-key [`SealedFile::verify_into_schema`].
    pub fn verify_into_schema(&self, sealed: SealedFile) -> Result<TableSchema, SealError> {
        self.verify_sealed(&sealed)?;
        Ok(sealed.into_unverified_schema())
    }

    /// Verify through the trust store, then require the pinned expected
    /// version + fingerprint. A stale (but validly signed) older bundle
    /// fails here with `PinnedMismatch`. Returns the authenticated schema so
    /// callers never touch `unverified_schema()`.
    pub fn verify_sealed_pinned<'a>(
        &'a self,
        sealed: &'a SealedFile,
        expected_version: &str,
        expected_fingerprint_hex: &str,
    ) -> Result<&'a TableSchema, SealError> {
        if !is_canonical_version(expected_version) {
            return Err(SealError::InvalidSchema(format!(
                "invalid expected_version `{expected_version}`"
            )));
        }
        if !is_fingerprint_hex(expected_fingerprint_hex) {
            return Err(SealError::InvalidSchema(format!(
                "invalid expected_fingerprint_hex `{expected_fingerprint_hex}`"
            )));
        }
        self.verify_sealed(sealed)?;
        let schema = sealed.unverified_schema();
        let actual_fp = schema.fingerprint_hex();
        if schema.version.as_str() != expected_version || actual_fp != expected_fingerprint_hex {
            return Err(SealError::PinnedMismatch {
                expected: format!("{expected_version}:{expected_fingerprint_hex}"),
                got: format!("{}:{actual_fp}", schema.version),
            });
        }
        Ok(schema)
    }

    /// Verify through the trust store, pin, and release the owned schema.
    pub fn verify_into_schema_pinned(
        &self,
        sealed: SealedFile,
        expected_version: &str,
        expected_fingerprint_hex: &str,
    ) -> Result<TableSchema, SealError> {
        self.verify_sealed_pinned(&sealed, expected_version, expected_fingerprint_hex)?;
        Ok(sealed.into_unverified_schema())
    }

    /// Verify through the trust store and compare against the code-derived
    /// `expected` spec. For code-defined schemas this pins `id`, `version`,
    /// and canonical bytes without hardcoding version strings or 64-char hex
    /// literals at the call site. Returns the authenticated schema on match.
    pub fn verify_matches(
        &self,
        sealed: SealedFile,
        expected: &TableSchema,
    ) -> Result<TableSchema, SealError> {
        self.verify_schema_matches(&sealed, expected)?;
        Ok(sealed.into_unverified_schema())
    }

    /// Borrowed counterpart to [`TrustStore::verify_matches`], mirroring
    /// `verify_schema` / `verify_into_schema`: verifies through the trust
    /// store, pins against the code-derived `expected` spec, and releases
    /// the authenticated schema by reference.
    pub fn verify_schema_matches<'a>(
        &'a self,
        sealed: &'a SealedFile,
        expected: &TableSchema,
    ) -> Result<&'a TableSchema, SealError> {
        self.verify_sealed(sealed)?;
        let schema = sealed.unverified_schema();
        if schema.canonical_bytes() != expected.canonical_bytes() {
            return Err(SealError::PinnedMismatch {
                expected: format!(
                    "{}@{}:{}",
                    expected.id,
                    expected.version,
                    expected.fingerprint_hex()
                ),
                got: format!(
                    "{}@{}:{}",
                    schema.id,
                    schema.version,
                    schema.fingerprint_hex()
                ),
            });
        }
        Ok(schema)
    }

    /// Verify a full chain through the trust store, supporting key rotation.
    /// Every link resolves to a known anchor and verifies under its own key;
    /// `scope` is enforced on every link. The tip link must be `Active`
    /// (rejected *before* Ed25519 verification); prior links may be `Active`
    /// or `Retired` (rotation); `Revoked` is rejected everywhere. Chain
    /// continuity matches [`verify_chain`]: same `id`, strictly increasing
    /// versions and timestamps, validated schemas, no `Major` step. Returns
    /// the verified tip schema.
    pub fn verify_chain<'a>(
        &'a self,
        chain: &'a [SealedFile],
    ) -> Result<&'a TableSchema, SealError> {
        verify_chain_with(chain, |sealed, is_tip| self.verify_link(sealed, is_tip))
    }

    /// Verify one chain link under its own anchor. `is_tip` selects the
    /// status policy: tips require `Active`; prior links accept `Active` or
    /// `Retired` (rotation); `Revoked` is always rejected.
    fn verify_link(&self, sealed: &SealedFile, is_tip: bool) -> Result<(), SealError> {
        let entry = self
            .manifest
            .keys
            .iter()
            .find(|k| k.key_id == sealed.seal.key_id)
            .ok_or_else(|| SealError::UnknownKey(sealed.seal.key_id.clone()))?;
        match entry.status {
            KeyStatus::Active => {}
            KeyStatus::Retired if !is_tip => {}
            KeyStatus::Retired => return Err(SealError::RetiredKey(entry.key_id.clone())),
            KeyStatus::Revoked => return Err(SealError::RevokedKey(entry.key_id.clone())),
        }
        if !entry.covers(sealed.unverified_schema().id.as_str()) {
            return Err(SealError::OutOfScope {
                key_id: entry.key_id.clone(),
                schema: sealed.unverified_schema().id.clone(),
            });
        }
        sealed.verify(&self.keys[&entry.key_id])
    }
}

// ── Backend mapping helpers (caller-owned, kept out of the lockfile) ─────────

/// Example: map a [`LogicalType`] to an Arrow type name. The real
/// `arrow_schema::DataType` conversion lives in `arrow_mapping` (optional
/// `arrow` feature) so the default build never depends on `arrow-rs`
/// (lockfile stability across upgrades).
/// Bounded by [`MAX_NESTING_DEPTH`]: tables nested deeper render as
/// `"Struct(...)"` instead of recursing, so this is safe on unvalidated
/// over-depth inputs.
pub fn arrow_type_name(t: &LogicalType) -> String {
    arrow_type_name_bounded(t, 0)
}

/// Depth-capped renderer backing [`arrow_type_name`].
fn arrow_type_name_bounded(t: &LogicalType, depth: usize) -> String {
    match t {
        LogicalType::Null => "Null".into(),
        LogicalType::Boolean => "Boolean".into(),
        LogicalType::Int8 => "Int8".into(),
        LogicalType::Int16 => "Int16".into(),
        LogicalType::Int32 => "Int32".into(),
        LogicalType::Int64 => "Int64".into(),
        LogicalType::UInt8 => "UInt8".into(),
        LogicalType::UInt16 => "UInt16".into(),
        LogicalType::UInt32 => "UInt32".into(),
        LogicalType::UInt64 => "UInt64".into(),
        LogicalType::Float16 => "Float16".into(),
        LogicalType::Float32 => "Float32".into(),
        LogicalType::Float64 => "Float64".into(),
        LogicalType::Decimal128 { precision, scale } => {
            format!("Decimal128({precision}, {scale})")
        }
        LogicalType::Decimal256 { precision, scale } => {
            format!("Decimal256({precision}, {scale})")
        }
        LogicalType::Utf8 => "Utf8".into(),
        LogicalType::LargeUtf8 => "LargeUtf8".into(),
        LogicalType::Binary => "Binary".into(),
        LogicalType::LargeBinary => "LargeBinary".into(),
        LogicalType::Date32 => "Date32".into(),
        LogicalType::Date64 => "Date64".into(),
        LogicalType::Time32Seconds => "Time32(Second)".into(),
        LogicalType::Time32Millis => "Time32(Millisecond)".into(),
        LogicalType::Time64Micros => "Time64(Microsecond)".into(),
        LogicalType::Time64Nanos => "Time64(Nanosecond)".into(),
        LogicalType::TimestampSecondsUtc => "Timestamp(Second, UTC)".into(),
        LogicalType::TimestampMillisUtc => "Timestamp(Millisecond, UTC)".into(),
        LogicalType::TimestampMicrosUtc => "Timestamp(Microsecond, UTC)".into(),
        LogicalType::TimestampNanosUtc => "Timestamp(Nanosecond, UTC)".into(),
        LogicalType::DurationSeconds => "Duration(Second)".into(),
        LogicalType::DurationMillis => "Duration(Millisecond)".into(),
        LogicalType::DurationMicros => "Duration(Microsecond)".into(),
        LogicalType::DurationNanos => "Duration(Nanosecond)".into(),
        LogicalType::IntervalYearMonth => "Interval(YearMonth)".into(),
        LogicalType::IntervalDayTime => "Interval(DayTime)".into(),
        LogicalType::IntervalMonthDayNano => "Interval(MonthDayNano)".into(),
        // Custom logicals default to string storage; callers that need a
        // narrower physical type map the name explicitly.
        LogicalType::Custom { .. } => "Utf8".into(),
        LogicalType::List { element } => {
            if depth >= MAX_NESTING_DEPTH {
                return "List(...)".into();
            }
            format!("List({})", arrow_type_name_bounded(element, depth + 1))
        }
        LogicalType::Map { value, nullable } => {
            if depth >= MAX_NESTING_DEPTH {
                return "Map(...)".into();
            }
            let inner = arrow_type_name_bounded(value, depth + 1);
            if *nullable {
                format!("Map(Utf8, {inner}?)")
            } else {
                format!("Map(Utf8, {inner})")
            }
        }
        // Capped renderer: at most MAX_NESTING_DEPTH frames even on
        // unvalidated inputs, so no stack overflow.
        LogicalType::Table { fields } => {
            if depth >= MAX_NESTING_DEPTH {
                return "Struct(...)".into();
            }
            let inner: Vec<String> = fields
                .iter()
                .map(|f| {
                    format!(
                        "{}: {}",
                        f.name,
                        arrow_type_name_bounded(&f.logical_type, depth + 1)
                    )
                })
                .collect();
            format!("Struct({})", inner.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_schema() -> TableSchema {
        TableSchema {
            id: "tenk_raw".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                ColumnSpec::new(
                    "ticker_symbol",
                    LogicalType::Utf8,
                    false,
                    "Directory ticker",
                ),
                ColumnSpec::new("cik", LogicalType::Utf8, true, "Zero-padded CIK"),
                ColumnSpec::new(
                    "accession_number",
                    LogicalType::Utf8,
                    false,
                    "Canonical accession",
                ),
                ColumnSpec::new("raw_text", LogicalType::Utf8, false, "Filing text"),
            ],
        }
    }

    #[test]
    fn custom_types_roundtrip_diff_and_validate() {
        let cik = || LogicalType::custom_with_params("cik", [("digits", "10")]);
        // Roundtrip, display, default storage mapping.
        let t = cik();
        let back: LogicalType = serde_json::from_value(serde_json::to_value(&t).unwrap()).unwrap();
        assert_eq!(back, t);
        assert_eq!(t.as_str(), "cik(digits=10)");
        assert_eq!(arrow_type_name(&t), "Utf8");
        // Bare custom string: name alone.
        assert_eq!(LogicalType::custom("accession").as_str(), "accession");
        assert_eq!(
            serde_json::to_value(LogicalType::custom("accession")).unwrap(),
            serde_json::json!({"custom": {"name": "accession"}})
        );
        // Same name+params → compatible; changed param → breaking.
        let mk = |lt: LogicalType| TableSchema {
            id: "x".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new("c", lt, true, "C.")],
        };
        assert_eq!(diff(&mk(cik()), &mk(cik())), Compatibility::NoChange);
        let changed = LogicalType::custom_with_params("cik", [("digits", "12")]);
        assert!(diff(&mk(cik()), &mk(changed)).is_breaking());
        // Bad names rejected at seal time; valid customs pass and verify.
        let sk = SigningKey::generate(&mut rand::rng());
        let mut bad = fixture_schema();
        bad.columns[0].logical_type = LogicalType::custom("Not A Type!");
        assert!(matches!(
            SealedFile::seal(bad, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z"),
            Err(SealError::BadType(_))
        ));
        let mut good = fixture_schema();
        good.columns[0].logical_type = LogicalType::custom("cusip");
        let sealed =
            SealedFile::seal(good, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z").unwrap();
        sealed.verify(&sk.verifying_key()).unwrap();
    }

    #[test]
    fn invalid_json_shapes_are_rejected() {
        // Unknown logical type variant.
        assert!(serde_json::from_str::<ColumnSpec>(
            r#"{"name":"c","logical_type":"bogus","nullable":true,"description":"x"}"#
        )
        .is_err());
        // Missing required seal field (signature).
        assert!(serde_json::from_str::<Seal>(
            r#"{"key_id":"k","sealed_at":"2026-01-01T00:00:00Z"}"#
        )
        .is_err());
        // Wrong field type.
        assert!(serde_json::from_str::<TableSchema>(
            r#"{"id":1,"version":"1","order_significant":true,"columns":[]}"#
        )
        .is_err());
        // Missing optional description is now valid (None).
        let col_no_desc: ColumnSpec =
            serde_json::from_str(r#"{"name":"c","logical_type":"utf8","nullable":true}"#)
                .expect("description is optional");
        assert_eq!(col_no_desc.description, None);
        // Explicit null also parses to None.
        let col_null: ColumnSpec = serde_json::from_str(
            r#"{"name":"c","logical_type":"utf8","nullable":true,"description":null}"#,
        )
        .expect("null description is None");
        assert_eq!(col_null.description, None);
        // Missing required fields still fail.
        assert!(
            serde_json::from_str::<ColumnSpec>(r#"{"logical_type":"utf8","nullable":true}"#)
                .is_err()
        );
        // Missing required seal field (key_id).
        assert!(serde_json::from_str::<Seal>(
            r#"{"sealed_at":"2026-01-01T00:00:00Z","signature":"eA=="}"#
        )
        .is_err());
        assert!(serde_json::from_str::<SealedFile>(
            r#"{"schema":{"id":"x","version":"1","order_significant":true,"columns":[]}}"#
        )
        .is_err());
        // Empty object must not parse as a valid TableSchema (no struct-level
        // `#[serde(default)]`): a typo like `"colums"` must fail loudly.
        assert!(serde_json::from_str::<TableSchema>(r#"{}"#).is_err());
        assert!(serde_json::from_str::<TableSchema>(
            r#"{"id":"x","version":"1","order_significant":true}"#
        )
        .is_err());
        // Wrong timestamp shape inside an otherwise valid seal.
        assert!(serde_json::from_str::<SealedFile>(
            r#"{"schema":{"id":"x","version":"1","order_significant":true,"columns":[]},
                "seal":{"key_id":"k","sealed_at":"not-a-time","signature":"eA=="}}"#
        )
        .is_ok()); // parses; verify() rejects the timestamp
    }

    #[test]
    fn optional_descriptions_omit_key_and_stay_compatible() {
        // `None` omits the key from canonical JSON (v1 bytes identical when unset).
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
        let bytes = bare.canonical_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("description").is_none());
        assert!(v["columns"][0].get("description").is_none());
        // Round-trip preserves `None`.
        let back: TableSchema = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, bare);
        // Old payloads with string descriptions parse to `Some`.
        let old: TableSchema = serde_json::from_str(
            r#"{"id":"s","version":"1","order_significant":true,"columns":[{"name":"a","logical_type":"utf8","nullable":true,"description":"A."}]}"#,
        )
        .unwrap();
        assert_eq!(old.description, None);
        assert_eq!(old.columns[0].description.as_deref(), Some("A."));
        // Seals over undocumented schemas verify.
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let sealed =
            SealedFile::seal(bare, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z").unwrap();
        sealed.verify(&sk.verifying_key()).unwrap();
        // Description-only change is Minor at top level, Major when nested.
        let mut with_desc = sealed.unverified_schema().clone();
        with_desc.description = Some("Schema docs.".into());
        assert!(matches!(
            diff(sealed.unverified_schema(), &with_desc),
            Compatibility::Minor
        ));
        let nested_old = TableSchema {
            id: "n".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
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
                "T.",
            )],
        };
        let mut nested_new = nested_old.clone();
        if let LogicalType::Table { fields } = &mut nested_new.columns[0].logical_type {
            fields[0].description = Some("F docs.".into());
        }
        assert!(matches!(
            diff(&nested_old, &nested_new),
            Compatibility::Major { .. }
        ));
        // Builder coverage: `with_description` sets, `without_description`
        // and `with_optional_description(None)` clear.
        let built = ColumnSpec::new_without_description("b", LogicalType::Boolean, false)
            .with_description("D1.");
        assert_eq!(built.description.as_deref(), Some("D1."));
        assert_eq!(built.clone().without_description().description, None);
        assert_eq!(
            built
                .clone()
                .with_optional_description(None::<&str>)
                .description,
            None
        );
        assert_eq!(
            built
                .with_optional_description(Some("D2."))
                .description
                .as_deref(),
            Some("D2.")
        );
    }

    #[test]
    fn wildcard_scope_covers_anything() {
        let k = TrustedKey {
            key_id: "k".into(),
            algorithm: "ed25519".into(),
            scope: vec!["*".into()],
            status: KeyStatus::Active,
            origin: "test".into(),
            pubkey_file: "k.pub.hex".into(),
        };
        assert!(k.is_active());
        assert!(k.covers("anything-at-all"));
    }

    #[test]
    fn table_schema_instantiates_from_sealed() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let sealed = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let via_method: TableSchema = sealed.clone().into_unverified_schema();
        assert_eq!(via_method, fixture_schema());
        // Verified borrow: no consumption.
        assert_eq!(sealed.verify_schema(&vk).unwrap(), &fixture_schema());
        // Verified path: signature checked before the schema is released.
        let via_verified: TableSchema = sealed.verify_into_schema(&vk).unwrap();
        assert_eq!(via_verified, fixture_schema());
        // Failure path releases nothing.
        let mut tampered = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        tampered.seal.signature = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        assert!(matches!(
            tampered.verify_schema(&vk),
            Err(SealError::BadSignature(_))
        ));
        let mut wrong_id = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        wrong_id.seal.key_id = "0000000000000000".into();
        assert!(matches!(
            wrong_id.verify_schema(&vk),
            Err(SealError::SealKeyIdMismatch { .. })
        ));
    }

    #[test]
    fn fingerprint_is_stable() {
        let a = fixture_schema();
        let b = fixture_schema();
        assert_eq!(a.canonical_bytes(), b.canonical_bytes());
        assert_eq!(a.fingerprint_hex(), b.fingerprint_hex());
    }

    #[test]
    fn hash_backend_matches_sha256_vectors() {
        // NIST FIPS 180-4 known answers. Any replacement SHA-256 backend
        // must reproduce these byte-for-byte; the pinned v1 fingerprint in
        // tests/arch.rs then proves end-to-end hash stability.
        assert_eq!(
            hex::encode(hash::sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(hash::sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn broad_logical_types_roundtrip() {
        let all = vec![
            LogicalType::Null,
            LogicalType::Boolean,
            LogicalType::Int8,
            LogicalType::Int16,
            LogicalType::Int32,
            LogicalType::Int64,
            LogicalType::UInt8,
            LogicalType::UInt16,
            LogicalType::UInt32,
            LogicalType::UInt64,
            LogicalType::Float16,
            LogicalType::Float32,
            LogicalType::Float64,
            LogicalType::Decimal128 {
                precision: 10,
                scale: 2,
            },
            LogicalType::Decimal256 {
                precision: 76,
                scale: 10,
            },
            LogicalType::Utf8,
            LogicalType::LargeUtf8,
            LogicalType::Binary,
            LogicalType::LargeBinary,
            LogicalType::Date32,
            LogicalType::Date64,
            LogicalType::Time32Seconds,
            LogicalType::Time32Millis,
            LogicalType::Time64Micros,
            LogicalType::Time64Nanos,
            LogicalType::TimestampSecondsUtc,
            LogicalType::TimestampMillisUtc,
            LogicalType::TimestampMicrosUtc,
            LogicalType::TimestampNanosUtc,
            LogicalType::DurationSeconds,
            LogicalType::DurationMillis,
            LogicalType::DurationMicros,
            LogicalType::DurationNanos,
            LogicalType::IntervalYearMonth,
            LogicalType::IntervalDayTime,
            LogicalType::IntervalMonthDayNano,
            LogicalType::Table {
                fields: vec![ColumnSpec::new("f", LogicalType::Utf8, true, "F.")],
            },
            LogicalType::List {
                element: Box::new(LogicalType::Utf8),
            },
            LogicalType::Map {
                nullable: false,
                value: Box::new(LogicalType::UInt64),
            },
        ];
        for t in &all {
            let json = serde_json::to_value(t).expect("serializable");
            let back: LogicalType = serde_json::from_value(json.clone()).expect("roundtrip");
            assert_eq!(&back, t);
            assert!(!t.as_str().is_empty());
            assert!(!arrow_type_name(t).is_empty());
        }
        // Every unit variant must serialize exactly as `as_str()` (SPEC §3).
        // This pins the `uint8` (not `u_int8`) wire form pre-v1-freeze.
        for t in &all {
            match t {
                LogicalType::Decimal128 { .. }
                | LogicalType::Decimal256 { .. }
                | LogicalType::Custom { .. }
                | LogicalType::Table { .. }
                | LogicalType::List { .. }
                | LogicalType::Map { .. } => continue,
                _ => {
                    assert_eq!(
                        serde_json::to_value(t).unwrap(),
                        serde_json::Value::String(t.as_str()),
                        "wire form for {t:?} must equal as_str()"
                    );
                }
            }
        }
        // `Custom` must collide-ban every built-in base name.
        for t in &all {
            let base: String = match t {
                LogicalType::Decimal128 { .. } => "decimal128".into(),
                LogicalType::Decimal256 { .. } => "decimal256".into(),
                LogicalType::Custom { .. } => continue,
                LogicalType::Table { .. } => "table".into(),
                LogicalType::List { .. } => "list".into(),
                LogicalType::Map { .. } => "map".into(),
                _ => t.as_str(),
            };
            let mut s = fixture_schema();
            s.columns[0].logical_type = LogicalType::custom(base.clone());
            assert!(
                validate_schema(&s).is_err(),
                "custom `{base}` must be rejected as colliding"
            );
        }
        assert!(is_builtin_type_name("uint8"));
        assert!(!is_builtin_type_name("u_int8"));
        assert_eq!(
            serde_json::to_value(LogicalType::UInt8).unwrap(),
            serde_json::Value::String("uint8".into())
        );
        // Parameterized forms are distinct types: decimal(10,2) != decimal(10,3).
        let a = TableSchema {
            id: "x".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "amt",
                LogicalType::Decimal128 {
                    precision: 10,
                    scale: 2,
                },
                true,
                "Amount.",
            )],
        };
        let mut b = a.clone();
        b.columns[0].logical_type = LogicalType::Decimal128 {
            precision: 10,
            scale: 3,
        };
        assert!(diff(&a, &b).is_breaking());
    }

    #[test]
    fn nested_tables_depth_bound_diagnostics_and_roundtrip() {
        // Wire form: {"table": {"fields": [...]}}; round-trips and renders.
        let nested = LogicalType::Table {
            fields: vec![
                ColumnSpec::new("street", LogicalType::Utf8, true, "Street."),
                ColumnSpec::new(
                    "zip",
                    LogicalType::custom_with_params("zip", [("digits", "5")]),
                    false,
                    "ZIP.",
                ),
            ],
        };
        let json = serde_json::to_value(&nested).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"table": {"fields": [
                {"name": "street", "logical_type": "utf8", "nullable": true, "description": "Street."},
                {"name": "zip", "logical_type": {"custom": {"name": "zip", "params": {"digits": "5"}}}, "nullable": false, "description": "ZIP."}
            ]}})
        );
        let back: LogicalType = serde_json::from_value(json).unwrap();
        assert_eq!(back, nested);
        assert_eq!(nested.as_str(), "table(street: utf8, zip: zip(digits=5))");
        assert_eq!(arrow_type_name(&nested), "Struct(street: Utf8, zip: Utf8)");
        // Unknown fields inside `table` are signed and rejected.
        assert!(serde_json::from_value::<LogicalType>(
            serde_json::json!({"table": {"fields": [], "future": 1}})
        )
        .is_err());
        assert!(serde_json::from_value::<LogicalType>(
            serde_json::json!({"table": {"unknown": []}})
        )
        .is_err());
        // `table` is a built-in name: Custom cannot collide with it.
        assert!(is_builtin_type_name("table"));
        let mut s = fixture_schema();
        s.columns[0].logical_type = LogicalType::custom("table");
        assert!(validate_schema(&s).is_err());

        // Seal / verify round-trip with nesting, including table-in-table.
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let schema = TableSchema {
            id: "x".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "addr",
                LogicalType::Table {
                    fields: vec![
                        ColumnSpec::new("city", LogicalType::Utf8, true, "City."),
                        ColumnSpec::new(
                            "geo",
                            LogicalType::Table {
                                fields: vec![ColumnSpec::new(
                                    "lat",
                                    LogicalType::Float64,
                                    true,
                                    "Lat.",
                                )],
                            },
                            true,
                            "Geo.",
                        ),
                    ],
                },
                true,
                "Address.",
            )],
        };
        let sealed = SealedFile::seal(
            schema.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(sealed.verify_schema(&vk).unwrap(), &schema);
        // Sealed pretty JSON round-trips through from_json (depth well under
        // serde_json's 128-container limit).
        let rt = SealedFile::from_json(&sealed.to_json_pretty()).unwrap();
        assert_eq!(rt.verify_schema(&vk).unwrap(), &schema);

        // Depth-1 validation failures.
        let mut empty = schema.clone();
        if let LogicalType::Table { fields } = &mut empty.columns[0].logical_type {
            fields.clear();
        }
        assert!(matches!(
            SealedFile::seal(
                empty,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::BadType(_))
        ));
        let mut dupe = schema.clone();
        if let LogicalType::Table { fields } = &mut dupe.columns[0].logical_type {
            fields.push(fields[0].clone());
        }
        assert!(matches!(
            SealedFile::seal(dupe, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z"),
            Err(SealError::InvalidSchema(_))
        ));
        // Depth-2 (addr.geo) validation failures.
        let mut empty2 = schema.clone();
        if let LogicalType::Table { fields } = &mut empty2.columns[0].logical_type {
            if let LogicalType::Table { fields: inner } = &mut fields[1].logical_type {
                inner.clear();
            }
        }
        assert!(matches!(
            SealedFile::seal(
                empty2,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::BadType(_))
        ));
        let mut dupe2 = schema.clone();
        if let LogicalType::Table { fields } = &mut dupe2.columns[0].logical_type {
            if let LogicalType::Table { fields: inner } = &mut fields[1].logical_type {
                inner.push(inner[0].clone());
            }
        }
        assert!(matches!(
            SealedFile::seal(
                dupe2,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::InvalidSchema(_))
        ));
        let mut unclean2 = schema.clone();
        if let LogicalType::Table { fields } = &mut unclean2.columns[0].logical_type {
            if let LogicalType::Table { fields: inner } = &mut fields[1].logical_type {
                inner[0].name = " lat".into();
            }
        }
        assert!(matches!(
            SealedFile::seal(
                unclean2,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::InvalidSchema(_))
        ));
        let mut bad_decimal2 = schema.clone();
        if let LogicalType::Table { fields } = &mut bad_decimal2.columns[0].logical_type {
            if let LogicalType::Table { fields: inner } = &mut fields[1].logical_type {
                inner[0].logical_type = LogicalType::Decimal128 {
                    precision: 99,
                    scale: 0,
                };
            }
        }
        assert!(matches!(
            SealedFile::seal(
                bad_decimal2,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::BadType(_))
        ));
        let mut bad_custom2 = schema.clone();
        if let LogicalType::Table { fields } = &mut bad_custom2.columns[0].logical_type {
            if let LogicalType::Table { fields: inner } = &mut fields[1].logical_type {
                inner[0].logical_type = LogicalType::custom("Bad Name!");
            }
        }
        assert!(matches!(
            SealedFile::seal(
                bad_custom2,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::BadType(_))
        ));

        // Nested diff diagnostics: exact path + cause, never `X -> X`.
        let mut changed_nullable = schema.clone();
        if let LogicalType::Table { fields } = &mut changed_nullable.columns[0].logical_type {
            fields[0].nullable = false;
        }
        match diff(&schema, &changed_nullable) {
            Compatibility::Major { breaking } => {
                assert!(
                    breaking
                        .iter()
                        .any(|m| m.contains("addr.city") && m.contains("nullable changed")),
                    "nested nullable change must name addr.city, got {breaking:?}"
                );
                assert!(
                    !breaking.iter().any(|m| {
                        m.contains("type changed")
                            && m.split("->").collect::<Vec<_>>().len() == 2
                            && {
                                let parts: Vec<&str> = m.split("type changed:").collect();
                                parts.len() == 2
                                    && parts[1].split("->").collect::<Vec<_>>()[0].trim()
                                        == parts[1].split("->").collect::<Vec<_>>()[1].trim()
                            }
                    }),
                    "must never emit identical X -> X, got {breaking:?}"
                );
            }
            other => panic!("nested nullable change must be Major, got {other:?}"),
        }
        let mut changed_desc = schema.clone();
        if let LogicalType::Table { fields } = &mut changed_desc.columns[0].logical_type {
            fields[0].description = Some("Changed.".into());
        }
        match diff(&schema, &changed_desc) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("addr.city") && m.contains("description changed")),
                "nested description change must name addr.city, got {breaking:?}"
            ),
            other => panic!("nested description change must be Major, got {other:?}"),
        }
        let mut changed_attrs = schema.clone();
        if let LogicalType::Table { fields } = &mut changed_attrs.columns[0].logical_type {
            fields[0].attrs.insert("k".into(), "v".into());
        }
        match diff(&schema, &changed_attrs) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("addr.city") && m.contains("attrs changed")),
                "nested attrs change must name addr.city, got {breaking:?}"
            ),
            other => panic!("nested attrs change must be Major, got {other:?}"),
        }
        // diff on empty / duplicate nested tables is Major.
        let mut empty_nested = schema.clone();
        if let LogicalType::Table { fields } = &mut empty_nested.columns[0].logical_type {
            fields.clear();
        }
        assert!(diff(&schema, &empty_nested).is_breaking());
        assert!(diff(&empty_nested, &schema).is_breaking());
        let mut dupe_nested = schema.clone();
        if let LogicalType::Table { fields } = &mut dupe_nested.columns[0].logical_type {
            fields.push(fields[0].clone());
        }
        assert!(diff(&schema, &dupe_nested).is_breaking());
        // seal_next rejects nested mutations (conservative Major → BreakingChange).
        let mut v2_nested = schema.clone();
        v2_nested.version = "2".into();
        if let LogicalType::Table { fields } = &mut v2_nested.columns[0].logical_type {
            fields.push(ColumnSpec::new("extra", LogicalType::Utf8, true, "Extra."));
        }
        let sealed_v1 = SealedFile::seal(
            schema.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(
            SealedFile::seal_next(
                &sealed_v1,
                v2_nested,
                &sk,
                &vk,
                SchemaMetadata::default(),
                "2026-02-01T00:00:00Z"
            ),
            Err(SealError::BreakingChange(_))
        ));

        // List columns: canonical wire form, seal round-trip, element-change
        // diff is Major with the column path.
        let list_schema = TableSchema {
            id: "l".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "tags",
                LogicalType::List {
                    element: Box::new(LogicalType::Utf8),
                },
                false,
                "Tags.",
            )],
        };
        assert_eq!(
            serde_json::to_value(&list_schema.columns[0].logical_type).unwrap(),
            serde_json::json!({"list": {"element": "utf8"}})
        );
        assert_eq!(list_schema.columns[0].logical_type.as_str(), "list(utf8)");
        let sealed_list = SealedFile::seal(
            list_schema.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(sealed_list.verify_schema(&vk).unwrap(), &list_schema);
        let mut list_changed = list_schema.clone();
        list_changed.columns[0].logical_type = LogicalType::List {
            element: Box::new(LogicalType::Int64),
        };
        match diff(&list_schema, &list_changed) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("tags") && m.contains("type changed")),
                "list element change must name tags, got {breaking:?}"
            ),
            other => panic!("list element change must be Major, got {other:?}"),
        }

        // Map columns: canonical wire form, seal round-trip, value-change
        // diff is Major with the column path; kind changes are Major too.
        let map_schema = TableSchema {
            id: "m".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                false,
                "Language minutes.",
            )],
        };
        assert_eq!(
            serde_json::to_value(&map_schema.columns[0].logical_type).unwrap(),
            serde_json::json!({"map": {"value": "uint64"}})
        );
        assert_eq!(
            map_schema.columns[0].logical_type.as_str(),
            "map(utf8, uint64)"
        );
        assert_eq!(
            arrow_type_name(&map_schema.columns[0].logical_type),
            "Map(Utf8, UInt64)"
        );
        // Unknown keys inside the map wire form are rejected.
        assert!(serde_json::from_value::<LogicalType>(
            serde_json::json!({"map": {"value": "uint64", "element": "utf8"}})
        )
        .is_err());
        let sealed_map = SealedFile::seal(
            map_schema.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(sealed_map.verify_schema(&vk).unwrap(), &map_schema);
        let mut map_changed = map_schema.clone();
        map_changed.columns[0].logical_type = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Float64),
        };
        match diff(&map_schema, &map_changed) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("languages") && m.contains("type changed")),
                "map value change must name languages, got {breaking:?}"
            ),
            other => panic!("map value change must be Major, got {other:?}"),
        }
        let mut map_to_list = map_schema.clone();
        map_to_list.columns[0].logical_type = LogicalType::List {
            element: Box::new(LogicalType::UInt64),
        };
        assert!(
            matches!(diff(&map_schema, &map_to_list), Compatibility::Major { .. }),
            "map -> list kind change must be Major"
        );
        // Optional values: `nullable: true` is the only wire addition
        // (omitted when required, above); the required form parses
        // back with the default.
        let optional_map = LogicalType::Map {
            value: Box::new(LogicalType::UInt64),
            nullable: true,
        };
        assert_eq!(
            serde_json::to_value(&optional_map).unwrap(),
            serde_json::json!({"map": {"value": "uint64", "nullable": true}})
        );
        assert_eq!(
            serde_json::from_value::<LogicalType>(serde_json::json!({"map": {"value": "uint64"}}))
                .unwrap(),
            LogicalType::Map {
                value: Box::new(LogicalType::UInt64),
                nullable: false,
            }
        );
        assert_eq!(optional_map.as_str(), "map(utf8, uint64?)");
        assert_eq!(arrow_type_name(&optional_map), "Map(Utf8, UInt64?)");
        let mut optional_schema = map_schema.clone();
        optional_schema.columns[0].logical_type = optional_map;
        let sealed_optional = SealedFile::seal(
            optional_schema.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(
            sealed_optional.verify_schema(&vk).unwrap(),
            &optional_schema
        );
        // required -> optional is a Major nested change, named exactly.
        match diff(&map_schema, &optional_schema) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("languages") && m.contains("map value nullable changed")),
                "map value nullable change must be Major at languages, got {breaking:?}"
            ),
            other => panic!("map value nullable change must be Major, got {other:?}"),
        }
        // A map value change nested inside a table reports the nested path.
        let nested_map = |value: LogicalType| LogicalType::Table {
            fields: vec![ColumnSpec::new(
                "counts",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(value),
                },
                false,
                "Counts.",
            )],
        };
        let mut nested_old = map_schema.clone();
        nested_old.columns[0].logical_type = nested_map(LogicalType::UInt64);
        let mut nested_new = nested_old.clone();
        nested_new.version = "2".into();
        nested_new.columns[0].logical_type = nested_map(LogicalType::UInt32);
        match diff(&nested_old, &nested_new) {
            Compatibility::Major { breaking } => assert!(
                breaking.iter().any(|m| m.contains("languages.counts")),
                "nested map value change must name the nested path, got {breaking:?}"
            ),
            other => panic!("nested map value change must be Major, got {other:?}"),
        }

        // Determinism: multiple invalid nested tables report in forward order.
        let mk_bad_pair = || {
            let mk = |name: &str, inner: &str| {
                ColumnSpec::new(
                    name,
                    LogicalType::Table {
                        fields: vec![
                            ColumnSpec::new("a", LogicalType::Utf8, true, "A."),
                            ColumnSpec::new("a", LogicalType::Utf8, true, "A2."),
                            ColumnSpec::new(inner, LogicalType::Utf8, true, "I."),
                        ],
                    },
                    true,
                    "T.",
                )
            };
            let bad = TableSchema {
                id: "x".into(),
                version: "1".into(),
                description: None,
                order_significant: true,
                columns: vec![mk("aaa", "i1"), mk("zzz", "i2")],
            };
            let clean = TableSchema {
                id: "x".into(),
                version: "1".into(),
                description: None,
                order_significant: true,
                columns: vec![
                    ColumnSpec::new(
                        "aaa",
                        LogicalType::Table {
                            fields: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "A.")],
                        },
                        true,
                        "T.",
                    ),
                    ColumnSpec::new(
                        "zzz",
                        LogicalType::Table {
                            fields: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "A.")],
                        },
                        true,
                        "T.",
                    ),
                ],
            };
            (clean, bad)
        };
        let (clean_pair, bad_pair) = mk_bad_pair();
        match diff(&clean_pair, &bad_pair) {
            Compatibility::Major { breaking } => {
                let aaa = breaking
                    .iter()
                    .position(|m| m.contains("`aaa`"))
                    .expect("aaa reason");
                let zzz = breaking
                    .iter()
                    .position(|m| m.contains("`zzz`"))
                    .expect("zzz reason");
                assert!(
                    aaa < zzz,
                    "nested reasons must be forward order: {breaking:?}"
                );
            }
            other => panic!("expected Major, got {other:?}"),
        }

        // Depth bound: MAX seals + JSON round-trips + verifies; MAX+1 rejected.
        // `leaf` is the innermost scalar: `Utf8` (68 containers) and
        // `Custom` with `params` (the documented worst case, 4 + 4*16 + 3 = 71
        // containers) both stay under serde_json's 128-container limit.
        fn deep_schema(depth: usize, leaf: LogicalType) -> TableSchema {
            let mut inner = leaf;
            for i in (0..depth).rev() {
                inner = LogicalType::Table {
                    fields: vec![ColumnSpec::new(format!("lvl{i}"), inner, true, "Deep.")],
                };
            }
            TableSchema {
                id: "deep".into(),
                version: "1".into(),
                description: None,
                order_significant: true,
                columns: vec![ColumnSpec::new("root", inner, true, "Root.")],
            }
        }
        let at_max = deep_schema(
            MAX_NESTING_DEPTH,
            LogicalType::custom_with_params("cik", [("digits", "10")]),
        );
        // Renderer bounds: at MAX depth the leaf still renders in full;
        // at MAX+1 the excess levels truncate instead of recursing.
        assert!(
            at_max.columns[0]
                .logical_type
                .as_str()
                .contains("cik(digits=10)"),
            "MAX-depth as_str must render the leaf"
        );
        assert!(
            !at_max.columns[0]
                .logical_type
                .as_str()
                .contains("table(...)"),
            "MAX-depth as_str must not truncate"
        );
        assert!(
            !arrow_type_name(&at_max.columns[0].logical_type).contains("Struct(...)"),
            "MAX-depth arrow_type_name must not truncate"
        );
        assert!(
            arrow_type_name(&at_max.columns[0].logical_type).contains("Utf8"),
            "MAX-depth arrow_type_name must render the leaf"
        );
        let over_max = deep_schema(MAX_NESTING_DEPTH + 1, LogicalType::Utf8);
        assert!(
            over_max.columns[0]
                .logical_type
                .as_str()
                .contains("table(...)"),
            "over-depth as_str must truncate, got {}",
            over_max.columns[0].logical_type.as_str()
        );
        assert!(
            !over_max.columns[0].logical_type.as_str().contains("lvl16"),
            "over-depth as_str must not render past the cap"
        );
        assert!(
            arrow_type_name(&over_max.columns[0].logical_type).contains("Struct(...)"),
            "over-depth arrow_type_name must truncate"
        );
        assert!(
            !arrow_type_name(&over_max.columns[0].logical_type).contains("lvl16"),
            "over-depth arrow_type_name must not render past the cap"
        );
        let sealed_max = SealedFile::seal(
            at_max.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .expect("MAX depth must seal");
        let rt_max = SealedFile::from_json(&sealed_max.to_json_pretty())
            .expect("MAX depth lockfile must parse (4 + 4*16 + 3 = 71 < 128)");
        assert_eq!(rt_max.verify_schema(&vk).unwrap(), &at_max);
        assert_eq!(diff(&at_max, &at_max), Compatibility::NoChange);
        assert!(
            matches!(
                SealedFile::seal(
                    over_max.clone(),
                    &sk,
                    SchemaMetadata::default(),
                    "2026-01-01T00:00:00Z"
                ),
                Err(SealError::BadType(_))
            ),
            "MAX+1 must be rejected by seal()"
        );
        assert!(
            diff(&at_max, &over_max).is_breaking(),
            "MAX+1 must be Major in diff()"
        );
        match diff(&over_max, &over_max) {
            Compatibility::Major { breaking } => {
                assert_eq!(
                    breaking.len(),
                    2,
                    "exactly one depth violation per side, no duplicates from diff_nested_fields: {breaking:?}"
                );
                assert!(
                    breaking.iter().any(|m| m.contains("in old schema")),
                    "missing old-side depth violation: {breaking:?}"
                );
                assert!(
                    breaking.iter().any(|m| m.contains("in new schema")),
                    "missing new-side depth violation: {breaking:?}"
                );
            }
            other => panic!("over-depth self-diff must be Major, got {other:?}"),
        }

        // Nested value diagnostics: exact path + cause for removal, addition,
        // type change, and reorder.
        let mut removed = schema.clone();
        if let LogicalType::Table { fields } = &mut removed.columns[0].logical_type {
            fields.remove(0);
        }
        match diff(&schema, &removed) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("addr.city") && m.contains("removed")),
                "nested removal must name addr.city, got {breaking:?}"
            ),
            other => panic!("nested removal must be Major, got {other:?}"),
        }
        let mut added_nested = schema.clone();
        if let LogicalType::Table { fields } = &mut added_nested.columns[0].logical_type {
            fields.push(ColumnSpec::new("extra", LogicalType::Utf8, true, "Extra."));
        }
        match diff(&schema, &added_nested) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("addr.extra") && m.contains("added")),
                "nested addition must name addr.extra, got {breaking:?}"
            ),
            other => panic!("nested addition must be Major, got {other:?}"),
        }
        let mut retyped = schema.clone();
        if let LogicalType::Table { fields } = &mut retyped.columns[0].logical_type {
            if let LogicalType::Table { fields: inner } = &mut fields[1].logical_type {
                inner[0].logical_type = LogicalType::Int64;
            }
        }
        match diff(&schema, &retyped) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("addr.geo.lat") && m.contains("float64 -> int64")),
                "nested type change must name addr.geo.lat with float64 -> int64, got {breaking:?}"
            ),
            other => panic!("nested type change must be Major, got {other:?}"),
        }
        let mut reordered = schema.clone();
        if let LogicalType::Table { fields } = &mut reordered.columns[0].logical_type {
            fields.swap(0, 1);
        }
        match diff(&schema, &reordered) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("`addr`") && m.contains("field order changed")),
                "nested reorder must name `addr`, got {breaking:?}"
            ),
            other => panic!("nested reorder must be Major, got {other:?}"),
        }
    }

    #[test]
    fn seal_and_verify_roundtrip() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let sealed = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-03-04T05:06:07Z",
        )
        .unwrap();
        assert!(sealed.verify(&vk).is_ok());
        // Tamper: flip nullable on one column.
        let mut tampered = sealed.clone();
        tampered.schema.columns[0].nullable = true;
        assert!(tampered.verify(&vk).is_err());
    }

    #[test]
    fn version_is_bound_to_fingerprint_and_seal() {
        // Same columns, different version → different fingerprint, and the
        // old seal does not verify the re-versioned content.
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let mut other = fixture_schema();
        other.version = "2".into();
        assert_ne!(other.fingerprint_hex(), fixture_schema().fingerprint_hex());
        let sealed_v2 = SealedFile::seal(
            other,
            &sk,
            SchemaMetadata::default(),
            "2026-03-04T05:06:07Z",
        )
        .unwrap();
        sealed_v2.verify(&vk).unwrap();
        // Cross-version mixup: v2 seal over v1 content fails the signature.
        let mut mixed = sealed_v2.clone();
        mixed.schema.version = "1".into();
        assert!(mixed.verify(&vk).is_err());
    }

    #[test]
    fn timestamp_is_bound_to_seal_but_not_fingerprint() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let a = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        // Same content, different timestamp → different signature, still verifies.
        let b = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        assert_ne!(a.seal.signature, b.seal.signature);
        assert_eq!(a.schema.fingerprint_hex(), b.schema.fingerprint_hex());
        a.verify(&vk).unwrap();
        b.verify(&vk).unwrap();
        // Backdating / stripping the timestamp invalidates the seal.
        let mut tampered = a.clone();
        tampered.seal.sealed_at = "2026-06-01T00:00:00Z".into();
        assert!(tampered.verify(&vk).is_err());
        // Malformed timestamps are rejected at creation and at verify.
        assert!(SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "yesterday"
        )
        .is_err());
        let mut bad = a.clone();
        bad.seal.sealed_at = String::new();
        assert!(bad.verify(&vk).is_err());
    }

    #[test]
    fn diff_detects_major_and_minor() {
        let old = fixture_schema();
        // Description-only → minor.
        let mut minor = old.clone();
        minor.columns[0].description = Some("Dir ticker (sanitized)".into());
        assert_eq!(diff(&old, &minor), Compatibility::Minor);
        // Added nullable at end → minor.
        let mut added = old.clone();
        added.columns.push(ColumnSpec::new(
            "filed_date",
            LogicalType::Date32,
            true,
            "Filing date",
        ));
        assert_eq!(diff(&old, &added), Compatibility::Minor);
        // Removed → major.
        let mut removed = old.clone();
        removed.columns.pop();
        assert!(diff(&old, &removed).is_breaking());
        // Tightened nullability → major.
        let mut tight = old.clone();
        tight.columns[1].nullable = false;
        assert!(diff(&old, &tight).is_breaking());
        // Reorder with order_significant → major.
        let mut reordered = old.clone();
        reordered.columns.swap(0, 1);
        assert!(diff(&old, &reordered).is_breaking());
    }

    #[test]
    fn metadata_does_not_affect_fingerprint() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        // Metadata rides alongside the seal but is unsigned: changing it
        // must not change the fingerprint and must not break verification.
        // (Chain continuity is verified by diffing schemas, never by
        // trusting `metadata.supersedes`; see tests/chain.rs.)
        let meta = SchemaMetadata {
            note: Some("anything".into()),
            ..Default::default()
        };
        let sealed = SealedFile::seal(fixture_schema(), &sk, meta, "2026-01-01T00:00:00Z").unwrap();
        let fp = fixture_schema().fingerprint_hex();
        assert_eq!(sealed.schema.fingerprint_hex(), fp);
        sealed.verify(&vk).unwrap();
        let mut mutated = sealed.clone();
        mutated.metadata.note = Some("rewritten on disk".into());
        mutated.metadata.supersedes = Some("forged".into());
        assert_eq!(mutated.schema.fingerprint_hex(), fp);
        // Unsigned metadata edits do not break the signature.
        mutated.verify(&vk).unwrap();
    }

    #[test]
    fn backward_compat_gate_blocks_major() {
        let old = fixture_schema();
        let mut minor = old.clone();
        minor.columns.push(ColumnSpec::new(
            "filed_date",
            LogicalType::Date32,
            true,
            "Filing date",
        ));
        assert!(require_backward_compatible(&old, &minor).is_ok());
        let mut major = old.clone();
        major.columns.pop();
        assert!(require_backward_compatible(&old, &major).is_err());
    }

    #[test]
    fn seal_next_enforces_always_backward_compatible() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let old = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        // Minor evolution (appended nullable) → sealed.
        let mut minor = old.schema.clone();
        minor.version = "2".into();
        minor.columns.push(ColumnSpec::new(
            "filed_date",
            LogicalType::Date32,
            true,
            "Filing date",
        ));
        assert!(SealedFile::seal_next(
            &old,
            minor,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-02-01T00:00:00Z"
        )
        .is_ok());
        // Major evolution (remove) → rejected, never sealed.
        let mut major = old.schema.clone();
        major.version = "2".into();
        major.columns.pop();
        let err = SealedFile::seal_next(
            &old,
            major,
            &sk,
            &vk,
            SchemaMetadata::default(),
            "2026-02-01T00:00:00Z",
        )
        .expect_err("removal must be rejected");
        assert!(matches!(err, SealError::BreakingChange(_)));
    }

    #[test]
    fn old_lockfile_reads_with_new_code() {
        // Unsigned boundary stays open: unknown `metadata` and top-level
        // fields are ignored so v1 seals verify forever. Signed structs
        // (`schema`, `columns[*]`, `seal`) deny unknown fields (SPEC §1):
        // smuggled keys inside the envelope fail parsing.
        let ok = serde_json::json!({
            "metadata": {"future_note": "ignored"},
            "schema": {
                "id": "tenk_raw",
                "version": "1",
                "order_significant": true,
                "columns": [
                    {"name": "a", "logical_type": "utf8", "nullable": false,
                     "description": "x"}
                ]
            },
            "seal": {"key_id": "k",
                     "sealed_at": "2026-01-01T00:00:00Z", "signature": "eA=="},
            "future_top_level": 1
        });
        let s: SealedFile = serde_json::from_value(ok).expect("unsigned extension fields ignored");
        assert_eq!(s.unverified_schema().id, "tenk_raw");
        // Unknown fields inside signed structs are rejected.
        for bad in [
            serde_json::json!({
                "metadata": {},
                "schema": {
                    "id": "x", "version": "1", "order_significant": true,
                    "columns": [
                        {"name": "a", "logical_type": "utf8", "nullable": false,
                         "description": "x", "future_opt": "smuggled"}
                    ]
                },
                "seal": {"key_id": "k",
                         "sealed_at": "2026-01-01T00:00:00Z", "signature": "eA=="}
            }),
            serde_json::json!({
                "metadata": {},
                "schema": {
                    "id": "x", "version": "1", "order_significant": true,
                    "columns": [],
                    "future_schema_field": "smuggled"
                },
                "seal": {"key_id": "k",
                         "sealed_at": "2026-01-01T00:00:00Z", "signature": "eA=="}
            }),
            serde_json::json!({
                "metadata": {},
                "schema": {"id": "x", "version": "1", "order_significant": true, "columns": []},
                "seal": {"key_id": "k", "sealed_at": "2026-01-01T00:00:00Z",
                         "signature": "eA==", "future_seal_field": "smuggled"}
            }),
        ] {
            assert!(
                serde_json::from_value::<SealedFile>(bad).is_err(),
                "unknown signed field must be rejected"
            );
        }
    }

    #[test]
    fn small_helpers_covered() {
        let c =
            ColumnSpec::new("a", LogicalType::Utf8, false, "A.").with_attr("csv.header", "true");
        assert_eq!(c.attrs.get("csv.header").map(String::as_str), Some("true"));
        let s = TableSchema {
            id: "x".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![c],
        };
        assert_eq!(s.index_of("a"), Some(0));
        assert_eq!(s.index_of("missing"), None);
    }

    #[test]
    fn seal_file_json_roundtrip_with_and_without_metadata() {
        let sk = SigningKey::generate(&mut rand::rng());
        let meta = SchemaMetadata {
            supersedes: Some("0".into()),
            note: Some("n".into()),
            created_by: Some("t".into()),
            replaces_key_id: Some("0000000000000000".into()),
        };
        let sealed = SealedFile::seal(fixture_schema(), &sk, meta, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            SealedFile::from_json(&sealed.to_json_pretty()).unwrap(),
            sealed
        );
        // `replaces_key_id` alone is not skipped by `is_empty()` and round-trips.
        let only_replaces = SchemaMetadata {
            replaces_key_id: Some("ffffffffffffffff".into()),
            ..Default::default()
        };
        let sealed_only =
            SealedFile::seal(fixture_schema(), &sk, only_replaces, "2026-01-01T00:00:00Z").unwrap();
        let pretty_only = sealed_only.to_json_pretty();
        assert!(pretty_only.contains("replaces_key_id"));
        assert_eq!(SealedFile::from_json(&pretty_only).unwrap(), sealed_only);
        // Empty metadata is skipped on write.
        let plain = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let pretty = plain.to_json_pretty();
        assert!(!pretty.contains("supersedes"));
        assert!(!pretty.contains("replaces_key_id"));
        assert_eq!(SealedFile::from_json(&pretty).unwrap(), plain);
        assert!(SealedFile::from_json("{oops").is_err());
    }

    #[test]
    fn verify_rejects_malformed_seals() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let base = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        // Invalid base64.
        let mut bad = base.clone();
        bad.seal.signature = "!!!not-base64!!!".into();
        assert!(matches!(bad.verify(&vk), Err(SealError::BadSignature(_))));
        // Valid base64, wrong length.
        let mut short = base.clone();
        short.seal.signature = B64.encode([0u8; 32]);
        assert!(matches!(short.verify(&vk), Err(SealError::BadSignature(_))));
        // Malformed timestamp.
        let mut bad_ts = base.clone();
        bad_ts.seal.sealed_at = "yesterday".into();
        assert!(matches!(
            bad_ts.verify(&vk),
            Err(SealError::BadTimestamp(_))
        ));
    }

    #[test]
    fn seal_next_rejects_tampered_old_seal() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let mut bad = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        bad.schema.columns[0].nullable = true;
        let mut next = fixture_schema();
        next.version = "2".into();
        assert!(matches!(
            SealedFile::seal_next(
                &bad,
                next,
                &sk,
                &vk,
                SchemaMetadata::default(),
                "2026-02-01T00:00:00Z"
            ),
            Err(SealError::BadSignature(_))
        ));
    }

    #[test]
    fn verifying_key_from_hex_rejects_garbage() {
        assert!(matches!(
            verifying_key_from_hex("zz"),
            Err(SealError::BadKey(_))
        ));
        assert!(matches!(
            verifying_key_from_hex("abcd"),
            Err(SealError::BadKey(_))
        ));
        // Valid hex + length, but not a curve point (decompress fails).
        assert!(matches!(
            verifying_key_from_hex(&"02".repeat(32)),
            Err(SealError::BadKey(_))
        ));
        // Small-order identity point parses as bytes but must be rejected.
        assert!(matches!(
            verifying_key_from_hex(&format!("01{}", "00".repeat(31))),
            Err(SealError::BadKey(_))
        ));
    }

    #[test]
    fn trust_manifest_rejects_unknown_fields() {
        // `keys.json` with an unknown policy key must fail loudly instead of
        // silently dropping `expires_at`.
        let raw = serde_json::json!({ "keys": [], "expires_at": "2027-01-01T00:00:00Z" });
        assert!(serde_json::from_value::<TrustManifest>(raw).is_err());
        let raw = serde_json::json!({ "keys": [{
            "key_id": "fe812c12f3ab4ce6",
            "algorithm": "ed25519",
            "scope": ["x"],
            "status": "active",
            "origin": "test",
            "pubkey_file": "fe812c12f3ab4ce6.pub.hex",
            "expires_at": "2027-01-01T00:00:00Z"
        }] });
        assert!(serde_json::from_value::<TrustManifest>(raw).is_err());
    }

    #[test]
    fn compatibility_helpers_covered() {
        assert!(Compatibility::NoChange.is_backward_compatible());
        assert!(Compatibility::Minor.is_backward_compatible());
        assert!(!Compatibility::Major { breaking: vec![] }.is_backward_compatible());
    }

    #[test]
    fn diff_covers_id_relax_adds_and_unordered() {
        let old = fixture_schema();
        // id change → major (direct diff; seal_next rejects it earlier).
        let mut renamed = old.clone();
        renamed.id = "other".into();
        assert!(diff(&old, &renamed).is_breaking());
        // Relax nullable false→true → minor.
        let mut relaxed = old.clone();
        relaxed.columns[0].nullable = true;
        assert_eq!(diff(&old, &relaxed), Compatibility::Minor);
        // Two appended nullable columns (second-condition append) → minor.
        let mut two = old.clone();
        two.columns
            .push(ColumnSpec::new("n1", LogicalType::Utf8, true, "N1."));
        two.columns
            .push(ColumnSpec::new("n2", LogicalType::Utf8, true, "N2."));
        assert_eq!(diff(&old, &two), Compatibility::Minor);
        // Mid-insert nullable with order significant → major.
        let mut mid = old.clone();
        mid.columns
            .insert(1, ColumnSpec::new("n", LogicalType::Utf8, true, "N."));
        assert!(diff(&old, &mid).is_breaking());
        // Non-nullable append → major.
        let mut req = old.clone();
        req.columns
            .push(ColumnSpec::new("n", LogicalType::Utf8, false, "N."));
        assert!(diff(&old, &req).is_breaking());
        // Unordered: same set, different order → minor; identical → NoChange.
        let unordered = |columns: Vec<ColumnSpec>| TableSchema {
            id: "u".into(),
            version: "1".into(),
            description: None,
            order_significant: false,
            columns,
        };
        let a = unordered(vec![
            ColumnSpec::new("x", LogicalType::Utf8, false, "X."),
            ColumnSpec::new("y", LogicalType::Utf8, false, "Y."),
        ]);
        let mut swapped = a.columns.clone();
        swapped.swap(0, 1);
        assert_eq!(diff(&a, &unordered(swapped)), Compatibility::Minor);
        assert_eq!(diff(&a, &a.clone()), Compatibility::NoChange);
    }

    #[test]
    fn diff_rejects_duplicates_and_empty_names() {
        let sk = SigningKey::generate(&mut rand::rng());
        // seal() rejects duplicates, empty names, empty id/version.
        let mut dup = fixture_schema();
        dup.columns.push(dup.columns[0].clone());
        assert!(matches!(
            SealedFile::seal(dup, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z"),
            Err(SealError::InvalidSchema(_))
        ));
        let mut empty_col = fixture_schema();
        empty_col.columns[0].name.clear();
        assert!(matches!(
            SealedFile::seal(
                empty_col,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::InvalidSchema(_))
        ));
        let mut empty_id = fixture_schema();
        empty_id.id.clear();
        assert!(matches!(
            SealedFile::seal(
                empty_id,
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z"
            ),
            Err(SealError::InvalidSchema(_))
        ));
        // diff() flags them as breaking (never silently NoChange).
        // old=[a:Utf8], new=[a:Int64, a:Utf8] must not collapse to NoChange.
        let old = TableSchema {
            id: "x".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "A.")],
        };
        let new = TableSchema {
            id: "x".into(),
            version: "2".into(),
            description: None,
            order_significant: true,
            columns: vec![
                ColumnSpec::new("a", LogicalType::Int64, true, "A."),
                ColumnSpec::new("a", LogicalType::Utf8, true, "A."),
            ],
        };
        assert!(diff(&old, &new).is_breaking());
        // Duplicate in old alone is breaking too.
        let mut dup_old = old.clone();
        dup_old
            .columns
            .push(ColumnSpec::new("a", LogicalType::Utf8, true, "A2."));
        assert!(diff(&dup_old, &old).is_breaking());
    }

    #[test]
    fn diff_order_significant_flip_is_major() {
        let mut old = fixture_schema();
        old.order_significant = true;
        // Same columns, flag flip true->false must not be NoChange.
        let mut flipped = old.clone();
        flipped.order_significant = false;
        assert!(diff(&old, &flipped).is_breaking());
        // Single-step ordinal shift with flag flip is major:
        // old=[a,b] ordered -> new=[c(nullable),a,b] unordered shifts ordinals.
        let old2 = TableSchema {
            id: "x".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                ColumnSpec::new("a", LogicalType::Utf8, false, "A."),
                ColumnSpec::new("b", LogicalType::Utf8, false, "B."),
            ],
        };
        let new2 = TableSchema {
            id: "x".into(),
            version: "2".into(),
            description: None,
            order_significant: false,
            columns: vec![
                ColumnSpec::new("c", LogicalType::Utf8, true, "C."),
                ColumnSpec::new("a", LogicalType::Utf8, false, "A."),
                ColumnSpec::new("b", LogicalType::Utf8, false, "B."),
            ],
        };
        assert!(diff(&old2, &new2).is_breaking());
    }

    #[test]
    fn diff_unordered_reorder_plus_append_is_minor() {
        let mk = |cols: Vec<ColumnSpec>| TableSchema {
            id: "u".into(),
            version: "1".into(),
            description: None,
            order_significant: false,
            columns: cols,
        };
        let old = mk(vec![
            ColumnSpec::new("a", LogicalType::Utf8, false, "A."),
            ColumnSpec::new("b", LogicalType::Utf8, false, "B."),
        ]);
        // Reorder + nullable append on unordered schemas is minor.
        let new = mk(vec![
            ColumnSpec::new("b", LogicalType::Utf8, false, "B."),
            ColumnSpec::new("a", LogicalType::Utf8, false, "A."),
            ColumnSpec::new("c", LogicalType::Utf8, true, "C."),
        ]);
        assert_eq!(diff(&old, &new), Compatibility::Minor);
        // Ordered: reorder + append reports the reorder (not a misleading add).
        let mut old_o = old.clone();
        old_o.order_significant = true;
        let mut new_o = new.clone();
        new_o.order_significant = true;
        match diff(&old_o, &new_o) {
            Compatibility::Major { breaking } => {
                assert!(breaking.iter().any(|r| r.contains("order changed")));
            }
            other => panic!("expected Major, got {other:?}"),
        }
    }

    #[test]
    fn diff_breaking_reasons_are_deterministic() {
        let old = fixture_schema();
        let mut new = old.clone();
        new.columns[0].logical_type = LogicalType::Int64;
        new.columns[1].nullable = false;
        new.columns.pop();
        for _ in 0..25 {
            match diff(&old, &new) {
                Compatibility::Major { breaking } => {
                    assert_eq!(
                        breaking,
                        vec![
                            "column `ticker_symbol` type changed: utf8 -> int64".to_string(),
                            "column `cik` tightened nullable true->false".to_string(),
                            "removed column `raw_text`".to_string(),
                        ]
                    );
                }
                other => panic!("expected Major, got {other:?}"),
            }
        }
    }

    #[test]
    fn seal_rejects_bad_decimal_and_colliding_custom() {
        let sk = SigningKey::generate(&mut rand::rng());
        let mk = |lt: LogicalType| {
            let mut s = fixture_schema();
            s.columns[0].logical_type = lt;
            s
        };
        for bad in [
            LogicalType::Decimal128 {
                precision: 0,
                scale: 0,
            },
            LogicalType::Decimal128 {
                precision: 39,
                scale: 0,
            },
            LogicalType::Decimal128 {
                precision: 10,
                scale: 11,
            },
            LogicalType::Decimal128 {
                precision: 10,
                scale: -39,
            },
            LogicalType::Decimal256 {
                precision: 0,
                scale: 0,
            },
            LogicalType::Decimal256 {
                precision: 77,
                scale: 0,
            },
            LogicalType::Decimal256 {
                precision: 10,
                scale: 11,
            },
            LogicalType::Decimal256 {
                precision: 10,
                scale: -77,
            },
            LogicalType::custom("utf8"),
            LogicalType::custom("int64"),
            LogicalType::custom("decimal128"),
            LogicalType::custom("decimal256"),
            LogicalType::custom("custom"),
        ] {
            assert!(
                matches!(
                    SealedFile::seal(
                        mk(bad),
                        &sk,
                        SchemaMetadata::default(),
                        "2026-01-01T00:00:00Z"
                    ),
                    Err(SealError::BadType(_)) | Err(SealError::InvalidSchema(_))
                ),
                "bad type must be rejected at seal time"
            );
        }
        // Valid decimals still seal, including Arrow negative scales
        // (e.g. Decimal128(3,-6) is a power-of-10 multiplier, not bounded by
        // -precision).
        for good in [
            LogicalType::Decimal128 {
                precision: 10,
                scale: 2,
            },
            LogicalType::Decimal128 {
                precision: 10,
                scale: -5,
            },
            LogicalType::Decimal128 {
                precision: 3,
                scale: -6,
            },
            LogicalType::Decimal256 {
                precision: 76,
                scale: -10,
            },
            LogicalType::Decimal256 {
                precision: 76,
                scale: -76,
            },
        ] {
            SealedFile::seal(
                mk(good),
                &sk,
                SchemaMetadata::default(),
                "2026-01-01T00:00:00Z",
            )
            .unwrap();
        }
    }

    #[test]
    fn list_table_sibling_error_paths_stay_accurate() {
        // `List`/`Map` add nesting without adding a path segment: a defect
        // in the second sibling must report `col.g`, never `col.f.g`.
        let mut s = fixture_schema();
        s.columns[0].name = "col".into();
        s.columns[0].logical_type = LogicalType::List {
            element: Box::new(LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("f", LogicalType::Utf8, false, "F."),
                    ColumnSpec::new("g", LogicalType::custom("Bad Name!"), false, "G."),
                ],
            }),
        };
        let err = validate_schema(&s).expect_err("bad custom must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("col.g") && !msg.contains("col.f.g"),
            "sibling path corrupted: {msg}"
        );
        // Same through a `Map` layer: values carry no path segment.
        let mut s = fixture_schema();
        s.columns[0].name = "col".into();
        s.columns[0].logical_type = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Table {
                fields: vec![
                    ColumnSpec::new("f", LogicalType::Utf8, false, "F."),
                    ColumnSpec::new("g", LogicalType::custom("Bad Name!"), false, "G."),
                ],
            }),
        };
        let err = validate_schema(&s).expect_err("bad custom must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("col.g") && !msg.contains("col.f.g"),
            "map sibling path corrupted: {msg}"
        );
    }

    #[test]
    fn diff_reports_leaf_change_inside_max_depth_list() {
        // `List^16(Utf8)` seals at depth 16; the leaf lives at recursion
        // depth 17. The container-only guard must not swallow the leaf
        // type change.
        fn list_n(n: usize, leaf: LogicalType) -> LogicalType {
            let mut lt = leaf;
            for _ in 0..n {
                lt = LogicalType::List {
                    element: Box::new(lt),
                };
            }
            lt
        }
        fn table_n(n: usize, leaf: LogicalType) -> LogicalType {
            let mut lt = leaf;
            for _ in 0..n {
                lt = LogicalType::Table {
                    fields: vec![ColumnSpec::new("n", lt.clone(), false, "N.")],
                };
            }
            lt
        }
        let mut old = fixture_schema();
        old.columns.truncate(1);
        old.columns[0].name = "c".into();
        old.columns[0].logical_type = list_n(MAX_NESTING_DEPTH, LogicalType::Utf8);
        validate_schema(&old).expect("List^16 must seal");
        let mut new = old.clone();
        new.version = "2".into();
        new.columns[0].logical_type = list_n(MAX_NESTING_DEPTH, LogicalType::Int64);
        assert!(
            matches!(diff(&old, &new), Compatibility::Major { .. }),
            "List^16 leaf change must be Major"
        );
        // Table^15(List(Utf8)): 15 tables + 1 list = 16 levels, leaf at 17.
        let mut old_t = fixture_schema();
        old_t.columns.truncate(1);
        old_t.columns[0].name = "c".into();
        old_t.columns[0].logical_type =
            table_n(MAX_NESTING_DEPTH - 1, list_n(1, LogicalType::Utf8));
        validate_schema(&old_t).expect("Table^15(List) must seal");
        let mut new_t = old_t.clone();
        new_t.version = "2".into();
        new_t.columns[0].logical_type =
            table_n(MAX_NESTING_DEPTH - 1, list_n(1, LogicalType::Int64));
        assert!(
            matches!(diff(&old_t, &new_t), Compatibility::Major { .. }),
            "Table^15(List) leaf change must be Major"
        );
    }

    #[test]
    fn map_depth_counts_toward_max_nesting_depth() {
        // `Map` counts one depth unit like `List`: `Map^16` seals,
        // `Map^17` is rejected at seal time, interleavings count too,
        // and a leaf change inside a valid depth-16 map is Major.
        fn map_n(n: usize, leaf: LogicalType) -> LogicalType {
            let mut lt = leaf;
            for _ in 0..n {
                lt = LogicalType::Map {
                    nullable: false,
                    value: Box::new(lt),
                };
            }
            lt
        }
        fn base(lt: LogicalType) -> TableSchema {
            let mut s = fixture_schema();
            s.columns.truncate(1);
            s.columns[0].name = "c".into();
            s.columns[0].logical_type = lt;
            s
        }
        validate_schema(&base(map_n(MAX_NESTING_DEPTH, LogicalType::Utf8)))
            .expect("Map^16 must seal");
        assert!(
            validate_schema(&base(map_n(MAX_NESTING_DEPTH + 1, LogicalType::Utf8))).is_err(),
            "Map^17 must be rejected"
        );
        // List/Map interleave toward the same cap: 16 total seals, 17 not.
        let mut mixed = LogicalType::Utf8;
        for _ in 0..8 {
            mixed = LogicalType::Map {
                nullable: false,
                value: Box::new(mixed),
            };
            mixed = LogicalType::List {
                element: Box::new(mixed),
            };
        }
        validate_schema(&base(mixed.clone())).expect("(List(Map))^8 = depth 16 must seal");
        let one_more = LogicalType::Map {
            nullable: false,
            value: Box::new(mixed),
        };
        assert!(
            validate_schema(&base(one_more)).is_err(),
            "depth 17 mixed List/Map must be rejected"
        );
        // Defects inside a map value report the column path (no key segment).
        let bad_custom = base(map_n(2, LogicalType::custom("Bad Name!")));
        let err = validate_schema(&bad_custom).expect_err("bad custom must be rejected");
        assert!(
            err.to_string().contains("column `c`"),
            "map defect path must stay the column path: {err}"
        );
        // Over-depth maps are Major defects in diff, on either side.
        let old = base(map_n(MAX_NESTING_DEPTH + 1, LogicalType::Utf8));
        let mut new = old.clone();
        new.version = "2".into();
        match diff(&old, &new) {
            Compatibility::Major { breaking } => assert!(
                breaking
                    .iter()
                    .any(|m| m.contains("nested map `c` depth 17")),
                "over-depth map must be reported, got {breaking:?}"
            ),
            other => panic!("over-depth map must be Major, got {other:?}"),
        }
        // `Map^16` leaf change is Major even though the leaf sits at
        // recursion depth 17 (the container-only guard must not swallow it).
        let leaf_old = base(map_n(MAX_NESTING_DEPTH, LogicalType::Utf8));
        let mut leaf_new = leaf_old.clone();
        leaf_new.version = "2".into();
        leaf_new.columns[0].logical_type = map_n(MAX_NESTING_DEPTH, LogicalType::Int64);
        assert!(
            matches!(diff(&leaf_old, &leaf_new), Compatibility::Major { .. }),
            "Map^16 leaf change must be Major"
        );
    }

    #[test]
    fn timestamp_rejects_impossible_dates() {
        let sk = SigningKey::generate(&mut rand::rng());
        for bad in [
            "9999-99-99T99:99:99Z",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00+00:00",
        ] {
            assert!(
                SealedFile::seal(fixture_schema(), &sk, SchemaMetadata::default(), bad).is_err(),
                "{bad} must be rejected"
            );
        }
        // Leap-year edge: 2024 is leap, 2026 is not.
        assert!(SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2024-02-29T00:00:00Z"
        )
        .is_ok());
        assert!(SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-02-29T00:00:00Z"
        )
        .is_err());
    }

    #[test]
    fn verify_rejects_key_id_mismatch() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let schema = fixture_schema();
        let sealed_at = "2026-01-01T00:00:00Z";
        // Forge a cryptographically valid envelope under `sk` but with a
        // wrong `key_id`. Signature verification alone would pass; the
        // dedicated `SealKeyIdMismatch` guard must fire.
        let wrong_key_id = "0000000000000000";
        let sig = sk.sign(&seal_input(&schema, sealed_at, wrong_key_id));
        let forged = SealedFile {
            metadata: SchemaMetadata::default(),
            schema: schema.clone(),
            seal: Seal {
                key_id: wrong_key_id.into(),
                sealed_at: sealed_at.into(),
                signature: B64.encode(sig.to_bytes()),
            },
        };
        assert!(matches!(
            forged.verify(&vk),
            Err(SealError::SealKeyIdMismatch { .. })
        ));
    }

    #[test]
    fn verify_strict_rejects_small_order_forgery() {
        use ed25519_dalek::Verifier;
        // Weak/small-order vector: identity point A = [1,0,…,0],
        // R = [1,0,…,0], S = [0;32]. For S=0, R=identity the verification
        // equation holds (0*B == R + H(R,A,M)*A with A=identity), so
        // permissive `verify` accepts while `verify_strict` must reject the
        // small-order key. This discriminates the two code paths: reverting
        // `verify_strict` to `verify` breaks this test.
        let mut a_bytes = [0u8; 32];
        a_bytes[0] = 1;
        let vk = VerifyingKey::from_bytes(&a_bytes).expect("identity key parses");
        let schema = fixture_schema();
        let sealed_at = "2026-01-01T00:00:00Z";
        let key_id = key_id_for(&vk);
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0] = 1; // R = identity
                          // S = 0
        let sig = Signature::from_bytes(&sig_bytes);
        // Permissive verification accepts the forgery.
        assert!(
            vk.verify(&seal_input(&schema, sealed_at, &key_id), &sig)
                .is_ok(),
            "permissive verify must accept the small-order vector"
        );
        let forged = SealedFile {
            metadata: SchemaMetadata::default(),
            schema,
            seal: Seal {
                key_id,
                sealed_at: sealed_at.into(),
                signature: B64.encode(sig_bytes),
            },
        };
        assert!(matches!(
            forged.verify(&vk),
            Err(SealError::BadSignature(_))
        ));
    }

    #[test]
    fn seal_next_validates_before_diff_and_rejects_downgrade() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let v10 = SealedFile::seal(
            TableSchema {
                id: "x".into(),
                version: "10".into(),
                description: None,
                order_significant: true,
                columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "A.")],
            },
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        // Structural error must be InvalidSchema, not BreakingChange.
        let mut dup = v10.unverified_schema().clone();
        dup.version = "11".into();
        dup.columns.push(dup.columns[0].clone());
        assert!(matches!(
            SealedFile::seal_next(
                &v10,
                dup,
                &sk,
                &vk,
                SchemaMetadata::default(),
                "2026-02-01T00:00:00Z"
            ),
            Err(SealError::InvalidSchema(_))
        ));
        // Numeric downgrade "10" -> "1" is rejected as not-bumped.
        let mut down = v10.unverified_schema().clone();
        down.version = "1".into();
        assert!(matches!(
            SealedFile::seal_next(
                &v10,
                down,
                &sk,
                &vk,
                SchemaMetadata::default(),
                "2026-02-01T00:00:00Z"
            ),
            Err(SealError::VersionNotBumped { .. })
        ));
        // Overflowing versions are rejected at seal time as non-canonical.
        let mut huge = v10.unverified_schema().clone();
        huge.version = "99999999999999999999999".into();
        assert!(matches!(
            SealedFile::seal(huge, &sk, SchemaMetadata::default(), "2026-02-01T00:00:00Z"),
            Err(SealError::InvalidSchema(_))
        ));
        // u64::MAX -> "1" downgrade is rejected as not-bumped.
        let maxed = SealedFile::seal(
            TableSchema {
                id: "x".into(),
                version: u64::MAX.to_string(),
                description: None,
                order_significant: true,
                columns: vec![ColumnSpec::new("a", LogicalType::Utf8, true, "A.")],
            },
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let mut one = maxed.unverified_schema().clone();
        one.version = "1".into();
        assert!(matches!(
            SealedFile::seal_next(
                &maxed,
                one,
                &sk,
                &vk,
                SchemaMetadata::default(),
                "2026-02-01T00:00:00Z"
            ),
            Err(SealError::VersionNotBumped { .. })
        ));
        // Forged legacy old with non-canonical version is invalid, not a bump.
        // Build a validly signed envelope with version "v1" by hand (seal()
        // would reject it), so seal_next reaches the old-version check.
        // (`Signer` is already in scope via `use super::*`.)
        {
            let mut legacy_schema = fixture_schema();
            legacy_schema.version = "v1".into();
            let sealed_at = "2026-01-01T00:00:00Z";
            let key_id = key_id_for(&vk);
            let sig = sk.sign(&seal_input(&legacy_schema, sealed_at, &key_id));
            let legacy_sealed = SealedFile {
                metadata: SchemaMetadata::default(),
                schema: legacy_schema,
                seal: Seal {
                    key_id,
                    sealed_at: sealed_at.into(),
                    signature: B64.encode(sig.to_bytes()),
                },
            };
            let mut next = fixture_schema();
            next.version = "1".into();
            assert!(matches!(
                SealedFile::seal_next(
                    &legacy_sealed,
                    next,
                    &sk,
                    &vk,
                    SchemaMetadata::default(),
                    "2026-02-01T00:00:00Z"
                ),
                Err(SealError::InvalidSchema(_))
            ));
        }
    }

    #[test]
    fn trust_store_rejects_bad_dirs_and_entries() {
        /// RAII temp dir: removed on drop, even on panic.
        struct TempDir(std::path::PathBuf);
        impl TempDir {
            fn new(tag: &str) -> Self {
                let root = std::env::temp_dir().join(format!(
                    "schema_seal_trust_{}_{}_{}",
                    std::process::id(),
                    tag,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0)
                ));
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(&root).unwrap();
                Self(root)
            }
            fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = TempDir::new("dirs");
        let root_path = root.path();

        // Missing dir.
        assert!(matches!(
            TrustStore::load(&root_path.join("nope")),
            Err(SealError::TrustFile(_))
        ));

        // Invalid manifest JSON.
        let d = root_path.join("badjson");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("keys.json"), "{oops").unwrap();
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let pubhex = hex::encode(vk.as_bytes());
        let key_id = key_id_for(&vk);
        let good_file = format!("{key_id}.pub.hex");
        let entry = |key_id: &str, alg: &str, status: &str, file: &str| {
            serde_json::json!({
                "key_id": key_id, "algorithm": alg, "scope": ["x"],
                "status": status, "origin": "test", "pubkey_file": file
            })
        };
        let setup = |name: &str, keys: Vec<serde_json::Value>, files: &[(&str, &str)]| {
            let d = root_path.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("keys.json"),
                serde_json::to_string_pretty(&serde_json::json!({ "keys": keys })).unwrap(),
            )
            .unwrap();
            for (n, c) in files {
                std::fs::write(d.join(n), c).unwrap();
            }
            d
        };

        // Unsupported algorithm (correct filename so the algorithm check fires).
        let d = setup(
            "alg",
            vec![entry(&key_id, "rsa", "active", &good_file)],
            &[(good_file.as_str(), &pubhex)],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Missing pubkey file (correct filename, no file on disk).
        let d = setup(
            "missing",
            vec![entry(&key_id, "ed25519", "active", &good_file)],
            &[],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Corrupt pubkey hex.
        let d = setup(
            "badhex",
            vec![entry(&key_id, "ed25519", "active", &good_file)],
            &[(good_file.as_str(), "zz")],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::BadKey(_))));

        // Manifest key_id disagrees with the key bytes.
        let d = setup(
            "mismatch",
            vec![entry(
                "0000000000000000",
                "ed25519",
                "active",
                "0000000000000000.pub.hex",
            )],
            &[("0000000000000000.pub.hex", pubhex.as_str())],
        );
        assert!(matches!(
            TrustStore::load(&d),
            Err(SealError::KeyIdMismatch { .. })
        ));

        // pubkey_file must exactly equal `{key_id}.pub.hex` (no traversal,
        // no extensionless fallback) — checked before touching the fs.
        let d = setup(
            "traversal",
            vec![entry(&key_id, "ed25519", "active", "../evil.pub.hex")],
            &[],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));
        let d = setup(
            "extensionless",
            vec![entry(&key_id, "ed25519", "active", &key_id)],
            &[],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // key_id must be 16 lowercase hex chars.
        let d = setup(
            "badid",
            vec![entry(
                "not-hex-id!!",
                "ed25519",
                "active",
                "not-hex-id!!.pub.hex",
            )],
            &[],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Unknown status string fails loudly at load (KeyStatus enum).
        let d = setup(
            "badstatus",
            vec![entry(&key_id, "ed25519", "Active", &good_file)],
            &[(good_file.as_str(), pubhex.as_str())],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Empty origin is rejected (provenance required per SPEC §8).
        let d = {
            let dir = root_path.join("emptyorigin");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("keys.json"),
                serde_json::to_string_pretty(&serde_json::json!({ "keys": [{
                    "key_id": key_id, "algorithm": "ed25519", "scope": ["x"],
                    "status": "active", "origin": "   ", "pubkey_file": good_file
                }] }))
                .unwrap(),
            )
            .unwrap();
            std::fs::write(dir.join(&good_file), &pubhex).unwrap();
            dir
        };
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Empty scope, empty entries, and whitespace-padded entries rejected.
        for (tag, scope) in [
            ("emptyscope", serde_json::json!([])),
            ("emptyscopeentry", serde_json::json!([""])),
            ("whitespace_only_scope", serde_json::json!(["   "])),
            ("padded_scope", serde_json::json!([" tenk_raw"])),
            ("padded_scope_trailing", serde_json::json!(["x "])),
        ] {
            let dir = root_path.join(tag);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("keys.json"),
                serde_json::to_string_pretty(&serde_json::json!({ "keys": [{
                    "key_id": key_id, "algorithm": "ed25519", "scope": scope,
                    "status": "active", "origin": "test", "pubkey_file": good_file
                }] }))
                .unwrap(),
            )
            .unwrap();
            std::fs::write(dir.join(&good_file), &pubhex).unwrap();
            assert!(
                matches!(TrustStore::load(&dir), Err(SealError::TrustFile(_))),
                "{tag} must be rejected"
            );
        }

        // Orphan anchor: stray .pub.hex with no manifest entry is rejected.
        let d = setup(
            "orphan",
            vec![entry(&key_id, "ed25519", "active", &good_file)],
            &[(good_file.as_str(), pubhex.as_str())],
        );
        // Fabricate a second key's file without adding it to keys.json.
        let other_sk = SigningKey::generate(&mut rand::rng());
        let other_hex = hex::encode(other_sk.verifying_key().as_bytes());
        let other_id = key_id_for(&other_sk.verifying_key());
        std::fs::write(d.join(format!("{other_id}.pub.hex")), &other_hex).unwrap();
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Duplicate key_id.
        let d = setup(
            "dup",
            vec![
                entry(&key_id, "ed25519", "active", &good_file),
                entry(&key_id, "ed25519", "active", &good_file),
            ],
            &[(good_file.as_str(), pubhex.as_str())],
        );
        assert!(matches!(TrustStore::load(&d), Err(SealError::TrustFile(_))));

        // Unknown key_id on verify.
        let d = setup(
            "ok",
            vec![entry(&key_id, "ed25519", "active", &good_file)],
            &[(good_file.as_str(), pubhex.as_str())],
        );
        let store = TrustStore::load(&d).unwrap();
        let unknown = SealedFile {
            metadata: SchemaMetadata::default(),
            schema: fixture_schema(),
            seal: Seal {
                key_id: "ffffffffffffffff".into(),
                sealed_at: "2026-01-01T00:00:00Z".into(),
                signature: "eA==".into(),
            },
        };
        assert!(matches!(
            store.verify_sealed(&unknown),
            Err(SealError::UnknownKey(_))
        ));

        // Retired key verifies nothing.
        let d = setup(
            "retired",
            vec![entry(&key_id, "ed25519", "retired", &good_file)],
            &[(good_file.as_str(), pubhex.as_str())],
        );
        let store = TrustStore::load(&d).unwrap();
        let sealed = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(
            store.verify_sealed(&sealed),
            Err(SealError::RetiredKey(_))
        ));
    }

    #[test]
    fn trust_store_verify_into_schema_covers_all_paths() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let pubhex = hex::encode(vk.as_bytes());
        let key_id = key_id_for(&vk);
        let good_file = format!("{key_id}.pub.hex");
        let dir = std::env::temp_dir().join(format!(
            "schema_seal_verify_into_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _g = Guard(dir.clone());
        std::fs::write(
            dir.join("keys.json"),
            serde_json::to_string_pretty(&serde_json::json!({ "keys": [{
                "key_id": key_id, "algorithm": "ed25519", "scope": ["tenk_raw"],
                "status": "active", "origin": "test", "pubkey_file": good_file
            }] }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(&good_file), &pubhex).unwrap();
        let store = TrustStore::load(&dir).unwrap();

        // Success: exact schema returned.
        let sealed = SealedFile::seal(
            fixture_schema(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let schema = store
            .verify_into_schema(sealed.clone())
            .expect("valid seal verifies into schema");
        assert_eq!(schema, fixture_schema());

        // Tampered signature fails.
        let mut bad = sealed.clone();
        bad.unverified_schema_mut().columns[0].nullable = true;
        assert!(store.verify_into_schema(bad).is_err());

        // Unknown key fails.
        let mut unknown = sealed.clone();
        unknown.seal.key_id = "ffffffffffffffff".into();
        assert!(matches!(
            store.verify_into_schema(unknown),
            Err(SealError::UnknownKey(_))
        ));

        // Out-of-scope id fails.
        let other = SealedFile::seal(
            TableSchema {
                id: "other".into(),
                version: "1".into(),
                description: None,
                order_significant: true,
                columns: vec![],
            },
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert!(matches!(
            store.verify_into_schema(other.clone()),
            Err(SealError::OutOfScope { .. })
        ));

        // Retired key fails (separate store).
        let rdir = std::env::temp_dir().join(format!(
            "schema_seal_retired_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                + 1
        ));
        std::fs::create_dir_all(&rdir).unwrap();
        let _g2 = Guard(rdir.clone());
        std::fs::write(
            rdir.join("keys.json"),
            serde_json::to_string_pretty(&serde_json::json!({ "keys": [{
                "key_id": key_id, "algorithm": "ed25519", "scope": ["tenk_raw"],
                "status": "retired", "origin": "test", "pubkey_file": good_file
            }] }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(rdir.join(&good_file), &pubhex).unwrap();
        let retired = TrustStore::load(&rdir).unwrap();
        assert!(matches!(
            retired.verify_into_schema(sealed.clone()),
            Err(SealError::RetiredKey(_))
        ));

        // Borrowed verified access: no consumption.
        let borrowed = store.verify_schema(&sealed).expect("valid seal verifies");
        assert_eq!(borrowed, &fixture_schema());
        // Borrowed failure paths release nothing.
        let mut bad_borrow = sealed.clone();
        bad_borrow.unverified_schema_mut().columns[0].nullable = true;
        assert!(store.verify_schema(&bad_borrow).is_err());
        let mut unknown_borrow = sealed.clone();
        unknown_borrow.seal.key_id = "ffffffffffffffff".into();
        assert!(matches!(
            store.verify_schema(&unknown_borrow),
            Err(SealError::UnknownKey(_))
        ));
        assert!(matches!(
            store.verify_schema(&other),
            Err(SealError::OutOfScope { .. })
        ));
        assert!(matches!(
            retired.verify_schema(&sealed),
            Err(SealError::RetiredKey(_))
        ));
    }

    #[test]
    fn identifiers_reject_whitespace_and_noncanonical_versions() {
        let sk = SigningKey::generate(&mut rand::rng());
        for bad_id in ["   ", " a", "a "] {
            let mut s = fixture_schema();
            s.id = bad_id.into();
            assert!(
                SealedFile::seal(s, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z")
                    .is_err(),
                "id `{bad_id}` must be rejected"
            );
        }
        for bad_v in [
            "", "   ", "0", "01", "011", "+11", "v1", "1.0.0", " 1 ", "1 ",
        ] {
            let mut s = fixture_schema();
            s.version = bad_v.into();
            assert!(
                SealedFile::seal(s, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z")
                    .is_err(),
                "version `{bad_v}` must be rejected"
            );
        }
        for bad_n in ["   ", " a", "b "] {
            let mut s = fixture_schema();
            s.columns[0].name = bad_n.into();
            assert!(
                SealedFile::seal(s, &sk, SchemaMetadata::default(), "2026-01-01T00:00:00Z")
                    .is_err(),
                "column name `{bad_n}` must be rejected"
            );
        }
        // diff is symmetric: empty/unclean old id/version also Major.
        let mut bad_old = fixture_schema();
        bad_old.id = "   ".into();
        assert!(diff(&bad_old, &fixture_schema()).is_breaking());
        let mut bad_old_v = fixture_schema();
        bad_old_v.version = "01".into();
        assert!(diff(&bad_old_v, &fixture_schema()).is_breaking());
        // Whitespace scope entries are rejected at load (covered by
        // `whitespace_only_scope` / `padded_scope` cases in the trust-store
        // test); direct helper check:
        assert!(!is_clean_identifier("   "));
        assert!(!is_clean_identifier("a "));
    }

    #[cfg(unix)]
    #[test]
    fn trust_store_rejects_symlinks_before_reading() {
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let pubhex = hex::encode(vk.as_bytes());
        let key_id = key_id_for(&vk);
        let good_file = format!("{key_id}.pub.hex");
        let root = std::env::temp_dir().join(format!(
            "schema_seal_symlink_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _g = Guard(root.clone());
        // Real targets live in a sibling external dir, so the trust dirs
        // contain only the symlink under test (no orphan file inside).
        let external = root.join("external");
        std::fs::create_dir_all(&external).unwrap();
        let manifest_json = serde_json::to_string_pretty(&serde_json::json!({ "keys": [{
            "key_id": key_id, "algorithm": "ed25519", "scope": ["x"],
            "status": "active", "origin": "test", "pubkey_file": good_file
        }] }))
        .unwrap();
        // Case 1: symlinked pubkey file.
        let trust_pub = root.join("trust_pub");
        std::fs::create_dir_all(&trust_pub).unwrap();
        std::fs::write(external.join("pub.hex"), &pubhex).unwrap();
        std::fs::write(trust_pub.join("keys.json"), &manifest_json).unwrap();
        std::os::unix::fs::symlink(external.join("pub.hex"), trust_pub.join(&good_file)).unwrap();
        match TrustStore::load(&trust_pub) {
            Err(SealError::TrustFile(msg)) => assert!(
                msg.contains("symlink") || msg.contains("non-file"),
                "symlinked pubkey must be rejected as non-file, got: {msg}"
            ),
            Err(e) => panic!("symlinked pubkey must fail as TrustFile, got {e:?}"),
            Ok(_) => panic!("symlinked pubkey must fail"),
        }
        // Case 2: symlinked keys.json.
        let trust_manifest = root.join("trust_manifest");
        std::fs::create_dir_all(&trust_manifest).unwrap();
        std::fs::write(external.join("keys.json"), &manifest_json).unwrap();
        std::fs::write(trust_manifest.join(&good_file), &pubhex).unwrap();
        std::os::unix::fs::symlink(external.join("keys.json"), trust_manifest.join("keys.json"))
            .unwrap();
        match TrustStore::load(&trust_manifest) {
            Err(SealError::TrustFile(msg)) => assert!(
                msg.contains("symlink") || msg.contains("non-file"),
                "symlinked keys.json must be rejected as non-file, got: {msg}"
            ),
            Err(e) => panic!("symlinked keys.json must fail as TrustFile, got {e:?}"),
            Ok(_) => panic!("symlinked keys.json must fail"),
        }
    }

    #[test]
    fn verify_lockfile_json_accepts_match_and_rejects_drift() {
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, false, "A.")],
        };
        let json = serde_json::to_string(&spec).unwrap();
        spec.verify_lockfile_json(&json).unwrap();

        let tampered = json.replace("\"A.\"", "\"B.\"");
        assert!(
            matches!(
                spec.verify_lockfile_json(&tampered),
                Err(SealError::LockfileDrift { .. })
            ),
            "drifted lockfile must be LockfileDrift"
        );
        assert!(
            matches!(
                spec.verify_lockfile_json("{not json"),
                Err(SealError::InvalidSchema(_))
            ),
            "corrupt lockfile must be InvalidSchema"
        );
    }

    #[test]
    fn diff_nested_depth_guards_return_silently_past_max() {
        // Past `MAX_NESTING_DEPTH` the nested diff returns without
        // pushing leaf-level reasons: the structural defect pass in
        // `diff` already reports the depth violation itself.
        let over = MAX_NESTING_DEPTH + 1;
        let mut breaking = Vec::new();
        let list_old = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        let list_new = LogicalType::List {
            element: Box::new(LogicalType::Int64),
        };
        diff_nested_logical_types(&list_old, &list_new, "c", over, &mut breaking);
        assert!(breaking.is_empty(), "{breaking:?}");
        let table_old = LogicalType::Table {
            fields: vec![ColumnSpec::new("x", LogicalType::Utf8, true, "X.")],
        };
        let table_new = LogicalType::Table {
            fields: vec![ColumnSpec::new("x", LogicalType::Int64, true, "X.")],
        };
        diff_nested_logical_types(&table_old, &table_new, "c", over, &mut breaking);
        assert!(breaking.is_empty(), "{breaking:?}");
        diff_nested_fields(
            &[ColumnSpec::new("x", LogicalType::Utf8, true, "X.")],
            &[ColumnSpec::new("x", LogicalType::Int64, true, "X.")],
            "c",
            over,
            &mut breaking,
        );
        assert!(breaking.is_empty(), "{breaking:?}");
    }
}
