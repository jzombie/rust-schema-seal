# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-25

### Changed

- [breaking] `dump_specs_to_dir` takes a `rolling: bool` parameter. With `rolling: true`, a dump additionally deletes superseded bare `<id>.v<older>.json` files for dumped ids (sealed envelopes and other ids untouched), leaving only the current file per id. With `rolling: false`, all version files accumulate beside each other, as before. A rolling dump carrying two versions of one id is an error.
- [breaking] `testing::assert_lockfiles_match` takes a `rolling: bool` parameter; with `rolling: true` it fails while a stale `<id>.v<older>.json` file for a dumped id remains in `dir`.

## [0.4.1] - 2026-12-25

### Fixed

- Include version number in CLI help display.

## [0.4.0] - 2026-12-25

### Added

- `LogicalType::Map { value, nullable }` (`{"map":{"value":...}}`, plus `"nullable":true` only when set, crate-minor: existing canonical bytes unchanged): homogeneous JSON objects with arbitrary string keys and one shared value type, nestable with `Table` and `List` up to `MAX_NESTING_DEPTH`. Null map values are rejected like null list elements unless `nullable: true` declares optional values (the flag is omitted from the wire when required; keys are always required); map keys are data, so strict mode never rejects undeclared keys inside a map. Value differences — including the `nullable` flag — are `Major` like list elements and nested fields. Maps to Arrow `Map` with `Utf8` keys under the `arrow` feature (value-field nullability follows the flag), with recursive batch null checks under `arrow-array`.
- `dump_specs_to_dir`, `lockfile_path`, and `mint_lock` at the crate root: unconditional writers for downstream generator entrypoints (`xtask` / example / binary) that materialize in-code `TableSchema` values and signed lockfiles; `testing` contains only read-only gates. `testing::check_lock` verifies with a `&VerifyingKey` only — no private key, no timestamp, no env vars. `mint_lock` is idempotent on unchanged schemas: when the existing lockfile already covers exactly the expected schema, the verified seal is returned without rewriting, so generator re-runs over several schemas only write the ones that changed.

### Changed

- [breaking] `testing::check_lock`: signature changed from `(path, expected, &SigningKey, sealed_at)` (with minting gated on the `SCHEMA_SEAL_MINT` env var) to `(path, expected, &VerifyingKey)` read-only verification. Minting is now crate-root `mint_lock`; the `SCHEMA_SEAL_MINT` env var is gone.
- [breaking] `testing::mint_lock`, `testing::dump_specs_to_dir`, and `testing::lockfile_path` moved to the crate root (`schema_seal::mint_lock`, `schema_seal::dump_specs_to_dir`, `schema_seal::lockfile_path`); no re-exports remain under `testing`.
- [breaking] `dump_specs_to_dir` error type changed from `String` to `SealError`.
- [breaking] `LogicalType` gains the `Map` variant (crate-minor for 0.x), so downstream exhaustive matches on `LogicalType` must add an arm.
- [breaking] `SealError::Io(String)` is a new variant (file I/O failures from `mint_lock` / `dump_specs_to_dir`), so downstream exhaustive matches on `SealError` must add an arm.

## [0.3.0] - 2026-12-16

### Added

- Arrow runtime contract enforcement (`arrow` feature): `to_sealed_arrow_schema` / `to_sealed_arrow_schema_with_custom` (base fields + `description` field metadata + `schema_seal.id` / `.version` / `.fingerprint` top-level stamp; `to_arrow_schema` unchanged), `TableSchema::seal_metadata`, and the `META_SCHEMA_SEAL_*` / `FIELD_METADATA_DESCRIPTION` key constants.
- Unified validation: `Validator` (compiled once per spec: validates the spec and caches the fingerprint; `Validator::strict` / `::open` plus `.with_stamp(StampPolicy)` and `.with_custom_mapper(..)`) and the `Validate<T>` trait for JSON values, Arrow schemas, record batches, and `Stamped` targets (external metadata with schema-metadata fallback); `validator.build_record_batch(..)` under `arrow-array`, and `validator.validate_struct(..)` for struct conformance.
- `arrow-array` feature: batch validation recurses null checks into nested struct fields and list elements (JSON parity), `Open` mode tolerates extra and missing-nullable Arrow columns, and batch assembly validates the supplied Arrow schema and binds unordered arrays in Arrow schema field order.
- `parquet` feature: `MetadataMap` for Parquet footer metadata plus `parquet_glue::seal_writer_properties`, so the stamp round-trips through Parquet files whose readers drop Arrow schema metadata.
- `TableSchema::verify_lockfile_json` for keyless startup lockfile checks, with `SealError::LockfileDrift` / `SealError::InvalidSchema` failures.
- Breaking (crate-minor for 0.x): `SealError` gains the `LockfileDrift` variant, so downstream exhaustive matches on `SealError` must add an arm.
- Breaking (crate-minor for 0.x): the combinatorial free functions `validate_json_against_schema{,_strict,_with_mode}`, `validate_column{,_strict,_with_mode}`, `validate_logical_type{,_strict,_with_mode}`, `validate_arrow_schema{,_with_fingerprint}`, `validate_record_batch{,_with_fingerprint}`, and `build_record_batch{,_with_fingerprint}` are removed; use `Validator` + `Validate` (and `TableSchema::validator()`) instead.

## [0.2.1] - 2026-12-15

### Added

- `ValidationMode` (`Open` / `Strict`) plus closed-world validators `validate_json_against_schema_strict`, `validate_column_strict`, and `validate_logical_type_strict` for write paths and struct-conformance tests. The explicit-mode entry points `validate_json_against_schema_with_mode`, `validate_column_with_mode`, and `validate_logical_type_with_mode` accept a `ValidationMode` directly.
- `testing::assert_struct_conforms`: closed-world sample check for `#[derive(Serialize)]` structs.
- `testing::assert_specs_committed` worktree skip: no git worktree (tarballs, `cargo package` output, `.git`-less containers) now skips commit binding instead of failing.

### Fixed

- SVG diagrams (`schema_to_svg`): content rows now end 20px inside the outer frame on both sides instead of touching its right stroke. Regenerated `assets/*.svg`.

## [0.2.0] - 2026-12-15

### Added

- `LogicalType::List { element }` (`{"list":{"element":...}}`, crate-minor: existing canonical bytes unchanged): homogeneous JSON arrays, nestable with `Table` up to `MAX_NESTING_DEPTH`. Element differences are `Major` like nested fields. Maps to Arrow `List`, validates via new `validate` module (`validate_json_against_schema` for read/write-path data checks).
- `schema_seal::validate`: runtime `serde_json::Value`-against-`TableSchema` checking (nullability preamble + range-checked scalars + nested recursion), so downstream repos share one validator instead of copy-pasting.
- Re-exported `SigningKey` / `VerifyingKey` (no downstream `ed25519-dalek` dep) and a `schema-seal` CLI (`keygen`/`seal`/`seal-next`/`verify`/`verify-chain`/`diff`/`fingerprint`) plus `testing::check_lock`.

## [0.1.1] - 2026-12-14

Maintenance release. No API, wire-format, or fingerprint changes.

## [0.1.0] - 2026-12-14

### Added

- Initial `TableSchema` lock + Ed25519 seal (`SealedFile::seal` / `verify`).
- `BACKWARD_TRANSITIVE` evolution via `seal_next`, `diff`, `verify_chain`.
- `TrustStore` with active / retired / revoked key lifecycle and scope checks.
- Pinned verification (`verify_pinned`, `verify_sealed_pinned`, `verify_matches`).
- Optional `arrow` feature (`to_arrow_schema`), Markdown/SVG renderers.
- Nested `Table` columns bounded by `MAX_NESTING_DEPTH = 16`.
- Wire specification: Base64 profile, `key_id` derivation input, canonical JSON escaping, `sealed_at` calendar bounds, TrustStore loading rules.
