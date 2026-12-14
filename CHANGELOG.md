# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
- Wire specification: Base64 profile, `key_id` derivation input, canonical JSON
  escaping, `sealed_at` calendar bounds, TrustStore loading rules.
