# Agent Notes: Version Bumps (`schema-seal`)

This file is the checklist for bumping the crate version. Follow it
exactly on every release; the `0.2.0` bump missed `README.md` and the
`SPEC.md` abstract once, so every location below is explicit.

## 1. Decide patch vs minor (crate is `0.x`)

- **Patch** (`0.Y.Z` -> `0.Y.(Z+1)`): bugfixes, docs-only, test-only,
  internal refactors, and purely additive backwards-compatible items
  that break no existing caller and change no wire bytes or
  fingerprints. `CHANGELOG` gets a single maintenance line.
- **Minor / breaking** (`0.Y.Z` -> `0.(Y+1).0`): breaking Rust API
  changes, including a new `LogicalType` variant on the exhaustive
  enum (it breaks downstream exhaustive `match`es even while wire
  deserialization and verification stay backward-compatible).
  A new `LogicalType` variant is therefore always at least a minor:
  it adds constructors, validation, diff, renderer, and Arrow-mapping
  arms. Cargo treats `0.Y` -> `0.(Y+1)` as breaking (`^0.2` excludes
  `0.3.0`), so never smuggle a breaking change into a patch.
- A canonicalization change (anything altering `canonical_bytes` for
  existing schemas) is reserved for `1.0.0` / a major wire tag
  (`canonical: "v2"`) per `SPEC.md` §1. Never ship one in a patch
  or minor.

## 2. Touch every location that applies to the bump kind

Patch bumps (`Z` changes) touch items 1-3 only. Minor bumps (`Y`
changes) touch items 1-6: items 4-6 are **minor-bump only** and must
be skipped on patches (applying them on a patch would corrupt
`SECURITY.md` and churn pins for no reason).

1. `Cargo.toml`: `version = "X.Y.Z"`.
2. `Cargo.lock`: regenerate with `cargo check --workspace`, then confirm
   the `name = "schema-seal"` entry reads the new version. Never
   hand-edit the lockfile version without running `cargo check`.
3. `CHANGELOG.md`: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`
   (UTC date), then restore a fresh empty `## [Unreleased]` heading
   above the new entry for the next cycle. Keep history rows (`0.1.1`,
   `0.1.0`) untouched. Maintenance-only patch releases get one
   maintenance line
   ("No API, wire-format, or fingerprint changes."); additive `0.x`
   patches list their `### Added` / `### Changed` bullets like a minor,
   and minor releases keep their `### Added` entries.
4. `SPEC.md` (minor-bump only):
   - Title line: `# schema-seal — Spec vX.Y.Z`.
   - Series references in §7 (deferred design) and §9 (key management):
     `` `0.Y.x` `` must match the new minor series.
   - Opening abstract (lines 3-4): must name every column kind §3
     documents (nested struct columns, homogeneous lists, custom
     scalar types). Add any new kind here when §3 gains one.
   - §3 must document the wire form of any new `LogicalType`
     (e.g. `` `List { element }` | `{"list":{"element":"utf8"}}` ``).
5. `SECURITY.md` (minor-bump only): supported-versions table lists
   the new `0.Y.x` row as `:white_check_mark:` and demotes the old
   series row to `:x:`.
6. `README.md` (`## Installation`, minor-bump only): update **both** snippet lines
   (`schema-seal = "0.Y"` and the commented `arrow`-feature line).
   Cargo `0.x` resolution (`"0.1"` means `>=0.1.0, <0.2.0`) never
   resolves across minors, so a stale pin makes every later README
   example fail to compile.

## 3. Prose rules (release-blocking)

- No hardcoded *self-crate* version in prose outside the `README.md`
  installation snippets. Third-party dependency majors named in prose
  (e.g. `arrow-schema`/`parquet` v60 in `README.md`) are fine and out
  of scope for this rule.
- New user-facing prose (`README.md`, `CHANGELOG.md` entries,
  `SECURITY.md`) uses hyphens, not em dashes. The historical `—` in
  the `SPEC.md` title (required by §2 item 4) and pre-existing
  rustdoc comments is grandfathered: do not churn it, do not copy it
  into new prose.
- `SPEC.md` §10 vector stays byte-exact; never point the spec at test
  files or gate numbers.

## 4. Verify before tagging

```sh
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo fmt --check
grep -rn '"0\.' README.md
grep -rnE '0\.[0-9]+\.x|Spec v0\.' SPEC.md SECURITY.md
```

Tag only when every hit above is either the new version or an
intentional history row (`CHANGELOG.md` past releases, `SECURITY.md`
unsupported rows).
