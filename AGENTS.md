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

Every bump (patch `Z` or minor `Y`) touches items 1-3 and then runs
`cargo xtask`, which rewrites
`.oxdock/template/_global/values.json` and re-renders `README.md`,
`SPEC.md`, `SECURITY.md`, `AGENTS.md`, and
`.github/workflows/svg-freshness.yml` from the templates under
`.oxdock/` -
so the `SPEC.md` title (`Spec vX.Y.Z`) tracks patch bumps too, and
the README pin / series spellings track minor bumps. There is no
patch/minor split for rendered files: skipping the render leaves
stale version spellings that the render-freshness CI job
(`cargo xtask` + `git diff`) fails on. Items 4-6 below separate the
automatic render (every bump) from the template *content* edits,
which are minor-bump only.

1. `Cargo.toml`: `[workspace.package] version = "X.Y.Z"` (the
   `[package]` inherits it; the templates below derive every rendered
   spelling from this one value via `cargo xtask`).
2. `Cargo.lock`: regenerate with `cargo check --workspace`, then confirm
   the `name = "schema-seal"` entry reads the new version. Never
   hand-edit the lockfile version without running `cargo check`.
3. `CHANGELOG.md`: put `## [X.Y.Z] - YYYY-MM-DD` (UTC date) as the
   newest entry directly below the preamble, with no section above it.
   Keep history rows (`0.1.1`,
   `0.1.0`) untouched. Maintenance-only patch releases get one
   maintenance line
   ("No API, wire-format, or fingerprint changes."); additive `0.x`
   patches list their `### Added` / `### Changed` bullets like a minor,
   and minor releases keep their `### Added` entries.
4. `SPEC.md` (render every bump; content edits minor-bump only -
   edit the template, never the output):
   - `.oxdock/template/spec/SPEC.md.tmpl` carries
     `{{ $global.version }}` in the title line (`# schema-seal — Spec vX.Y.Z`)
     and `{{ $global.version_series }}` in the §7 (deferred design)
     and §9 (key management) series references (`` `0.Y.x` ``);
     `cargo xtask` renders both from `[workspace.package] version`
     on every bump (the title's patch component moves on patches;
     the series spelling only moves on minors).
   - Minor-bump content: opening abstract (lines 3-4) must name
     every column kind §3 documents (nested struct columns,
     homogeneous lists, custom scalar types) - add any new kind
     here when §3 gains one.
   - Minor-bump content: §3 must document the wire form of any new
     `LogicalType`
     (e.g. `` `List { element }` | `{"list":{"element":"utf8"}}` ``).
5. `SECURITY.md` (render every bump; content edit minor-bump only):
   edit `.oxdock/template/security/SECURITY.md.tmpl` - the supported
   row renders from `{{ $global.version_series }}` on every bump
   (unchanged spelling on patches), and on a minor bump the old
   series additionally gets a new `:x:` row below it in the
   template; `cargo xtask` then renders both.
6. `README.md` (render every bump): the `## Installation` snippet
   lines (`schema-seal = "0.Y"` and the commented `arrow` /
   `arrow-array` feature lines) live in
   `.oxdock/template/readme/README.md.tmpl` as
   `{{ $global.version_req }}`, rendered by `cargo xtask` from
   `[workspace.package] version` on every bump (the pin spelling
   only changes on minors). Cargo `0.x` resolution
   (`"0.1"` means `>=0.1.0, <0.2.0`) never resolves across minors,
   so a stale pin makes every later README example fail to compile -
   the render-freshness CI job (`cargo xtask` + `git diff`) fails
   the build if the rendered pin ever lags the manifest.

## 3. Prose rules (release-blocking)

- No hardcoded *self-crate* version in prose outside the rendered
  outputs (`README.md` installation snippets, `SPEC.md` title and
  series references, `SECURITY.md` supported row). In the templates
  under `.oxdock/template/`, spell versions only as
  `{{ $global.version }}`, `{{ $global.version_req }}`, or
  `{{ $global.version_series }}` (derived by `cargo xtask` from
  `[workspace.package] version`); never edit `README.md`, `SPEC.md`,
  `AGENTS.md`, or `.github/workflows/svg-freshness.yml` directly -
  edit templates and re-render. Third-party
  dependency majors named in prose (e.g. `arrow-schema`/`parquet` v60
  in `README.md`) are fine and out of scope for this rule.
- New user-facing prose (`README.md`, `CHANGELOG.md` entries,
  `SECURITY.md`) uses hyphens, not em dashes. The historical `—` in
  the `SPEC.md` title (required by §2 item 4) and pre-existing
  rustdoc comments is grandfathered: do not churn it, do not copy it
  into new prose.
- `SPEC.md` §10 vector stays byte-exact; never point the spec at test
  files or gate numbers.

## 4. Verify before tagging

`cargo xtask` requires the precompiled `oxdock-render` binary on
`PATH`, or `OXDOCK_RENDER=/path/to/oxdock-render` pointing at it.
The pinned release tag and tarball SHA-256 are oxdock-render
global values in `.oxdock/template/_global/render-pin.json`
(merged into `$global` via `render.json`, alongside xtask's
generated version trio in `values.json`), so
`.github/workflows/svg-freshness.yml` - itself a rendered target
from `.oxdock/template/github-actions/` - embeds them as
`$global.oxdock_render_version` / `$global.oxdock_render_sha256` literals at
render time; bump the renderer by editing `render-pin.json`
only, then `cargo xtask`. Without the binary the render step
fails closed with install instructions. It is not a Cargo
dependency, so `cargo test`/`clippy` never need it.

```sh
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo fmt --check
cargo xtask
git diff --exit-code -- README.md SPEC.md SECURITY.md AGENTS.md .github/workflows/svg-freshness.yml assets .oxdock/template/_global/values.json
grep -rn '"0\.' README.md
grep -rnE '0\.[0-9]+\.x|Spec v0\.' SPEC.md SECURITY.md
```

Tag only when every hit above is either the new version or an
intentional history row (`CHANGELOG.md` past releases, `SECURITY.md`
unsupported rows).
