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
the renderer (`oxdock-render --root .`), whose pre-hook rewrites
`.oxdock/template/_global/values.json` and
`.oxdock/template/readme/fragments/rendering-demo.md.tmpl` (the
pre-rendered Markdown table) and re-renders `README.md`,
`SPEC.md`, `SECURITY.md`, `AGENTS.md`, and
`.github/workflows/svg-freshness.yml` from the templates under
`.oxdock/`,
so the `SPEC.md` title (`Spec vX.Y.Z`) tracks patch bumps too, and
the README pin / series spellings track minor bumps. There is no
patch/minor split for rendered files: skipping the render leaves
stale version spellings that the render-freshness CI job
(`oxdock-render --root .` + `git diff`) fails on. Items 4-6 below separate the
automatic render (every bump) from the template *content* edits,
which are minor-bump only.

1. `Cargo.toml`: `[workspace.package] version = "X.Y.Z"` (the
   `[package]` inherits it; the templates below derive every rendered
   spelling from this one value via the render pre-hook).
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
4. `SPEC.md` (render every bump; content edits minor-bump only;
   edit the template, never the output):
   - `.oxdock/template/spec/SPEC.md.tmpl` carries
     `{{ $global.version }}` in the title line (`# schema-seal — Spec vX.Y.Z`)
     and `{{ $global.version_series }}` in the §7 (deferred design)
     and §9 (key management) series references (`` `0.Y.x` ``);
     the renderer renders both from `[workspace.package] version`
     on every bump (the title's patch component moves on patches;
     the series spelling only moves on minors).
   - Minor-bump content: opening abstract (lines 3-4) must name
     every column kind §3 documents (nested struct columns,
     homogeneous lists, homogeneous maps, custom scalar types): add any new kind
     here when §3 gains one.
   - Minor-bump content: §3 must document the wire form of any new
     `LogicalType`
     (e.g. `` `List { element }` | `{"list":{"element":"utf8"}}` ``).
5. `SECURITY.md` (render every bump; content edit minor-bump only):
   edit `.oxdock/template/security/SECURITY.md.tmpl`: the supported
   row renders from `{{ $global.version_series }}` on every bump
   (unchanged spelling on patches), and on a minor bump the old
   series additionally gets a new `:x:` row below it in the
   template; the renderer then renders both.
6. `README.md` (render every bump): the `## Installation` snippet
   lines (`schema-seal = "0.Y"` and the commented `arrow` /
   `arrow-array` feature lines) live in
   `.oxdock/template/readme/README.md.tmpl` as
   `{{ $global.version_req }}`, rendered by the pre-hook from
   `[workspace.package] version` on every bump (the pin spelling
   only changes on minors). Cargo `0.x` resolution
   (`"0.1"` means `>=0.1.0, <0.2.0`) never resolves across minors,
   so a stale pin makes every later README example fail to compile;
   the render-freshness CI job (`oxdock-render --root .` + `git diff`) fails
   the build if the rendered pin ever lags the manifest. The README
   table of contents is generated by oxdock-render itself: the
   `{{ DEFER::DEFER("MARKDOWN::TOC", [...]) }}` placeholder under a
   plain `**Contents**` label invokes `MARKDOWN::TOC` over the fully
   rendered document in the deferred pass, so it tracks template
   headings automatically with no hook or generated values file.
   The Schema rendering section's pre-rendered Markdown table is separate:
   the pre-hook generates it at
   `.oxdock/template/readme/fragments/rendering-demo.md.tmpl`,
   embedded as `{{ $files.local.rendering-demo }}`, so edit
   `examples/rendering_demo_markdown.rs` (not the fragment file)
   to change that table.

## 3. Prose rules (release-blocking)

- No hardcoded *self-crate* version in prose outside the rendered
  outputs (`README.md` installation snippets, `SPEC.md` title and
  series references, `SECURITY.md` supported row). In the templates
  under `.oxdock/template/`, spell versions only as
  `{{ $global.version }}`, `{{ $global.version_req }}`, or
  `{{ $global.version_series }}` (derived by the render pre-hook from
  `[workspace.package] version`); never edit `README.md`, `SPEC.md`,
  `AGENTS.md`, or `.github/workflows/svg-freshness.yml` directly;
  edit templates and re-render. Third-party
  dependency majors named in prose (e.g. `arrow-schema`/`parquet` v60
  in `README.md`) are fine and out of scope for this rule.
- New user-facing prose (`README.md`, `CHANGELOG.md` entries,
  `SECURITY.md`) uses em dashes (`—` unspaced) for parenthetical
  breaks, never a spaced-hyphen dash substitute. Hyphens remain
  for compound words, list markers, and the date separator in
  changelog release headings.
- `SPEC.md` §10 vector stays byte-exact; never point the spec at test
  files or gate numbers.

## 4. Verify before tagging

Rendering requires the precompiled `oxdock-render` binary on
`PATH`, invoked from the repo root as `oxdock-render --root .`
(`cargo xtask` is a thin pass-through to the same binary).
The pinned renderer release is a set of oxdock-render global
values in `.oxdock/template/_global/render-pin.json` (merged into
`$global` via `.oxdock-render.json`, alongside the pre-hook's generated version
trio in `values.json`): the release tag
(`$global.oxdock_render_version`), the upstream setup action's
immutable commit SHA for that tag
(`$global.oxdock_render_action_sha`), and the extracted binary's
SHA-256 (`$global.oxdock_render_bin_sha256`).
`.github/workflows/svg-freshness.yml` (itself a rendered target
from `.oxdock/template/github-actions/`) renders all three: the
`jzombie/rust-oxdock` action ref is the commit SHA (tag in the
trailing comment, matching the other SHA-pinned actions), its
`version` input is the tag (with `product: oxdock-render`), and a
verify step checks the installed binary against the checked-in
digest before the renderer runs, so a replaced release asset fails
closed. The pre-render hook bumps `render-pin.json` to the running
`oxdock-render` release whenever it differs on a Unix host
(fetching the tag's action commit and the Linux binary digest via
`gh`; Windows renders skip the bump), so upgrading the local
binary and re-rendering moves the pin. Review the diff
and commit the pin together with the rendered workflow.
Without the binary the render step fails closed (the shell
reports the missing executable). It is not a Cargo dependency,
so `cargo test`/`clippy` never need it.

```sh
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo fmt --check
oxdock-render --root .
git diff --exit-code -- README.md SPEC.md SECURITY.md AGENTS.md .github/workflows/svg-freshness.yml assets .oxdock/template/_global/values.json .oxdock/template/readme/fragments/rendering-demo.md.tmpl
grep -rn '"0\.' README.md
grep -rnE '0\.[0-9]+\.x|Spec v0\.' SPEC.md SECURITY.md
```

Tag only when every hit above is either the new version or an
intentional history row (`CHANGELOG.md` past releases, `SECURITY.md`
unsupported rows).
