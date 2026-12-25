//! Unified bare-lockfile path resolution.
//!
//! One resolver ([`spec_lockfile_path`]), one filename parser
//! (`parse_lockfile_name`), and one spec-set validator
//! (`spec_set_error`) shared by every writer and gate that names
//! lockfiles — `dump_specs_to_dir` and the `testing` asserts — so
//! the accumulate and rolling filename modes can never drift
//! apart between the code that writes a file and the code that
//! checks for it.

use crate::{is_canonical_version, TableSchema};

/// The lockfile path resolver: the one place that decides where a
/// spec's bare lockfile lives in `dir`, by mode.
///
/// - `rolling: false` (accumulate): `<dir>/<id>.v<version>.schema.json`
///   — every version keeps its own file (the chain mode).
/// - `rolling: true` (rolling): `<dir>/<id>.schema.json` — a stable
///   name with no version in it (the version lives inside the
///   payload), so a bump rewrites the same file in place and shows
///   up as an ordinary in-place diff.
///
/// The `.schema.json` suffix marks a file as a schema lockfile, so
/// schema files never sit in a directory looking like ordinary
/// data JSON named by id.
///
/// Every writer and gate in this crate resolves paths through here
/// ([`crate::dump_specs_to_dir`], `testing::assert_lockfiles_match`,
/// `testing::assert_specs_committed`) — pass the same `rolling`
/// value to all of them or the gates look for files the writer
/// never wrote.
pub fn spec_lockfile_path(
    dir: &std::path::Path,
    spec: &TableSchema,
    rolling: bool,
) -> std::path::PathBuf {
    if rolling {
        dir.join(format!("{}.schema.json", spec.id))
    } else {
        dir.join(format!("{}.v{}.schema.json", spec.id, spec.version))
    }
}

/// Accumulate-mode lockfile path: [`spec_lockfile_path`] with
/// `rolling: false` (`<dir>/<id>.v<version>.schema.json`).
pub fn lockfile_path(dir: &std::path::Path, spec: &TableSchema) -> std::path::PathBuf {
    spec_lockfile_path(dir, spec, false)
}

/// Rolling-mode lockfile path: [`spec_lockfile_path`] with
/// `rolling: true` (`<dir>/<id>.schema.json`, stable across versions).
pub fn rolling_lockfile_path(dir: &std::path::Path, spec: &TableSchema) -> std::path::PathBuf {
    spec_lockfile_path(dir, spec, true)
}

/// How a directory entry's filename parses as a lockfile name. The
/// one parser every directory scan (rolling prune, stale-file
/// gate, chain gate) shares, so the three can never disagree about
/// what a filename means:
///
/// - `Sealed`: `*.sealed.json` envelopes — never pruned or diffed
///   by bare-lockfile logic.
/// - `Versioned`: `<id>.v<canonical version>.schema.json`.
/// - `Rolling`: `<id>.schema.json` where the last `.v` segment is
///   not version-like. Id `user.views` writes
///   `user.views.schema.json` and parses back as rolling id
///   `user.views`. The chain gate hard-fails on these too: it
///   checks versioned files only (accumulate mode).
/// - `BadVersion`: a `.v` suffix segment looks like a malformed
///   version: empty, starts with a digit (`01`, `1a`), or a single
///   character (`X`, e.g. `s.vX.schema.json`) — the chain gate
///   hard-fails on these; prune/stale scans skip them.
/// - `Other`: not a `.schema.json` name. Ordinary data JSON
///   (`orders.json`, `orders.values.json`) is `Other` and is never
///   pruned, gated, or chain-checked.
#[derive(Debug, PartialEq)]
pub(crate) enum LockfileName<'a> {
    Sealed,
    Versioned { id: &'a str, version: &'a str },
    Rolling { id: &'a str },
    BadVersion,
    Other,
}

pub(crate) fn parse_lockfile_name(name: &str) -> LockfileName<'_> {
    if name.ends_with(".sealed.json") {
        return LockfileName::Sealed;
    }
    // Bare lockfiles must carry `.schema.json`. Anything else —
    // including ordinary `<id>.json` data files — is `Other` and
    // is never touched by a writer or gate.
    let Some(rest) = name.strip_suffix(".schema.json") else {
        return LockfileName::Other;
    };
    match rest.rsplit_once(".v") {
        Some((id, version)) if !id.is_empty() && is_canonical_version(version) => {
            LockfileName::Versioned { id, version }
        }
        Some((_, tail)) if is_malformed_version_tail(tail) => LockfileName::BadVersion,
        _ => LockfileName::Rolling { id: rest },
    }
}

/// Does a `.v<tail>` suffix look like a broken version rather than
/// part of a rolling id? Empty, digit-starting, or single-character
/// tails are malformed versions; longer letter tails are id text
/// (`views`, `values`, `vars`).
fn is_malformed_version_tail(tail: &str) -> bool {
    tail.is_empty() || tail.len() == 1 || tail.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

/// The one stale-file rule for rolling mode, shared by the dump-side
/// prune and the rolling gate: a versioned bare lockfile for one
/// of `ids` is stale. Rolling files, sealed envelopes, and
/// ordinary data JSON (`Other`) are never stale.
pub(crate) fn is_stale_rolling_lockfile(name: &str, ids: &std::collections::HashSet<&str>) -> bool {
    matches!(
        parse_lockfile_name(name),
        LockfileName::Versioned { id, .. } if ids.contains(id)
    )
}

/// True if `s` is safe to use as one part of a lockfile name.
///
/// Safe means: not empty, only ASCII letters/digits and `_`, `-`, `.`,
/// with no leading/trailing `.` and no `..`. Rejecting `:` and other
/// characters stops a crafted id or version from escaping `dir` on
/// Windows (drive prefixes, NTFS alternate data streams) as well as
/// on POSIX.
pub(crate) fn is_portable_segment(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Validate a spec *set* against the filename rules (as opposed to
/// per-spec schema validation): portable `id`/`version` segments
/// whose lockfile name is a single path segment, no duplicate
/// `(id, version)` pairs; in rolling mode also no two versions of
/// one id (they would overwrite the same stable
/// `<id>.schema.json`), and no id ending in a version-like
/// `.<v><tail>` segment (its rolling name collides with a
/// versioned name — `orders.v1` rolling writes
/// `orders.v1.schema.json`, indistinguishable from `orders` at v1,
/// and pruning `orders` would delete it).
///
/// Returns the problem as a ready-to-return/panic message:
/// [`crate::dump_specs_to_dir`] maps it to `SealError::InvalidSchema`, the
/// `testing` gates panic with it verbatim — one rulebook, two
/// surfaces.
pub(crate) fn spec_set_error(specs: &[TableSchema], rolling: bool) -> Option<String> {
    let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    let mut by_id: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for spec in specs {
        // Single-segment first: a traversal id (`../evil`, `a/b`)
        // must be reported as escaping `dir`, which it is — the
        // portable check below would also reject it, less clearly.
        let resolved = spec_lockfile_path(std::path::Path::new(""), spec, rolling);
        let mut components = resolved.components();
        let single_normal = matches!(components.next(), Some(std::path::Component::Normal(_)))
            && components.next().is_none();
        if !single_normal {
            return Some(format!(
                "spec `{}`: lockfile name `{}` is not a single path segment",
                spec.id,
                resolved.display()
            ));
        }
        if !is_portable_segment(&spec.id) || !is_portable_segment(&spec.version) {
            return Some(format!(
                "spec `{}`: id/version must be portable filename segments \
                 (ASCII alphanumeric, `_`, `-`, `.`; no leading/trailing `.` or `..`)",
                spec.id
            ));
        }
        if !seen.insert((spec.id.as_str(), spec.version.as_str())) {
            return Some(format!(
                "duplicate spec `{}` v{}: lockfiles must not clobber each other",
                spec.id, spec.version
            ));
        }
        if rolling {
            let versioned_suffix = spec.id.rsplit_once(".v").is_some_and(|(head, tail)| {
                !head.is_empty() && (is_canonical_version(tail) || is_malformed_version_tail(tail))
            });
            if versioned_suffix {
                return Some(format!(
                    "spec id `{}` ends in a version-like `.v<tail>` suffix: rolling \
                     `<id>.schema.json` names collide with versioned \
                     `<other_id>.v<version>.schema.json` names (rename the id, or use \
                     rolling: false to accumulate)",
                    spec.id
                ));
            }
            let previous = by_id.insert(spec.id.as_str(), spec.version.as_str());
            if previous.is_some_and(|previous| previous != spec.version) {
                let previous = previous.unwrap();
                return Some(format!(
                    "rolling specs carry two versions of `{}` (v{previous} and v{}): \
                     pass the current version only, or use rolling: false to accumulate",
                    spec.id, spec.version
                ));
            }
        }
    }
    None
}
