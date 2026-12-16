//! Workspace task runner (`cargo xtask`).
//!
//! Regenerates every generated file in one pass, in order:
//!
//! 1. `assets/*.svg` via the `schema_to_svg` example (the specs live
//!    there; the committed SVGs are its output).
//! 2. `.oxdock/template/readme/fragments/rendering-demo.md.tmpl`:
//!    the pre-rendered Markdown table for the README Schema rendering
//!    section, captured from the `rendering_demo_markdown`
//!    example's stdout and embedded in the template as a local
//!    fragment (`$files.local.rendering-demo`).
//! 3. `.oxdock/template/_global/values.json`: the version trio
//!    (`version`, `version_req`, `version_series`) derived from the
//!    workspace package version this crate inherits, so a version
//!    bump in `[workspace.package]` is the only edit needed.
//! 4. `README.md`, `SPEC.md`, `SECURITY.md`, `AGENTS.md`, and the
//!    CI workflow
//!    `.github/workflows/svg-freshness.yml` via the precompiled
//!    `oxdock-render` binary. It is deliberately not a crate
//!    dependency: xtask looks it up on `PATH` (override with
//!    `OXDOCK_RENDER=/path/to/oxdock-render`), so the workspace lock
//!    stays free of the renderer tree. The pinned release (tag,
//!    setup-action commit SHA, and extracted-binary SHA-256) is a
//!    set of ordinary oxdock-render global values in
//!    `.oxdock/template/_global/render-pin.json` (merged via
//!    `render.json`): the rendered CI workflow pins the upstream
//!    setup action by commit and verifies the installed binary
//!    against the digest, and xtask's missing-binary hint reads the
//!    same file for the tag.
//!    Locally,
//!    install the same prebuilt binary from
//!    <https://github.com/jzombie/rust-oxdock/releases>.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut print_child = false;
    // The alias already ends in `--`; tolerate one more from
    // `cargo xtask -- --print-child` instead of failing on it.
    let mut rest = args[1..].iter();
    if rest.clone().next().is_some_and(|a| a == "--") {
        rest.next();
    }
    for arg in rest {
        match arg.as_str() {
            "--print-child" => print_child = true,
            other => {
                return Err(format!(
                    "unknown argument '{other}'; usage: cargo xtask [--print-child]"
                )
                .into());
            }
        }
    }

    let root = workspace_root()?;

    eprintln!("xtask: regenerating assets (schema_to_svg example)");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(&cargo)
        .args(["run", "--quiet", "--example", "schema_to_svg"])
        .current_dir(&root)
        .status()
        .map_err(|e| format!("run schema_to_svg example: {e}"))?;
    if !status.success() {
        return Err(format!("schema_to_svg example failed: {status}").into());
    }

    let (version, version_req, version_series) = derive_versions(env!("CARGO_PKG_VERSION"))?;
    let values = format!(
        "{{\n  \"version\": \"{version}\",\n  \"version_req\": \"{version_req}\",\n  \"version_series\": \"{version_series}\"\n}}\n"
    );
    let values_path = root.join(".oxdock/template/_global/values.json");
    std::fs::write(&values_path, values)
        .map_err(|e| format!("write {}: {e}", values_path.display()))?;
    eprintln!("xtask: wrote {}", values_path.display());

    // Pre-rendered Markdown for the README Schema rendering section:
    // capture the demo example's stdout verbatim into the readme
    // target's local fragment file, embedded in the template as
    // `$files.local.rendering-demo`.
    let md_output = Command::new(&cargo)
        .args(["run", "--quiet", "--example", "rendering_demo_markdown"])
        .current_dir(&root)
        .output()
        .map_err(|e| format!("run rendering_demo_markdown example: {e}"))?;
    if !md_output.status.success() {
        return Err(format!(
            "rendering_demo_markdown example failed: {}",
            String::from_utf8_lossy(&md_output.stderr).trim()
        )
        .into());
    }
    let rendered_markdown = String::from_utf8(md_output.stdout)
        .map_err(|e| format!("rendering_demo_markdown stdout is not UTF-8: {e}"))?;
    let rendered_markdown = rendered_markdown.trim_end_matches('\n');
    let fragment_path = root.join(".oxdock/template/readme/fragments/rendering-demo.md.tmpl");
    if let Some(parent) = fragment_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(&fragment_path, format!("{rendered_markdown}\n"))
        .map_err(|e| format!("write {}: {e}", fragment_path.display()))?;
    eprintln!("xtask: wrote {}", fragment_path.display());

    eprintln!(
        "xtask: rendering README.md, SPEC.md, SECURITY.md, AGENTS.md, workflows/svg-freshness.yml (oxdock-render)"
    );
    let renderer = std::env::var_os("OXDOCK_RENDER")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "oxdock-render".into());
    let mut cmd = Command::new(&renderer);
    cmd.args(["--root"])
        .arg(&root)
        .args(["--config", "render.json"]);
    if print_child {
        cmd.arg("--print-child");
    }
    cmd.current_dir(&root);
    match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("oxdock-render failed: {status}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "oxdock-render not found (looked up `{}`); install the precompiled \
             oxdock-render binary ({}) from \
             https://github.com/jzombie/rust-oxdock/releases (or set \
             OXDOCK_RENDER=/path/to/oxdock-render)",
            renderer.to_string_lossy(),
            pinned_oxdock_render_version(&root)
        )
        .into()),
        Err(e) => Err(format!("run oxdock-render: {e}").into()),
    }
}

/// Workspace root: the parent of this crate's manifest directory.
/// Compiled in via `CARGO_MANIFEST_DIR`, so `cargo xtask` works from
/// any directory inside the checkout.
fn workspace_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(PathBuf::from)
        .ok_or_else(|| -> Box<dyn std::error::Error> {
            format!("no parent for manifest dir {}", manifest_dir.display()).into()
        })
}

/// The `oxdock_render_version` global value from `render-pin.json`: the
/// pinned renderer release tag the pipeline itself merges into
/// `$global`. Falls back to naming the file itself when it cannot
/// be read, so the hint never invents a version.
fn pinned_oxdock_render_version(root: &Path) -> String {
    std::fs::read_to_string(root.join(".oxdock/template/_global/render-pin.json"))
        .ok()
        .and_then(|contents| json_string_value(&contents, "oxdock_render_version"))
        .unwrap_or_else(|| "version pinned in render-pin.json".into())
}

/// One string value from a flat JSON object file, by key. Enough for
/// the hint's single lookup; the pipeline does the real parsing.
fn json_string_value(contents: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let rest = contents
        .find(&needle)
        .map(|i| &contents[i + needle.len()..])?;
    let rest = rest.find(':').map(|i| &rest[i + 1..])?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Split a semver string into the three spellings the templates use:
/// full (`0.3.0`), caret requirement (`0.3`), and series (`0.3.x`).
/// The requirement and series are always `major.minor`, which keeps
/// the README pin on the same minor series Cargo resolves for `0.x`
/// (and a valid, slightly narrow requirement for `>= 1.0`).
fn derive_versions(version: &str) -> Result<(String, String, String), Box<dyn std::error::Error>> {
    let core = version.split('-').next().unwrap_or("");
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("not a three-part version: {version}").into());
    };
    for part in [major, minor, patch] {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("not a three-part version: {version}").into());
        }
    }
    Ok((
        version.to_string(),
        format!("{major}.{minor}"),
        format!("{major}.{minor}.x"),
    ))
}

#[cfg(test)]
mod tests {
    use super::{derive_versions, json_string_value};

    #[test]
    fn derives_req_and_series_from_full_version() {
        let (full, req, series) = derive_versions("0.3.0").unwrap();
        assert_eq!(full, "0.3.0");
        assert_eq!(req, "0.3");
        assert_eq!(series, "0.3.x");
        let (full, req, series) = derive_versions("1.12.4").unwrap();
        assert_eq!(full, "1.12.4");
        assert_eq!(req, "1.12");
        assert_eq!(series, "1.12.x");
    }

    #[test]
    fn reads_string_values_from_pin_json() {
        let contents = "{\n  \"oxdock_render_version\": \"v9.9.9-test\",\n  \"oxdock_render_action_sha\": \"82ba28420b08621a95292dbf6cb716f197f25ed5\",\n  \"oxdock_render_bin_sha256\": \"6b53b0ed0e289459ae361e7430a388d5fda40660e25fa3787cdf9a016291ac06\"\n}\n";
        assert_eq!(
            json_string_value(contents, "oxdock_render_version").as_deref(),
            Some("v9.9.9-test")
        );
        assert_eq!(
            json_string_value(contents, "oxdock_render_action_sha").as_deref(),
            Some("82ba28420b08621a95292dbf6cb716f197f25ed5")
        );
        assert_eq!(
            json_string_value(contents, "oxdock_render_bin_sha256").as_deref(),
            Some("6b53b0ed0e289459ae361e7430a388d5fda40660e25fa3787cdf9a016291ac06")
        );
        assert_eq!(json_string_value(contents, "absent"), None);
        assert_eq!(json_string_value("", "oxdock_render_version"), None);
    }

    #[test]
    fn rejects_malformed_versions() {
        for bad in ["", "0.3", "0.3.0.1", "v0.3.0", "0.x.0"] {
            assert!(derive_versions(bad).is_err(), "{bad}");
        }
    }
}
