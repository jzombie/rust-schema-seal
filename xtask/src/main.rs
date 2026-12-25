//! Thin `cargo xtask` wrapper: forwards to `oxdock-render`
//! (<https://github.com/jzombie/rust-oxdock/releases>; all generation
//! lives in its `.oxdock/hooks/pre-render.oxfile`).

use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let args: &[std::ffi::OsString] = match args.first() {
        Some(a) if a == "--" => &args[1..],
        _ => &args[..],
    };
    match Command::new("oxdock-render")
        .arg("--root")
        .arg(&root)
        .args(args)
        .status()
    {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("xtask: failed to run `oxdock-render`: {e}");
            ExitCode::FAILURE
        }
    }
}
