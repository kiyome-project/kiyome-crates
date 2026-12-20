//! `cargo xtask` entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    // Unlocked: wire-capture's threads log to stderr while `run` is still going.
    ExitCode::from(kiyome_xtask::run(
        std::env::args_os(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    ))
}
