//! `cargo xtask` entry point.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(kiyome_xtask::run(
        std::env::args_os(),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    ))
}
