mod adapters;
mod agent;
mod args;
mod aws;
mod client;
mod commands;
mod docs;
mod doctor;
mod dotenv;
mod effects;
mod error;
mod export;
mod files;
mod github;
mod machines;
#[cfg(unix)]
mod serve;
mod show;
#[cfg(unix)]
mod sidecar;
mod target;
mod unpack;

use std::io::Write;
use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = args::Cli::parse();
    match adapters::block_on(commands::run(cli, &|k| std::env::var(k).ok())) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            writeln!(std::io::stderr(), "secrets-chad: {e}").ok();
            ExitCode::from(e.code)
        }
    }
}
