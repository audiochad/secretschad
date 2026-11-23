use std::process::{Command, ExitCode};

const STEPS: &[(&str, &[&str])] = &[
    ("fmt", &["fmt", "--all", "--check"]),
    ("clippy", &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]),
    (
        "clippy-wasm",
        &[
            "clippy",
            "-p",
            "secrets-web",
            "-p",
            "secrets-core",
            "--target",
            "wasm32-unknown-unknown",
            "--",
            "-D",
            "warnings",
        ],
    ),
    ("test", &["nextest", "run", "--workspace", "--exclude", "secrets-web"]),
    ("doctest", &["test", "--workspace", "--exclude", "secrets-web", "--doc"]),
    ("deny", &["deny", "check"]),
];

fn run(args: &[&str]) -> bool {
    Command::new(env!("CARGO")).args(args).status().is_ok_and(|s| s.success())
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let steps: Vec<_> = match task.as_str() {
        "ci" => STEPS.iter().collect(),
        name => STEPS.iter().filter(|(n, _)| *n == name).collect(),
    };
    if steps.is_empty() {
        eprintln!("usage: cargo xtask <ci|{}>", STEPS.iter().map(|(n, _)| *n).collect::<Vec<_>>().join("|"));
        return ExitCode::from(2);
    }
    for (name, args) in steps {
        if !run(args) {
            eprintln!("xtask: {name} failed");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
