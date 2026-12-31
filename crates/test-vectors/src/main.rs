use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors");
    if std::fs::create_dir_all(&dir).is_err() {
        return ExitCode::FAILURE;
    }
    for (name, build) in secrets_test_vectors::FILES {
        if std::fs::write(dir.join(name), secrets_test_vectors::render(&build())).is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
