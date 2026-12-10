use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde_json::Value;

const WASM_TARGET: &str = "wasm32-unknown-unknown";
const GLOBAL_PATHS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "clippy.toml",
    "rustfmt.toml",
    "deny.toml",
    ".cargo/",
    ".config/",
    ".github/",
];
const E2E_WEB: &str = "target/web-test";
const E2E_ISSUER: &str = "http://localhost:18470";
const E2E_ORIGIN: &str = "http://localhost:18300";
const TEST_PG: &str = "SECRETS_TEST_PG";
/// `timeout` ends the container also when this process is killed.
const PG_CONTAINER: [&str; 18] = [
    "--tmpfs",
    "/var/lib/postgresql/data",
    "--env",
    "POSTGRES_PASSWORD=test",
    "--env",
    "POSTGRES_DB=secrets_test",
    "--entrypoint",
    "timeout",
    "postgres:17-alpine",
    "3600",
    "docker-entrypoint.sh",
    "postgres",
    "-c",
    "fsync=off",
    "-c",
    "synchronous_commit=off",
    "-c",
    "full_page_writes=off",
];
const DENY_PATHS: &[&str] = &["Cargo.lock", "deny.toml", "Cargo.toml"];

struct Package {
    name: String,
    dir: PathBuf,
    path_deps: Vec<String>,
    has_lib: bool,
    native: bool,
    wasm: bool,
    macos: bool,
    postgres: bool,
    feature_checks: Vec<String>,
    inputs: Vec<PathBuf>,
}

struct Plan {
    packages: Vec<String>,
    deny: bool,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = args.split_first().map_or(("", &[][..]), |(c, r)| (c.as_str(), r));
    let result = match cmd {
        "test" => test(),
        "ci" => ci(rest),
        "affected" => affected(rest),
        "check" => check_named(rest),
        "fmt" => cargo(&["fmt", "--all", "--check"]),
        "deny" => cargo(&["deny", "check"]),
        "web" => web(rest),
        _ => Err(String::from(
            "usage: cargo xtask <test | ci [--all] [--base REF] | affected [--linux-only] [--base REF] | check [--native-only] PKG... | fmt | deny | web [--issuer URL --web URL [--auth-path PATH]]>",
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn option<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    let at = args.iter().position(|a| a == name).ok_or_else(|| format!("missing {name}"))?;
    args.get(at + 1).map(|v| v.trim_end_matches('/')).ok_or_else(|| format!("missing value for {name}"))
}

fn web(args: &[String]) -> Result<(), String> {
    let site = if args.is_empty() {
        None
    } else {
        let auth_path = if args.iter().any(|a| a == "--auth-path") {
            option(args, "--auth-path")?
        } else {
            secrets_deploy::AUTH_PATH
        };
        Some((option(args, "--issuer")?, option(args, "--web")?, auth_path))
    };
    bundle("release-wasm", "release-wasm", "target/web", site)
}

fn bundle(profile: &str, built: &str, out: &str, site: Option<(&str, &str, &str)>) -> Result<(), String> {
    cargo(&["build", "-p", "secrets-web", "--profile", profile, "--target", WASM_TARGET])?;
    let dist = Path::new(out);
    std::fs::remove_dir_all(dist).ok();
    let wasm = format!("target/{WASM_TARGET}/{built}/secrets-web.wasm");
    let ok = Command::new("wasm-bindgen")
        .args(["--target", "web", "--no-typescript", "--remove-name-section", "--remove-producers-section"])
        .args(["--out-dir", out, &wasm])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return Err("wasm-bindgen failed (install wasm-bindgen-cli with the version in Cargo.lock)".into());
    }
    for name in ["style.css", "icon.svg", "lock.svg", "geist-pixel.woff2", "geist-mono.woff2", "geist-license.txt"] {
        let path = Path::new("crates/web/assets").join(name);
        std::fs::copy(&path, dist.join(name)).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let index = read("crates/web/index.html")?;
    let mut files = vec![
        (String::from("index.html"), index.clone()),
        (String::from("boot.js"), read("crates/web/boot.js")?),
        (String::from("theme.js"), read("crates/web/theme.js")?),
        (String::from("vault.js"), read("crates/web/vault.js")?),
        (String::from("signup/index.html"), index.clone()),
        (String::from("device/index.html"), index.clone()),
        (String::from("recover/index.html"), index),
    ];
    if let Some((issuer, web, auth_path)) = site {
        let site = secrets_deploy::Site { issuer, web, auth_path };
        files.extend(
            secrets_deploy::web_files(&site, &secrets_deploy::WebBrand::default())
                .map(|(name, text)| (String::from(name), text)),
        );
    }
    write_all(dist, &files)
}

fn write_all(dist: &Path, files: &[(String, String)]) -> Result<(), String> {
    for (name, text) in files {
        let path = dist.join(name);
        let dir = path.parent().ok_or("bad path")?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::write(&path, text).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

/// Every test of the repository: Rust, PostgreSQL store, doctests and browser.
fn test() -> Result<(), String> {
    let given = std::env::var(TEST_PG).is_ok_and(|url| !url.is_empty());
    let postgres = if given { None } else { Some(Postgres::start()?) };
    bundle("dev", "debug", E2E_WEB, Some((E2E_ISSUER, E2E_ORIGIN, secrets_deploy::AUTH_PATH)))?;
    // The browser tests start the server and the CLI; nextest builds only the programs that a Rust test needs.
    cargo(&["build", "--workspace", "--bins"])?;
    cargo(&["nextest", "run", "--workspace", "--no-run"])?;
    let browser = Command::new("node")
        .args(["crates/web/e2e/run.mjs", E2E_WEB])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("node: {e}"))?;
    let rust = rust_tests(postgres.as_ref());
    let browser = browser.wait_with_output().map_err(|e| e.to_string())?;
    if !browser.status.success() {
        eprintln!("{}{}", String::from_utf8_lossy(&browser.stdout), String::from_utf8_lossy(&browser.stderr));
        return Err(rust
            .err()
            .map_or_else(|| String::from("browser tests failed"), |e| format!("browser tests failed, {e}")));
    }
    eprintln!("browser tests passed");
    rust
}

fn rust_tests(postgres: Option<&Postgres>) -> Result<(), String> {
    let mut tests = Command::new(env!("CARGO"));
    tests.args(["nextest", "run", "--workspace"]);
    if let Some(postgres) = postgres {
        tests.env(TEST_PG, postgres.url()?);
    }
    if !tests.status().is_ok_and(|s| s.success()) {
        return Err(String::from("cargo nextest failed"));
    }
    cargo(&["test", "--quiet", "--workspace", "--doc"])
}

/// A disposable database in memory. Dropping it starts the removal of the container, which takes seconds, and does not wait.
struct Postgres {
    engine: &'static str,
    name: String,
}

impl Postgres {
    fn start() -> Result<Self, String> {
        let works = |e: &&str| Command::new(e).arg("info").output().is_ok_and(|o| o.status.success());
        let engine = ["docker", "podman"]
            .into_iter()
            .find(works)
            .ok_or_else(|| format!("the PostgreSQL tests need docker, podman or {TEST_PG}"))?;
        let postgres = Self { engine, name: format!("secretschad-test-{}", std::process::id()) };
        postgres.run(
            &["run", "--detach", "--rm", "--name", &postgres.name, "--publish", "127.0.0.1::5432"],
            &PG_CONTAINER,
        )?;
        Ok(postgres)
    }

    fn url(&self) -> Result<String, String> {
        let ready = ["exec", &self.name, "pg_isready", "--quiet", "--host", "127.0.0.1"];
        for _ in 0..300 {
            if self.run(&ready, &[]).is_ok() {
                let address = self.run(&["port", &self.name, "5432/tcp"], &[])?;
                return Ok(format!("postgres://postgres:test@{}/secrets_test", address.trim()));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err(String::from("PostgreSQL did not start"))
    }

    fn run(&self, args: &[&str], more: &[&str]) -> Result<String, String> {
        let out = Command::new(self.engine).args(args).args(more).output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("{}: {}", self.engine, String::from_utf8_lossy(&out.stderr).trim()));
        }
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        Command::new(self.engine)
            .args(["rm", "--force", "--volumes", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok();
    }
}

fn ci(args: &[String]) -> Result<(), String> {
    let packages = workspace()?;
    let plan = plan(&packages, args)?;
    cargo(&["fmt", "--all", "--check"])?;
    if plan.deny {
        cargo(&["deny", "check"])?;
    }
    if plan.packages.is_empty() {
        eprintln!("xtask: no crate changed");
    }
    for name in &plan.packages {
        check(&packages, name)?;
    }
    Ok(())
}

fn affected(args: &[String]) -> Result<(), String> {
    let packages = workspace()?;
    let plan = plan(&packages, args)?;
    let linux_only = args.iter().any(|a| a == "--linux-only");
    let mut matrix = Vec::new();
    for name in &plan.packages {
        let Some(p) = packages.iter().find(|p| &p.name == name) else { continue };
        matrix.push(
            serde_json::json!({ "package": p.name, "os": "ubuntu-latest", "wasm": p.wasm, "postgres": p.postgres }),
        );
        if p.macos && !linux_only {
            matrix
                .push(serde_json::json!({ "package": p.name, "os": "macos-latest", "wasm": false, "postgres": false }));
        }
    }
    println!("matrix={}", Value::Array(matrix));
    println!("deny={}", plan.deny);
    Ok(())
}

fn check_named(args: &[String]) -> Result<(), String> {
    let packages = workspace()?;
    let native_only = args.iter().any(|n| n == "--native-only");
    for name in args.iter().filter(|n| !n.starts_with("--")) {
        if native_only {
            check_native(&packages, name)?;
        } else {
            check(&packages, name)?;
        }
    }
    Ok(())
}

fn check(packages: &[Package], name: &str) -> Result<(), String> {
    check_native(packages, name)?;
    if find(packages, name)?.wasm {
        cargo(&["clippy", "-p", name, "--target", WASM_TARGET, "--", "-D", "warnings"])?;
    }
    Ok(())
}

fn check_native(packages: &[Package], name: &str) -> Result<(), String> {
    let p = find(packages, name)?;
    if !p.native {
        return Ok(());
    }
    cargo(&["clippy", "-p", name, "--all-targets", "--", "-D", "warnings"])?;
    for features in &p.feature_checks {
        cargo(&[
            "clippy",
            "-p",
            name,
            "--all-targets",
            "--no-default-features",
            "--features",
            features,
            "--",
            "-D",
            "warnings",
        ])?;
    }
    cargo(&["nextest", "run", "-p", name, "--no-tests=pass"])?;
    if p.has_lib {
        cargo(&["test", "-p", name, "--doc"])?;
    }
    Ok(())
}

fn find<'a>(packages: &'a [Package], name: &str) -> Result<&'a Package, String> {
    packages.iter().find(|p| p.name == name).ok_or_else(|| format!("unknown package {name}"))
}

fn plan(packages: &[Package], args: &[String]) -> Result<Plan, String> {
    if args.iter().any(|a| a == "--all") {
        return Ok(Plan { packages: packages.iter().map(|p| p.name.clone()).collect(), deny: true });
    }
    let base = match args.iter().position(|a| a == "--base") {
        Some(i) => args.get(i + 1).cloned().ok_or("--base needs a ref")?,
        None => git(&["merge-base", "HEAD", "origin/main"])?.trim().to_owned(),
    };
    Ok(select(packages, &changed_files(&base)?))
}

fn select(packages: &[Package], files: &[String]) -> Plan {
    let global = files.iter().any(|f| GLOBAL_PATHS.iter().any(|g| f == g || (g.ends_with('/') && f.starts_with(g))));
    let deny = files.iter().any(|f| DENY_PATHS.contains(&f.as_str()));
    let mut hit: BTreeSet<&str> = BTreeSet::new();
    for p in packages {
        let touched = global
            || files.iter().any(|f| {
                let f = Path::new(f);
                f.starts_with(&p.dir) || p.inputs.iter().any(|i| f.starts_with(i))
            });
        if touched {
            hit.insert(&p.name);
        }
    }
    loop {
        let before = hit.len();
        for p in packages {
            if p.path_deps.iter().any(|d| hit.contains(d.as_str())) {
                hit.insert(&p.name);
            }
        }
        if hit.len() == before {
            break;
        }
    }
    Plan { packages: hit.into_iter().map(String::from).collect(), deny }
}

fn changed_files(base: &str) -> Result<Vec<String>, String> {
    let mut files: BTreeSet<String> = BTreeSet::new();
    for args in [
        &["diff", "--name-only", base, "HEAD"][..],
        &["diff", "--name-only", "HEAD"][..],
        &["ls-files", "--others", "--exclude-standard"][..],
    ] {
        files.extend(git(args)?.lines().filter(|l| !l.is_empty()).map(String::from));
    }
    Ok(files.into_iter().collect())
}

fn workspace() -> Result<Vec<Package>, String> {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from("cargo metadata failed"));
    }
    let meta: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let root = PathBuf::from(meta["workspace_root"].as_str().unwrap_or_default());
    let Some(list) = meta["packages"].as_array() else { return Err(String::from("no packages")) };
    Ok(list.iter().map(|p| package(p, &root)).collect())
}

fn package(p: &Value, root: &Path) -> Package {
    let manifest = PathBuf::from(p["manifest_path"].as_str().unwrap_or_default());
    let dir = manifest.parent().and_then(|d| d.strip_prefix(root).ok()).map(Path::to_path_buf).unwrap_or_default();
    let x = &p["metadata"]["xtask"];
    let items = |v: &Value| v.as_array().cloned().unwrap_or_default();
    Package {
        name: p["name"].as_str().unwrap_or_default().to_owned(),
        dir,
        path_deps: items(&p["dependencies"])
            .iter()
            .filter(|d| d.get("path").is_some())
            .filter_map(|d| d["name"].as_str().map(String::from))
            .collect(),
        has_lib: items(&p["targets"]).iter().any(|t| items(&t["kind"]).iter().any(|k| k == "lib")),
        native: x["native"].as_bool().unwrap_or(true),
        wasm: x["wasm"].as_bool().unwrap_or(false),
        macos: x["macos"].as_bool().unwrap_or(false),
        postgres: items(&x["services"]).iter().any(|s| s == "postgres"),
        feature_checks: items(&x["feature_checks"]).iter().filter_map(Value::as_str).map(String::from).collect(),
        inputs: items(&x["inputs"]).iter().filter_map(Value::as_str).map(PathBuf::from).collect(),
    }
}

fn git(args: &[&str]) -> Result<String, String> {
    let out = Command::new("git").args(args).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("git {} failed", args.join(" ")));
    }
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

fn cargo(args: &[&str]) -> Result<(), String> {
    let ok = Command::new(env!("CARGO")).args(args).status().is_ok_and(|s| s.success());
    if ok { Ok(()) } else { Err(format!("cargo {} failed", args.join(" "))) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, dir: &str, deps: &[&str], inputs: &[&str]) -> Package {
        Package {
            name: name.into(),
            dir: dir.into(),
            path_deps: deps.iter().map(|d| (*d).into()).collect(),
            has_lib: true,
            native: true,
            wasm: false,
            macos: false,
            postgres: false,
            feature_checks: Vec::new(),
            inputs: inputs.iter().map(PathBuf::from).collect(),
        }
    }

    fn select_names(files: &[&str]) -> (Vec<String>, bool) {
        let ws = [
            pkg("core", "crates/core", &[], &[]),
            pkg("server", "crates/server", &["core"], &[]),
            pkg("cli", "crates/cli", &["core"], &[]),
            pkg("vectors", "crates/test-vectors", &["core"], &["docs/test-vectors"]),
            pkg("xtask", "xtask", &[], &[]),
        ];
        let files: Vec<String> = files.iter().map(|f| (*f).into()).collect();
        let plan = select(&ws, &files);
        (plan.packages, plan.deny)
    }

    #[test]
    fn core_change_selects_dependents() {
        assert_eq!(select_names(&["crates/core/src/id.rs"]).0, ["cli", "core", "server", "vectors"]);
    }

    #[test]
    fn leaf_change_selects_only_itself() {
        assert_eq!(select_names(&["crates/cli/src/main.rs"]).0, ["cli"]);
    }

    #[test]
    fn docs_only_change_selects_nothing() {
        assert_eq!(select_names(&["docs/spec.md", "README.md"]), (vec![], false));
    }

    #[test]
    fn inputs_select_their_package() {
        assert_eq!(select_names(&["docs/test-vectors/encoding.json"]).0, ["vectors"]);
    }

    #[test]
    fn global_files_select_everything() {
        let (names, deny) = select_names(&["Cargo.lock"]);
        assert_eq!(names, ["cli", "core", "server", "vectors", "xtask"]);
        assert!(deny);
        assert_eq!(select_names(&[".github/workflows/ci.yml"]).0.len(), 5);
    }

    #[test]
    fn similar_prefix_does_not_match() {
        assert!(select_names(&["crates/core-extra/x.rs"]).0.is_empty());
    }
}
