use std::fmt::Write as _;
use std::io;
use std::path::Path;

use secrets_deploy::{DEFAULT_DATABASE, DEFAULT_LISTEN, Deployment, Options};

#[derive(Debug, PartialEq, Eq)]
pub struct Args<'a> {
    pub options: Options<'a>,
    pub out: &'a str,
    pub dry_run: bool,
}

pub fn args<'a>(flags: &[&'a str]) -> Result<Args<'a>, String> {
    let mut found: [Option<&str>; 6] = [None; 6];
    let names = ["--deployment", "--domain", "--api-domain", "--out", "--database", "--listen"];
    let mut dry_run = false;
    let mut rest = flags.iter();
    while let Some(name) = rest.next() {
        if *name == "--dry-run" {
            if dry_run {
                return Err("--dry-run given twice".into());
            }
            dry_run = true;
            continue;
        }
        let at = names.iter().position(|n| n == name).ok_or_else(|| format!("unknown option {name}"))?;
        let value = rest.next().filter(|v| !v.starts_with("--")).ok_or_else(|| format!("missing value for {name}"))?;
        let slot = found.get_mut(at).ok_or("unknown option")?;
        if slot.replace(value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    let [deployment, domain, api_domain, out, database, listen] = found;
    let deployment = deployment.ok_or("missing --deployment")?;
    Ok(Args {
        options: Options {
            deployment: Deployment::parse(deployment).ok_or("--deployment must be separate, edge or server")?,
            domain: domain.ok_or("missing --domain")?,
            api_domain,
            database: database.unwrap_or(DEFAULT_DATABASE),
            listen: listen.unwrap_or(DEFAULT_LISTEN),
        },
        out: out.ok_or("missing --out")?.trim_end_matches('/'),
        dry_run,
    })
}

pub trait Disk {
    fn exists(&self, path: &Path) -> bool;
    fn create_dir_all(&self, path: &Path) -> io::Result<()>;
    fn write_new(&self, path: &Path, contents: &str) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StdDisk;

impl Disk for StdDisk {
    fn exists(&self, path: &Path) -> bool {
        path.symlink_metadata().is_ok()
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }

    fn write_new(&self, path: &Path, contents: &str) -> io::Result<()> {
        use std::io::Write;
        std::fs::OpenOptions::new().write(true).create_new(true).open(path)?.write_all(contents.as_bytes())
    }
}

/// Generates the files and writes them, or with `--dry-run` lists them. Returns what to print.
pub fn run(disk: &impl Disk, args: &Args<'_>) -> Result<String, String> {
    let plan = secrets_deploy::setup(&args.options, args.out).map_err(|e| e.to_string())?;
    let out = Path::new(args.out);
    if args.dry_run {
        return dry_run(disk, out, &plan.files);
    }
    write(disk, out, &plan.files)?;
    Ok(plan.next)
}

/// Fails when one of the files exists.
fn check(disk: &impl Disk, out: &Path, files: &[(&str, String)]) -> Result<(), String> {
    match files.iter().find(|(name, _)| disk.exists(&out.join(name))) {
        Some((name, _)) => Err(format!("{} exists; setup never overwrites a file", out.join(name).display())),
        None => Ok(()),
    }
}

/// What `write` would do, one `write PATH` line per file, after the same checks.
fn dry_run(disk: &impl Disk, out: &Path, files: &[(&str, String)]) -> Result<String, String> {
    check(disk, out, files)?;
    let mut lines = String::new();
    for (name, _) in files {
        writeln!(lines, "write {}", out.join(name).display()).map_err(|_| "cannot format")?;
    }
    Ok(lines)
}

/// Writes every file, or none when one of them exists.
pub fn write(disk: &impl Disk, out: &Path, files: &[(&str, String)]) -> Result<(), String> {
    check(disk, out, files)?;
    for (name, text) in files {
        let path = out.join(name);
        if let Some(dir) = path.parent() {
            disk.create_dir_all(dir).map_err(|_| format!("cannot create {}", dir.display()))?;
        }
        disk.write_new(&path, text).map_err(|_| format!("cannot write {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;
    use crate::config;

    #[derive(Default)]
    struct FakeDisk(RefCell<BTreeMap<PathBuf, String>>);

    impl Disk for FakeDisk {
        fn exists(&self, path: &Path) -> bool {
            self.0.borrow().contains_key(path)
        }

        fn create_dir_all(&self, _: &Path) -> io::Result<()> {
            Ok(())
        }

        fn write_new(&self, path: &Path, contents: &str) -> io::Result<()> {
            if self.0.borrow_mut().insert(path.into(), contents.into()).is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(())
        }
    }

    #[test]
    fn parses_options() {
        let a = args(&["--deployment", "edge", "--domain", "secrets.example.com", "--out", "/tmp/s/"]).unwrap();
        assert_eq!(a.out, "/tmp/s");
        assert!(!a.dry_run);
        assert_eq!(a.options.deployment, Deployment::Edge);
        assert_eq!(
            (a.options.database, a.options.listen, a.options.api_domain),
            (DEFAULT_DATABASE, DEFAULT_LISTEN, None)
        );
        let a = args(&[
            "--out",
            "o",
            "--api-domain",
            "a.example.com",
            "--domain",
            "w.example.com",
            "--deployment",
            "separate",
            "--listen",
            "127.0.0.1:9000",
            "--database",
            "postgres:///s",
        ])
        .unwrap();
        assert_eq!(
            (a.options.api_domain, a.options.listen, a.options.database),
            (Some("a.example.com"), "127.0.0.1:9000", "postgres:///s")
        );
        let a = args(&["--dry-run", "--deployment", "edge", "--domain", "d.example.com", "--out", "o"]).unwrap();
        assert!(a.dry_run);
        let a = args(&["--deployment", "edge", "--domain", "d.example.com", "--out", "o", "--dry-run"]).unwrap();
        assert!(a.dry_run && a.out == "o");
        for bad in [
            &["--deployment", "edge", "--domain", "d.example.com"][..],
            &["--deployment", "cloud", "--domain", "d.example.com", "--out", "o"],
            &["--deployment", "edge", "--domain", "d.example.com", "--out"],
            &["--deployment", "edge", "--domain", "d.example.com", "--out", "o", "--out", "p"],
            &["--deployment", "edge", "--domain", "d.example.com", "--out", "o", "--force", "x"],
            &["--domain", "d.example.com", "--out", "o"],
            &["--deployment", "edge", "--domain", "d.example.com", "--out", "o", "--dry-run", "--dry-run"],
            &["--deployment", "edge", "--domain", "--dry-run", "--out", "o"],
            &["--deployment", "edge", "--domain", "d.example.com", "--out", "o", "--dry-run", "x"],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn writes_all_files_or_none() {
        let disk = FakeDisk::default();
        let files = [("a", String::from("1")), ("web/b", String::from("2"))];
        write(&disk, Path::new("/out"), &files).unwrap();
        assert_eq!(disk.0.borrow().get(Path::new("/out/web/b")).map(String::as_str), Some("2"));
        let more = [("c", String::from("3")), ("a", String::from("changed"))];
        assert!(write(&disk, Path::new("/out"), &more).unwrap_err().contains("/out/a exists"));
        assert!(!disk.exists(Path::new("/out/c")));
        assert_eq!(disk.0.borrow().get(Path::new("/out/a")).map(String::as_str), Some("1"));
    }

    #[test]
    fn dry_run_lists_the_files_and_writes_nothing() {
        let disk = FakeDisk::default();
        let files = [("a", String::from("1")), ("web/b", String::from("2"))];
        assert_eq!(dry_run(&disk, Path::new("/out"), &files).unwrap(), "write /out/a\nwrite /out/web/b\n");
        assert!(disk.0.borrow().is_empty());
        write(&disk, Path::new("/out"), &files[..1]).unwrap();
        assert!(dry_run(&disk, Path::new("/out"), &files).unwrap_err().contains("/out/a exists"));
        assert_eq!(disk.0.borrow().len(), 1);
    }

    #[test]
    fn dry_run_fails_as_the_real_run() {
        let disk = FakeDisk::default();
        let flags = ["--deployment", "edge", "--domain", "secrets.example.com", "--out", "/out", "--dry-run"];
        let dry = args(&flags).unwrap();
        let listed = run(&disk, &dry).unwrap();
        assert!(listed.starts_with("write /out/server.toml\nwrite /out/secrets-server.service\n"));
        assert!(listed.ends_with("write /out/worker/wrangler.jsonc\n"));
        assert!(disk.0.borrow().is_empty());
        let bad = args(&["--deployment", "edge", "--domain", "localhost", "--out", "/out", "--dry-run"]).unwrap();
        assert!(run(&disk, &bad).unwrap_err().starts_with("--domain must be"));
        let real = Args { dry_run: false, ..dry };
        assert!(run(&disk, &real).unwrap().starts_with("Wrote /out. Next:"));
        assert_eq!(disk.0.borrow().len(), listed.lines().count());
        assert!(run(&disk, &dry).unwrap_err().contains("/out/server.toml exists"));
        assert!(run(&disk, &real).unwrap_err().contains("/out/server.toml exists"));
    }

    #[test]
    fn written_config_loads() {
        for (deployment, api, issuer) in [
            (Deployment::Separate, Some("secrets-api.example.com"), "https://secrets-api.example.com"),
            (Deployment::Edge, None, "https://secrets.example.com"),
            (Deployment::Server, None, "https://secrets.example.com"),
        ] {
            let options = Options {
                deployment,
                domain: "secrets.example.com",
                api_domain: api,
                database: DEFAULT_DATABASE,
                listen: DEFAULT_LISTEN,
            };
            let files = secrets_deploy::setup(&options, "/out").unwrap().files;
            let toml = files.iter().find(|(n, _)| *n == "server.toml").map(|(_, t)| t.as_str()).unwrap();
            let c = config::load(toml, |_| None).unwrap();
            assert_eq!(c.issuer, issuer);
            assert_eq!(c.web_origins, ["https://secrets.example.com"]);
            assert_eq!(c.rp_id, "secrets.example.com");
            assert_eq!(c.database, DEFAULT_DATABASE);
            assert_eq!(c.public_listen.to_string(), DEFAULT_LISTEN);
            assert_ne!(c.client_ip_header, "");
            assert_eq!(c.serve_web_bundle.is_empty(), deployment != Deployment::Server);
            assert_eq!(c.limits, config::LimitsConfig::default());
            let (head, block) = toml.split_once("# [limits]").unwrap();
            let block: Vec<&str> = block.lines().map(|l| l.strip_prefix("# ").unwrap_or(l)).collect();
            let uncommented = format!("{head}[limits]{}", block.join("\n"));
            assert_eq!(config::load(&uncommented, |_| None).unwrap().limits, config::LimitsConfig::default());
        }
    }
}
