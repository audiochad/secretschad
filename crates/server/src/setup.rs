use std::fmt::Write as _;
use std::io;
use std::path::Path;

use secrets_deploy::{BrandOptions, DEFAULT_DATABASE, DEFAULT_LISTEN, Deployment, LOGO_MAX, Logo, MailWorker, Options};

#[derive(Debug, PartialEq, Eq)]
pub struct Args<'a> {
    /// Without the logo, which `run` reads from `logo`.
    pub options: Options<'a>,
    pub logo: Option<&'a str>,
    pub out: &'a str,
    pub dry_run: bool,
}

pub fn args<'a>(flags: &[&'a str]) -> Result<Args<'a>, String> {
    let mut found: [Option<&str>; 10] = [None; 10];
    let names = [
        "--deployment",
        "--domain",
        "--api-domain",
        "--out",
        "--database",
        "--listen",
        "--brand-name",
        "--logo",
        "--accent",
        "--mail-worker",
    ];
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
    let [deployment, domain, api_domain, out, database, listen, brand_name, logo, accent, mail_worker] = found;
    let deployment = deployment.ok_or("missing --deployment")?;
    let mail_worker = match mail_worker {
        Some(name) => Some(MailWorker::parse(name).ok_or("--mail-worker must be in-process or separate")?),
        None => None,
    };
    Ok(Args {
        options: Options {
            deployment: Deployment::parse(deployment).ok_or("--deployment must be separate, edge or server")?,
            domain: domain.ok_or("missing --domain")?,
            api_domain,
            database: database.unwrap_or(DEFAULT_DATABASE),
            listen: listen.unwrap_or(DEFAULT_LISTEN),
            brand: BrandOptions { name: brand_name, logo: None, accent },
            mail_worker,
        },
        logo,
        out: out.ok_or("missing --out")?.trim_end_matches('/'),
        dry_run,
    })
}

pub trait Disk {
    fn exists(&self, path: &Path) -> bool;
    fn create_dir_all(&self, path: &Path) -> io::Result<()>;
    fn write_new(&self, path: &Path, contents: &[u8]) -> io::Result<()>;
    /// At most `max` bytes of the file.
    fn read(&self, path: &Path, max: u64) -> io::Result<Vec<u8>>;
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

    fn write_new(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        use std::io::Write;
        std::fs::OpenOptions::new().write(true).create_new(true).open(path)?.write_all(contents)
    }

    fn read(&self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?.take(max).read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// Generates the files and writes them, or with `--dry-run` lists them. Returns what to print.
pub fn run(disk: &impl Disk, args: &Args<'_>) -> Result<String, String> {
    let bytes = match args.logo {
        Some(path) => Some(disk.read(Path::new(path), LOGO_MAX as u64 + 1).map_err(|_| format!("cannot read {path}"))?),
        None => None,
    };
    let logo = args.logo.zip(bytes.as_deref()).map(|(file_name, bytes)| Logo { file_name, bytes });
    let options = Options { brand: BrandOptions { logo, ..args.options.brand }, ..args.options };
    let plan = secrets_deploy::setup(&options, args.out).map_err(|e| e.to_string())?;
    let out = Path::new(args.out);
    if args.dry_run {
        return dry_run(disk, out, &plan.files);
    }
    write(disk, out, &plan.files)?;
    Ok(plan.next)
}

/// Fails when one of the files exists.
fn check(disk: &impl Disk, out: &Path, files: &[(&str, Vec<u8>)]) -> Result<(), String> {
    match files.iter().find(|(name, _)| disk.exists(&out.join(name))) {
        Some((name, _)) => Err(format!("{} exists; setup never overwrites a file", out.join(name).display())),
        None => Ok(()),
    }
}

/// What `write` would do, one `write PATH` line per file, after the same checks.
fn dry_run(disk: &impl Disk, out: &Path, files: &[(&str, Vec<u8>)]) -> Result<String, String> {
    check(disk, out, files)?;
    let mut lines = String::new();
    for (name, _) in files {
        writeln!(lines, "write {}", out.join(name).display()).map_err(|_| "cannot format")?;
    }
    Ok(lines)
}

/// Writes every file, or none when one of them exists.
pub fn write(disk: &impl Disk, out: &Path, files: &[(&str, Vec<u8>)]) -> Result<(), String> {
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
    struct FakeDisk(RefCell<BTreeMap<PathBuf, Vec<u8>>>);

    impl Disk for FakeDisk {
        fn exists(&self, path: &Path) -> bool {
            self.0.borrow().contains_key(path)
        }

        fn create_dir_all(&self, _: &Path) -> io::Result<()> {
            Ok(())
        }

        fn write_new(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
            if self.0.borrow_mut().insert(path.into(), contents.into()).is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(())
        }

        fn read(&self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
            let files = self.0.borrow();
            let bytes = files.get(path).ok_or(io::ErrorKind::NotFound)?;
            Ok(bytes.iter().copied().take(usize::try_from(max).unwrap()).collect())
        }
    }

    impl FakeDisk {
        fn text(&self, path: &str) -> Option<String> {
            self.0.borrow().get(Path::new(path)).map(|b| String::from_utf8(b.clone()).unwrap())
        }
    }

    fn bytes(files: &[(&'static str, &str)]) -> Vec<(&'static str, Vec<u8>)> {
        files.iter().map(|(n, t)| (*n, t.as_bytes().to_vec())).collect()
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
        let files = bytes(&[("a", "1"), ("web/b", "2")]);
        write(&disk, Path::new("/out"), &files).unwrap();
        assert_eq!(disk.text("/out/web/b").as_deref(), Some("2"));
        let more = bytes(&[("c", "3"), ("a", "changed")]);
        assert!(write(&disk, Path::new("/out"), &more).unwrap_err().contains("/out/a exists"));
        assert!(!disk.exists(Path::new("/out/c")));
        assert_eq!(disk.text("/out/a").as_deref(), Some("1"));
    }

    #[test]
    fn dry_run_lists_the_files_and_writes_nothing() {
        let disk = FakeDisk::default();
        let files = bytes(&[("a", "1"), ("web/b", "2")]);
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
    fn brand_options_reach_the_files() {
        let disk = FakeDisk::default();
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"><path d=\"M0 0h1v1H0z\"/></svg>";
        disk.write_new(Path::new("/in/acme.svg"), svg.as_bytes()).unwrap();
        let flags = [
            "--deployment",
            "server",
            "--domain",
            "secrets.example.com",
            "--out",
            "/out",
            "--brand-name",
            "Example Vault",
            "--logo",
            "/in/acme.svg",
            "--accent",
            "#ffcc00",
        ];
        let a = args(&flags).unwrap();
        assert_eq!(
            (a.options.brand.name, a.options.brand.accent, a.logo),
            (Some("Example Vault"), Some("#ffcc00"), Some("/in/acme.svg"))
        );
        let listed = run(&disk, &Args { dry_run: true, ..args(&flags).unwrap() }).unwrap();
        for line in ["write /out/web/brand.css\n", "write /out/web/brand/logo.svg\n"] {
            assert!(listed.contains(line), "{listed}");
        }
        run(&disk, &a).unwrap();
        assert_eq!(disk.text("/out/web/brand/logo.svg").as_deref(), Some(svg));
        assert!(disk.text("/out/web/brand.css").unwrap().contains("--lime: #ffcc00;"));
        let toml = disk.text("/out/server.toml").unwrap();
        let brand = config::load(&toml, |_| None).unwrap().brand.brand().unwrap();
        assert_eq!((brand.name.as_ref(), brand.colors.lime.to_string().as_str()), ("Example Vault", "#ffcc00"));
        let config = disk.text("/out/web/config.json").unwrap();
        assert!(
            config.contains("\"brand\":{\"css\":true,\"logo\":\"/brand/logo.svg\",\"name\":\"Example Vault\"}"),
            "{config}"
        );
    }

    #[test]
    fn refuses_a_missing_or_bad_logo() {
        let disk = FakeDisk::default();
        disk.write_new(Path::new("/in/bad.svg"), b"<svg onload=\"x()\"/>").unwrap();
        disk.write_new(Path::new("/in/big.png"), &vec![0; LOGO_MAX + 10]).unwrap();
        let with = |logo| {
            let flags = ["--deployment", "edge", "--domain", "secrets.example.com", "--out", "/out", "--logo", logo];
            run(&disk, &args(&flags).unwrap()).unwrap_err()
        };
        assert_eq!(with("/in/missing.svg"), "cannot read /in/missing.svg");
        assert!(with("/in/bad.svg").starts_with("--logo is an SVG file with a script"));
        assert_eq!(with("/in/big.png"), "--logo must be at most 100 KiB");
        assert!(!disk.exists(Path::new("/out/server.toml")));
        for bad in [&["--brand-name", "a<b"][..], &["--accent", "lime"]] {
            let mut flags = vec!["--deployment", "edge", "--domain", "secrets.example.com", "--out", "/out"];
            flags.extend(bad);
            assert!(run(&disk, &args(&flags).unwrap()).unwrap_err().starts_with(bad[0]), "{bad:?}");
        }
        let twice = [
            "--deployment",
            "edge",
            "--domain",
            "d.example.com",
            "--out",
            "o",
            "--accent",
            "#000000",
            "--accent",
            "#ffffff",
        ];
        assert!(args(&twice).is_err());
    }

    #[test]
    fn mail_worker_option_writes_the_units() {
        let base = ["--deployment", "edge", "--domain", "secrets.example.com", "--out", "/out"];
        let with = |extra: &[&'static str]| {
            let mut flags = base.to_vec();
            flags.extend(extra);
            args(&flags)
        };
        assert_eq!(with(&[]).unwrap().options.mail_worker, None);
        assert_eq!(with(&["--mail-worker", "in-process"]).unwrap().options.mail_worker, Some(MailWorker::InProcess));
        for bad in [
            &["--mail-worker", "sidecar"][..],
            &["--mail-worker"],
            &["--mail-worker", "separate", "--mail-worker", "separate"],
        ] {
            assert!(with(bad).is_err(), "{bad:?}");
        }
        let disk = FakeDisk::default();
        let dry = Args { dry_run: true, ..with(&["--mail-worker", "separate"]).unwrap() };
        let listed = run(&disk, &dry).unwrap();
        assert!(listed.starts_with(
            "write /out/server.toml\nwrite /out/secrets-server.service\nwrite /out/secrets-mail.service\n"
        ));
        assert!(disk.0.borrow().is_empty());
        let next = run(&disk, &Args { dry_run: false, ..dry }).unwrap();
        assert!(next.contains("sudo systemctl enable --now secrets-mail"));
        assert!(disk.text("/out/secrets-mail.service").unwrap().contains(" mail-worker\n"));
        assert!(run(&disk, &dry).unwrap_err().contains("/out/server.toml exists"));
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
                brand: BrandOptions::default(),
                mail_worker: None,
            };
            let files = secrets_deploy::setup(&options, "/out").unwrap().files;
            let toml =
                files.iter().find(|(n, _)| *n == "server.toml").map(|(_, t)| std::str::from_utf8(t).unwrap()).unwrap();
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

    #[test]
    fn written_mail_block_loads_with_its_worker() {
        for (worker, expect) in
            [(MailWorker::InProcess, config::Worker::InProcess), (MailWorker::Separate, config::Worker::Separate)]
        {
            let options = Options {
                deployment: Deployment::Edge,
                domain: "secrets.example.com",
                api_domain: None,
                database: DEFAULT_DATABASE,
                listen: DEFAULT_LISTEN,
                brand: BrandOptions::default(),
                mail_worker: Some(worker),
            };
            let files = secrets_deploy::setup(&options, "/out").unwrap().files;
            let toml =
                files.iter().find(|(n, _)| *n == "server.toml").map(|(_, t)| std::str::from_utf8(t).unwrap()).unwrap();
            assert_eq!(config::load(toml, |_| None).unwrap().mail, None, "commented out");
            let (head, rest) = toml.split_once("# [mail]\n").unwrap();
            let (block, tail) = rest.split_once("\n\n").unwrap();
            let block: Vec<&str> = block.lines().map(|l| l.strip_prefix("# ").unwrap_or(l)).collect();
            let uncommented = format!("{head}[mail]\n{}\n\n{tail}", block.join("\n"));
            let mail = config::load(&uncommented, |_| None).unwrap().mail.unwrap();
            assert_eq!((mail.worker, mail.host.as_str()), (expect, "smtp.example.com"));
            assert_eq!(mail.password_file, "/etc/secrets/smtp-password");
        }
    }
}
