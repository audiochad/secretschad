use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::effects::{Change, Effects};
use crate::error::Failure;

type Result<T> = std::result::Result<T, Failure>;

fn io(path: &Path, what: &str) -> Failure {
    Failure::new(1, format!("cannot {what} {}", path.display()))
}

pub fn read_optional(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(io(path, "read")),
    }
}

pub fn write_private(path: &Path, text: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| io(path, "write"))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", secrets_core::encoding::b64_encode(&suffix)));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options
        .open(&tmp)
        .and_then(|mut f| f.write_all(text).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        fs::remove_file(&tmp).ok();
        return Err(io(path, "write"));
    }
    Ok(())
}

pub fn read_private(path: &Path) -> Result<Option<Zeroizing<String>>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path)
            && meta.permissions().mode() & 0o077 != 0
        {
            return Err(Failure::new(1, format!("{} must not be readable by others (chmod 600)", path.display())));
        }
    }
    Ok(read_optional(path)?.map(Zeroizing::new))
}

/// A device credential file may be read by its group, and by nobody else; only its owner may write it.
pub const fn device_file_mode_ok(mode: u32) -> bool {
    mode & 0o027 == 0
}

/// The credential in the file of `SECRETS_DEVICE_FILE`.
pub fn read_device_file(path: &Path) -> Result<Zeroizing<String>> {
    use std::io::Read as _;
    let shown = path.display();
    let unreadable = || Failure::new(2, format!("cannot read SECRETS_DEVICE_FILE {shown}"));
    let not_file = || Failure::new(2, format!("SECRETS_DEVICE_FILE {shown} is not a regular file"));
    if !fs::metadata(path).map_err(|_| unreadable())?.is_file() {
        return Err(not_file());
    }
    let file = fs::File::open(path).map_err(|_| unreadable())?;
    let meta = file.metadata().map_err(|_| unreadable())?;
    if !meta.is_file() {
        return Err(not_file());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !device_file_mode_ok(meta.permissions().mode()) {
            return Err(Failure::new(
                2,
                format!(
                    "SECRETS_DEVICE_FILE {shown} must not be writable by its group or usable by others (chmod 600)"
                ),
            ));
        }
    }
    let size = usize::try_from(meta.len()).unwrap_or(0).min(64 * 1024);
    let mut text = Zeroizing::new(String::with_capacity(size + 1));
    file.take(64 * 1024)
        .read_to_string(&mut text)
        .map_err(|_| Failure::new(2, format!("SECRETS_DEVICE_FILE {shown} is not UTF-8 text")))?;
    Ok(text)
}

#[derive(Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub default_host: String,
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, HostConfig>,
}

impl Config {
    /// Every host as its canonical key. A login saved under another spelling of a host (`https://`, upper case, a
    /// trailing `/`) is found under the canonical key; where two spellings name one host, the canonical one wins.
    fn canonical(self) -> Self {
        let key = |h: &str| secrets_client::api::host_key(h).unwrap_or_else(|_| h.to_owned());
        let (exact, other): (Vec<_>, Vec<_>) = self.hosts.into_iter().partition(|(h, _)| key(h) == *h);
        let hosts = other.into_iter().chain(exact).map(|(h, entry)| (key(&h), entry)).collect();
        Self { default_host: key(&self.default_host), hosts }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub issuer: String,
    pub device: String,
}

pub struct Store<'a> {
    root: PathBuf,
    effects: &'a Effects,
}

impl<'a> Store<'a> {
    pub fn new(env: &impl Fn(&str) -> Option<String>, effects: &'a Effects) -> Result<Self> {
        let root = if let Some(d) = env("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
            PathBuf::from(d)
        } else if cfg!(target_os = "macos") {
            PathBuf::from(env("HOME").unwrap_or_default()).join("Library/Application Support")
        } else if cfg!(windows) {
            PathBuf::from(env("APPDATA").unwrap_or_default())
        } else {
            PathBuf::from(env("HOME").unwrap_or_default()).join(".config")
        };
        if !root.is_absolute() {
            return Err(Failure::new(1, "cannot find the configuration directory (set HOME or XDG_CONFIG_HOME)"));
        }
        Ok(Self { root: root.join("secrets-chad"), effects })
    }

    fn ensure(&self, sub: &str) -> Result<PathBuf> {
        let dir = self.root.join(sub);
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).map_err(|_| io(&dir, "create"))?;
        Ok(dir)
    }

    pub fn config(&self) -> Result<Config> {
        let path = self.root.join("config.toml");
        match read_optional(&path)? {
            Some(t) => toml::from_str::<Config>(&t).map(Config::canonical).map_err(|_| io(&path, "parse")),
            None => Ok(Config::default()),
        }
    }

    fn put(&self, sub: &str, name: &str, text: &[u8]) -> Result<()> {
        if self.effects.allow([Change::Write(self.root.join(sub).join(name).display().to_string())]) {
            write_private(&self.ensure(sub)?.join(name), text)?;
        }
        Ok(())
    }

    pub fn save_config(&self, config: &Config) -> Result<()> {
        let text = toml::to_string(config).map_err(|_| io(&self.root.join("config.toml"), "write"))?;
        self.put("", "config.toml", text.as_bytes())
    }

    pub fn device(&self, device: &str) -> Result<Option<Zeroizing<String>>> {
        read_private(&self.root.join("devices").join(format!("{device}.key")))
    }

    pub fn save_device(&self, device: &str, credential: &str) -> Result<()> {
        self.put("devices", &format!("{device}.key"), credential.as_bytes())
    }

    pub fn remove_device(&self, device: &str) -> Result<()> {
        self.effects.remove(&self.root.join("devices").join(format!("{device}.key")))
    }

    fn pins_path(issuer: &str, dir: &Path) -> PathBuf {
        let safe: String =
            issuer.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '_' }).collect();
        dir.join(format!("{safe}.pins.json"))
    }

    pub fn pins(&self, issuer: &str) -> Result<secrets_client::Pins> {
        let path = Self::pins_path(issuer, &self.root.join("state"));
        match read_optional(&path)? {
            Some(t) => serde_json::from_str(&t).map_err(|_| Failure::new(6, format!("{} is damaged", path.display()))),
            None => Ok(secrets_client::Pins::default()),
        }
    }

    /// Pins record what was read. A dry run keeps none.
    pub fn save_pins(&self, issuer: &str, pins: &secrets_client::Pins) -> Result<()> {
        if self.effects.dry() {
            return Ok(());
        }
        let path = Self::pins_path(issuer, &self.ensure("state")?);
        let text = serde_json::to_vec(pins).map_err(|_| io(&path, "write"))?;
        write_private(&path, &text)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectFile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub env: String,
    /// Names that the program needs, for `check`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
}

pub const PROJECT_FILE: &str = ".secrets.toml";

pub fn project_file(start: &Path) -> Result<ProjectFile> {
    for dir in start.ancestors() {
        let path = dir.join(PROJECT_FILE);
        if let Some(text) = read_optional(&path)? {
            return toml::from_str(&text).map_err(|_| io(&path, "parse"));
        }
    }
    Ok(ProjectFile::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins_saved_under_another_spelling_are_found_under_the_canonical_key() {
        let entry = |device: &str| HostConfig { issuer: "https://a.example.com".into(), device: device.into() };
        let config = Config {
            default_host: "HTTPS://A.example.com/".into(),
            hosts: [
                ("https://a.example.com/".to_owned(), entry("old")),
                ("a.example.com".to_owned(), entry("new")),
                ("https://b.example.com".to_owned(), entry("b")),
                ("http://localhost:8470/".to_owned(), entry("local")),
                ("not a host".to_owned(), entry("kept")),
            ]
            .into(),
        }
        .canonical();
        assert_eq!(config.default_host, "a.example.com");
        let keys: Vec<(&str, &str)> = config.hosts.iter().map(|(h, e)| (h.as_str(), e.device.as_str())).collect();
        assert_eq!(
            keys,
            [
                ("a.example.com", "new"),
                ("b.example.com", "b"),
                ("http://localhost:8470", "local"),
                ("not a host", "kept")
            ]
        );
    }

    #[test]
    fn a_device_file_is_private_or_read_by_its_group() {
        for mode in [0o600, 0o400, 0o640, 0o440, 0o100_600] {
            assert!(device_file_mode_ok(mode), "{mode:o}");
        }
        for mode in [0o604, 0o602, 0o601, 0o660, 0o644, 0o666] {
            assert!(!device_file_mode_ok(mode), "{mode:o}");
        }
    }
}
