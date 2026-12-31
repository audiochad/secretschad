use std::fmt::Write as _;
use std::path::Path;

use crate::args::Command;
use crate::error::Failure;
use crate::show::Opener;

include!(concat!(env!("OUT_DIR"), "/docs.rs"));

fn summary(text: &str) -> &str {
    let line = text.lines().find_map(|l| l.strip_prefix("> **Summary:** "));
    line.or_else(|| text.lines().find_map(|l| l.strip_prefix("# "))).map_or("", |s| s.trim_end_matches('\\'))
}

pub fn list() -> String {
    let mut out = String::from(
        "secrets-chad docs <page>    print a page\nsecrets-chad docs --open    open the wiki in a browser\n\n",
    );
    for (name, text) in PAGES {
        writeln!(out, "{name:<28} {}", summary(text)).ok();
    }
    out
}

pub fn page(name: &str) -> Result<&'static str, Failure> {
    PAGES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
        .ok_or_else(|| Failure::new(5, format!("no page {name}: `secrets-chad docs` lists them")))
}

pub fn open(dir: &Path, browser: &impl Opener) -> Result<String, Failure> {
    if SITE.is_empty() {
        return Err(Failure::new(1, "this build has no site: run scripts/wiki.py build, then build the CLI again"));
    }
    let failed = |_| Failure::new(1, format!("cannot write the site to {}", dir.display()));
    for (path, bytes) in SITE {
        let file = dir.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(failed)?;
        }
        std::fs::write(&file, bytes).map_err(failed)?;
    }
    let index = dir.join("index.html").display().to_string();
    if !browser.open(&index) {
        return Err(Failure::new(1, format!("cannot open a browser: open {index}")));
    }
    Ok(format!("{index}\n"))
}

/// The texts that need no server: the agent guide and the docs.
pub fn reference(command: &Command) -> Result<String, Failure> {
    match command {
        Command::Docs { page: Some(name), .. } => page(name).map(str::to_owned),
        Command::Docs { page: None, open: true } => {
            let dir = std::env::temp_dir().join(concat!("secrets-chad-docs-", env!("CARGO_PKG_VERSION")));
            open(&dir, &crate::adapters::SystemBrowser)
        }
        Command::Docs { page: None, open: false } => Ok(list()),
        Command::Agent => Ok(include_str!("../../../skills/secrets-chad/SKILL.md").to_owned()),
        _ => Err(Failure::new(1, "not a reference command")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_has_a_name_and_text() {
        let text = list();
        for name in
            ["concepts", "interfaces", "operation", "start", "github-actions", "decisions", "001-accounts-on-auth-chad"]
        {
            assert!(text.contains(name), "{name}");
            assert!(!page(name).unwrap().is_empty(), "{name}");
        }
        assert!(text.contains("the model behind secretschad"), "summaries come from the header");
        assert_eq!(page("nothing").unwrap_err().code, 5);
    }

    fn fenced<'a>(text: &'a str, language: &str) -> &'a str {
        let (_, rest) = text.split_once(&format!("```{language}\n")).unwrap();
        rest.split_once("```").unwrap().0
    }

    #[test]
    fn the_sidecar_recipe_shows_the_asset_files() {
        let recipe = page("sidecar").unwrap();
        for (language, file) in [
            ("ini", include_str!("../assets/secrets-sidecar.service")),
            ("dockerfile", include_str!("../assets/sidecar.Dockerfile")),
            ("yaml", include_str!("../assets/compose.yaml")),
        ] {
            assert_eq!(fenced(recipe, language), file, "{language}");
            assert_eq!(recipe.matches(&format!("```{language}\n")).count(), 1, "{language}");
        }
    }
}
