#!/usr/bin/env python3
"""Builds and checks the wiki.

  scripts/wiki.py build [--open]   site in target/wiki (needs mdbook, and npx + Chromium for pictures)
  scripts/wiki.py check            crates in map.md, traits in interfaces.md, headers, index, links
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIKI = ROOT / "docs" / "wiki"
TARGET = ROOT / "target"
SITE = TARGET / "wiki"
STAGE = TARGET / "wiki-src"
PICTURES = TARGET / "wiki-pictures"
REPO = "https://github.com/audiochad/secretschad/blob/main"
MERMAID_CLI = "@mermaid-js/mermaid-cli@12.2.0"
STAGED = ["docs"]
SKIPPED = ["test-vectors"]
TITLE = "secretschad"
SNIPPETS = ROOT / "crates" / "server-app" / "src" / "lib.rs"

THEME = "docs/wiki/theme"
DESIGNCHAD = ROOT.parent / "designchad"
VENDORED = ["tokens.css", "assets/geist-pixel.woff2", "assets/geist-mono.woff2", "assets/font-license.txt"]

BOOK = f"""[book]
title = "{TITLE}"
language = "en"
src = "."

[output.html]
site-url = "/"
default-theme = "light"
preferred-dark-theme = "coal"
additional-css = ["{THEME}/tokens.css", "{THEME}/wiki.css"]
additional-js = ["{THEME}/theme.js"]
no-section-label = true

[output.html.playground]
runnable = false

[output.html.search]
enable = true
"""

INKS = {"cream": "#F6EFD9", "acid": "#D6F440", "black": "#1A1917"}
PAPER = {
    "light": {"sheet": "#FBF5E6", "canvas": "#ECE7D8", "ink": "#1A1917", "quiet": "#5A594E"},
    "dark": {"sheet": "#2A2D29", "canvas": "#1D201F", "ink": "#ECEBD9", "quiet": "#B6B8A9"},
}
SHAPES = ".node rect, .node polygon, .node path, .node circle, rect.actor, .note, .labelBox, .er.entityBox, .er.attributeBoxOdd, .er.attributeBoxEven"


REDIRECT = (
    '<!doctype html><meta charset="utf-8"><title>Redirecting</title>'
    '<meta http-equiv="refresh" content="0; url=docs/wiki/index.html">'
    '<a href="docs/wiki/index.html">docs/wiki/index.html</a>\n'
)
LINK = re.compile(r"\]\(([^)#\s]+)(#[^)\s]*)?\)")
FENCE = re.compile(r"^```mermaid\n(.*?)^```\n", re.S | re.M)


def summary_pages():
    text = (WIKI / "SUMMARY.md").read_text()
    return {m.group(1) for m in LINK.finditer(text)}


def browser():
    for name in (os.environ.get("CHROMIUM"), "chromium", "google-chrome", "chromium-browser"):
        if name and shutil.which(name):
            return shutil.which(name)
    sys.exit("pictures need Chromium: set CHROMIUM")


def mermaid_config(mode):
    p = PAPER[mode]
    ink, black, cream, acid = p["ink"], INKS["black"], INKS["cream"], INKS["acid"]
    variables = {
        "fontFamily": "Geist Mono, monospace", "fontSize": "15px", "background": p["sheet"],
        "primaryColor": cream, "primaryTextColor": black, "primaryBorderColor": black, "lineColor": ink,
        "mainBkg": cream, "nodeBorder": black, "nodeTextColor": black,
        "secondaryColor": acid, "tertiaryColor": p["canvas"], "textColor": ink, "titleColor": ink,
        "clusterBkg": p["canvas"], "clusterBorder": ink, "edgeLabelBackground": p["sheet"],
        "actorBkg": cream, "actorBorder": black, "actorTextColor": black, "actorLineColor": p["quiet"],
        "signalColor": ink, "signalTextColor": ink, "labelBoxBkgColor": acid, "labelBoxBorderColor": black,
        "labelTextColor": black, "loopTextColor": ink, "noteBkgColor": acid, "noteTextColor": black,
        "noteBorderColor": black, "sequenceNumberColor": black,
        "attributeBackgroundColorOdd": p["sheet"], "attributeBackgroundColorEven": p["canvas"],
    }
    css = (f"{SHAPES} {{ stroke-width: 2px !important; }} "
           f".node rect, .node path, rect.actor, .note, .er.entityBox {{ filter: drop-shadow(3px 3px 0 {black}); }} "
           f".cluster rect {{ stroke-width: 2px !important; stroke-dasharray: 0; }} "
           f".node .label text, .node .label tspan {{ fill: {black} !important; }}")
    return {"theme": "base", "themeVariables": variables, "themeCSS": css, "htmlLabels": False,
            "flowchart": {"curve": "linear", "htmlLabels": False}}


def render(source, chrome, mode):
    digest = hashlib.sha256((json.dumps(mermaid_config(mode)) + source).encode()).hexdigest()[:16]
    out = PICTURES / f"{digest}.svg"
    if not out.exists():
        PICTURES.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            src, cfg, conf = Path(tmp, "in.mmd"), Path(tmp, "puppeteer.json"), Path(tmp, "mermaid.json")
            src.write_text(source)
            cfg.write_text(json.dumps({"executablePath": chrome}))
            conf.write_text(json.dumps(mermaid_config(mode)))
            fonts = Path(tmp, "fonts.conf")
            fonts.write_text(f'<?xml version="1.0"?><fontconfig><include ignore_missing="yes">/etc/fonts/fonts.conf</include>'
                             f'<dir>{ROOT / THEME / "assets"}</dir><cachedir>{tmp}</cachedir></fontconfig>')
            env = dict(os.environ, PUPPETEER_SKIP_DOWNLOAD="1", FONTCONFIG_FILE=str(fonts))
            cmd = ["npx", "-y", MERMAID_CLI, "-q", "-i", str(src), "-o", str(out), "-b", "transparent",
                   "-c", str(conf), "-p", str(cfg), "-I", f"m{digest}"]
            done = subprocess.run(cmd, env=env, capture_output=True, text=True)
            if done.returncode != 0:
                sys.exit(f"mermaid failed for:\n{source}\n{done.stderr[-2000:]}")
    svg = out.read_text()
    svg = svg[svg.index("<svg"):]
    return digest, " ".join(line.strip() for line in svg.splitlines() if line.strip())


def stage_page(path, rendered, pages, chrome):
    rel = path.relative_to(STAGE)
    text = path.read_text()

    def picture(m):
        parts = []
        for mode in PAPER:
            digest, svg = render(m.group(1), chrome, mode)
            rendered.add(digest)
            parts.append(f'<div class="picture picture-{mode}" role="img" aria-label="diagram">{svg}</div>')
        return ("\n".join(parts) + "\n\n"
                f"<details><summary>The picture as text</summary>\n\n```text\n{m.group(1)}```\n\n</details>\n")

    def link(m):
        target, anchor = m.group(1), m.group(2) or ""
        if "://" in target or target.startswith("mailto:"):
            return m.group(0)
        resolved = os.path.normpath(os.path.join(os.path.dirname(str(rel)), target))
        if resolved in pages:
            if os.path.basename(target) == "README.md":
                return f"]({target[:-len('README.md')]}index.md{anchor})"
            return m.group(0)
        return f"]({REPO}/{resolved}{anchor})"

    text = FENCE.sub(picture, text)
    path.write_text(LINK.sub(link, text))


def build(open_it):
    if not shutil.which("mdbook"):
        sys.exit("needs mdbook 0.5.4: cargo install --locked mdbook@0.5.4")
    shutil.rmtree(STAGE, ignore_errors=True)
    STAGE.mkdir(parents=True)
    for name in STAGED:
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, STAGE / name, ignore=shutil.ignore_patterns(*SKIPPED))
        else:
            shutil.copy(src, STAGE / name)
    shutil.copy(WIKI / "SUMMARY.md", STAGE / "SUMMARY.md")
    (STAGE / "book.toml").write_text(BOOK)
    pages, rendered, chrome = summary_pages(), set(), None
    for path in sorted(STAGE.rglob("*.md")):
        if path.name != "SUMMARY.md":
            if chrome is None and "```mermaid" in path.read_text():
                chrome = browser()
            stage_page(path, rendered, pages, chrome)
    shutil.rmtree(SITE, ignore_errors=True)
    subprocess.run(["mdbook", "build", str(STAGE), "-d", str(SITE)], check=True)
    (SITE / "index.html").write_text(REDIRECT)
    print(f"{SITE / 'index.html'} ({len(rendered)} pictures)")
    if open_it:
        webbrowser.open((SITE / "index.html").as_uri())


def design_drift():
    if not DESIGNCHAD.is_dir():
        return []
    return [f"{THEME}/{name}: differs from ../designchad/{name}: copy it again" for name in VENDORED
            if (DESIGNCHAD / name).read_bytes() != (ROOT / THEME / name).read_bytes()]


def manifests():
    return sorted([*(ROOT / "crates").glob("*/Cargo.toml"), ROOT / "xtask" / "Cargo.toml"])


def crates():
    for toml in manifests():
        if "target" in toml.parts:
            continue
        m = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', toml.read_text(), re.M | re.S)
        if m:
            yield m.group(1)


def traits():
    for toml in manifests():
        for rs in sorted((toml.parent / "src").rglob("*.rs")):
            yield from re.findall(r"^pub trait (\w+)", rs.read_text(), re.M)


def check():
    errors = design_drift()
    read = lambda name: (WIKI / name).read_text()
    for crate in crates():
        if f"`{crate}`" not in read("map.md"):
            errors.append(f"map.md: crate `{crate}` is missing")
    for trait in sorted(set(traits())):
        if f"`{trait}`" not in read("interfaces.md"):
            errors.append(f"interfaces.md: trait `{trait}` is missing")
    pages = summary_pages()
    index = read("INDEX.md")
    snippets = SNIPPETS.read_text()
    for page in sorted(WIKI.glob("*.md")):
        if page.name in ("SUMMARY.md", "INDEX.md"):
            continue
        text = page.read_text()
        rel = f"docs/wiki/{page.name}"
        if not text.split("\n", 3)[2].startswith("> **Summary:**"):
            errors.append(f"{rel}: the header must start with '> **Summary:**' on line 3")
        lead = text.split("\n## ", 1)[0].split("\n\n", 2)
        if len(lead) < 3 or not lead[2].strip() or lead[2].lstrip().startswith(("#", ">", "|", "```")):
            errors.append(f"{rel}: a lead paragraph must follow the header")
        if f"({page.name})" not in index:
            errors.append(f"INDEX.md: {page.name} is missing")
        if rel not in pages:
            errors.append(f"SUMMARY.md: {rel} is missing")
        if "```rust" in text and f'"../../../docs/wiki/{page.name}"' not in snippets:
            errors.append(f"{SNIPPETS.relative_to(ROOT)}: {rel} has Rust code but is not compiled")
    sources = [ROOT / "README.md", ROOT / "AGENTS.md"]
    for folder in ("docs", "skills"):
        sources += sorted((ROOT / folder).rglob("*.md"))
    for src in sources:
        for m in LINK.finditer(src.read_text()):
            target = m.group(1)
            if "://" in target or target.startswith("mailto:") or src.name == "SUMMARY.md" or "{" in target:
                continue
            if not (src.parent / target).exists():
                errors.append(f"{src.relative_to(ROOT)}: broken link {target}")
    for e in errors:
        print(e)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["build"]:
        build("--open" in args)
    elif args[:1] == ["check"]:
        check()
    else:
        sys.exit(__doc__)
