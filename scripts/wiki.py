#!/usr/bin/env python3
"""Builds and checks the wiki.

  scripts/wiki.py build [--open]   site of the working tree in target/wiki (needs mdbook, and npx + Chromium for pictures)
  scripts/wiki.py site             site of the releases in target/wiki: the newest at /, each kept one at /<tag>/
  scripts/wiki.py check            crates in map.md, traits in interfaces.md, headers, index, links

`site` takes the pages of each release tag and the theme and this script from the working tree. It keeps the newest
release of each minor version (a release beats its pre-releases) and writes versions.json for the version menu. The
newest stable release is at /; with no stable release, the newest pre-release.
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
REPO = "https://github.com/audiochad/secretschad/blob"
MERMAID_CLI = "@mermaid-js/mermaid-cli@12.2.0"
STAGED = ["docs"]
SKIPPED = ["test-vectors"]
TITLE = "secretschad"
SNIPPETS = ROOT / "crates" / "server-app" / "src" / "lib.rs"

THEME = "docs/wiki/theme"
DESIGN = os.environ.get("DESIGN_SOURCE")
VENDORED = ["tokens.css", "assets/geist-pixel.woff2", "assets/geist-mono.woff2", "assets/font-license.txt"]
# mdBook puts its theme class on <html> before the first paint; theme.js sets data-theme only after the page.
DARK = "[data-theme=dark] {"
DARK_EARLY = "[data-theme=dark], html.coal, html.navy, html.ayu {"
RELEASE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


def book(site_url):
    return f"""[book]
title = "{TITLE}"
language = "en"
src = "."

[output.html]
site-url = "{site_url}"
default-theme = "light"
preferred-dark-theme = "coal"
additional-css = ["{THEME}/tokens.css", "{THEME}/wiki.css"]
additional-js = ["{THEME}/theme.js", "{THEME}/versions.js"]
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


def digest(source, mode):
    return hashlib.sha256((json.dumps(mermaid_config(mode)) + source).encode()).hexdigest()[:16]


def render_all(sources):
    """Renders the missing pictures with one mermaid-cli run (one browser) per mode."""
    for mode in PAPER:
        missing = sorted({s for s in sources if not (PICTURES / f"{digest(s, mode)}.svg").exists()})
        if not missing:
            continue
        PICTURES.mkdir(parents=True, exist_ok=True)
        chrome = browser()
        with tempfile.TemporaryDirectory() as tmp:
            src, cfg, conf = Path(tmp, "in.md"), Path(tmp, "puppeteer.json"), Path(tmp, "mermaid.json")
            src.write_text("".join(f"```mermaid\n{s}```\n\n" for s in missing))
            cfg.write_text(json.dumps({"executablePath": chrome}))
            conf.write_text(json.dumps(mermaid_config(mode)))
            fonts = Path(tmp, "fonts.conf")
            fonts.write_text(f'<?xml version="1.0"?><fontconfig><include ignore_missing="yes">/etc/fonts/fonts.conf</include>'
                             f'<dir>{ROOT / THEME / "assets"}</dir><cachedir>{tmp}</cachedir></fontconfig>')
            env = dict(os.environ, PUPPETEER_SKIP_DOWNLOAD="1", FONTCONFIG_FILE=str(fonts))
            cmd = ["npx", "-y", MERMAID_CLI, "-q", "-i", str(src), "-o", str(Path(tmp, "out.md")), "-b", "transparent",
                   "-c", str(conf), "-p", str(cfg), "-I", "picturexidx"]
            done = subprocess.run(cmd, env=env, capture_output=True, text=True)
            if done.returncode != 0:
                sys.exit(f"mermaid failed ({mode}):\n{done.stderr[-2000:]}")
            for i, source in enumerate(missing, 1):
                d = digest(source, mode)
                svg = Path(tmp, f"out-{i}.svg").read_text().replace("picturexidx", f"m{d}")
                (PICTURES / f"{d}.svg").write_text(svg)


def picture_svg(source, mode):
    svg = (PICTURES / f"{digest(source, mode)}.svg").read_text()
    svg = svg[svg.index("<svg"):]
    return " ".join(line.strip() for line in svg.splitlines() if line.strip())


def summary_pages(wiki=WIKI):
    text = (wiki / "SUMMARY.md").read_text()
    return {m.group(1) for m in LINK.finditer(text)}


def stage(src_root, stage_dir):
    """Copies the pages of src_root and the theme of the working tree, and returns the pages to build."""
    shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True)
    for name in STAGED:
        src = src_root / name
        if src.is_dir():
            shutil.copytree(src, stage_dir / name, ignore=shutil.ignore_patterns(*SKIPPED))
        elif src.exists():
            shutil.copy(src, stage_dir / name)
    shutil.copy(src_root / "docs" / "wiki" / "SUMMARY.md", stage_dir / "SUMMARY.md")
    shutil.rmtree(stage_dir / THEME, ignore_errors=True)
    shutil.copytree(ROOT / THEME, stage_dir / THEME)
    tokens = stage_dir / THEME / "tokens.css"
    text = tokens.read_text()
    if text.count(DARK) != 1:
        sys.exit(f"{THEME}/tokens.css: expected one '{DARK}' rule")
    tokens.write_text(text.replace(DARK, DARK_EARLY))
    return [p for p in sorted(stage_dir.rglob("*.md")) if p.name != "SUMMARY.md"]


def fences(pages):
    return {s for p in pages for s in FENCE.findall(p.read_text())}


def stage_page(path, stage_dir, pages, ref):
    rel = path.relative_to(stage_dir)

    def picture(m):
        parts = [f'<div class="picture picture-{mode}" role="img" aria-label="diagram">{picture_svg(m.group(1), mode)}</div>'
                 for mode in PAPER]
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
        return f"]({REPO}/{ref}/{resolved}{anchor})"

    text = FENCE.sub(picture, path.read_text())
    path.write_text(LINK.sub(link, text))


def mdbook(stage_dir, pages, out, site_url, ref):
    summary = summary_pages(stage_dir)
    for path in pages:
        stage_page(path, stage_dir, summary, ref)
    (stage_dir / "book.toml").write_text(book(site_url))
    shutil.rmtree(out, ignore_errors=True)
    subprocess.run(["mdbook", "build", str(stage_dir), "-d", str(out)], check=True, stdout=subprocess.DEVNULL)
    (out / "index.html").write_text(REDIRECT)


def need_mdbook():
    if not shutil.which("mdbook"):
        sys.exit("needs mdbook 0.5.4: cargo install --locked mdbook@0.5.4")


def build(open_it):
    need_mdbook()
    pages = stage(ROOT, STAGE)
    sources = fences(pages)
    render_all(sources)
    mdbook(STAGE, pages, SITE, "/", "main")
    print(f"{SITE / 'index.html'} ({len(sources)} pictures)")
    if open_it:
        webbrowser.open((SITE / "index.html").as_uri())


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout


def order(tag):
    major, minor, patch, pre = RELEASE.match(tag).groups()
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (int(major), int(minor), int(patch), 0 if pre else 1, ids)


def releases():
    """The tags to publish, newest first, and the one for /."""
    tags = [t for t in git("tag", "--list", "v*").split() if RELEASE.match(t)]
    tags = [t for t in tags if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{t}:docs/wiki/SUMMARY.md"],
                                              capture_output=True).returncode == 0]
    if not tags:
        sys.exit("no release tag has docs/wiki")
    kept = {}
    for tag in tags:
        minor = order(tag)[:2]
        if minor not in kept or order(tag) > order(kept[minor]):
            kept[minor] = tag
    kept = sorted(kept.values(), key=order, reverse=True)
    stable = [t for t in kept if "-" not in t]
    return kept, (stable or kept)[0]


def export(tag, into):
    shutil.rmtree(into, ignore_errors=True)
    into.mkdir(parents=True)
    paths = [p for p in STAGED if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{tag}:{p}"],
                                                  capture_output=True).returncode == 0]
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", tag, *paths], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(into)], input=archive, check=True)


def site():
    need_mdbook()
    kept, newest = releases()
    work = TARGET / "wiki-versions"
    shutil.rmtree(work, ignore_errors=True)
    builds = []
    for tag in kept:
        export(tag, work / "src" / tag)
        for name, url in ([("root", "/")] if tag == newest else []) + [(tag, f"/{tag}/")]:
            stage_dir = work / "stage" / name
            builds.append((stage_dir, stage(work / "src" / tag, stage_dir), url, tag))
    sources = set().union(*(fences(pages) for _, pages, _, _ in builds))
    render_all(sources)
    shutil.rmtree(SITE, ignore_errors=True)
    for stage_dir, pages, url, tag in builds:
        out = SITE if url == "/" else work / "out" / tag
        mdbook(stage_dir, pages, out, url, tag)
    for tag in kept:
        shutil.copytree(work / "out" / tag, SITE / tag)
    versions = {"newest": newest, "versions": [{"version": t, "path": "/" if t == newest else f"/{t}/",
                                                "prerelease": "-" in t} for t in kept]}
    (SITE / "versions.json").write_text(json.dumps(versions, indent=1) + "\n")
    print(f"{SITE}: / is {newest}; {', '.join(kept)} ({len(sources)} pictures)")


def design_drift():
    """With DESIGN_SOURCE, the folder of the design files: they are the same as the copies here."""
    if not DESIGN:
        return []
    return [f"{THEME}/{name}: differs from $DESIGN_SOURCE/{name}: copy it again" for name in VENDORED
            if Path(DESIGN, name).read_bytes() != (ROOT / THEME / name).read_bytes()]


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
    elif args[:1] == ["site"]:
        site()
    elif args[:1] == ["check"]:
        check()
    else:
        sys.exit(__doc__)
