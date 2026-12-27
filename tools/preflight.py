"""Check release files, repository structure, translations and documentation offline."""

import argparse
import re
import sys
from functools import cache
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlsplit

LINK = re.compile(
    r"\[([^\]]*)\]\(\s*(<[^>]+>|(?:[^\s()]|\([^()]*\))+)"
    r"""(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)"""
)
REFERENCE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
HTML_LINK = re.compile(r"""<(?:a|img)\s+[^>]*?\b(?:href|src)=["']([^"']+)["']""", re.IGNORECASE)
TOP_LEVEL = {"apps", "crates", "deploy", "docs", "proto", "tests", "tools"}
LEGACY_DIRS = {"web", "desktop", "lab", "p0"}
GENERATED_DIRS = {"out", "target", "node_modules", "dist", "test-results", "__pycache__"}
STRUCTURE = (
    "DESIGN.md",
    "README.zh-CN.md",
    "apps/web/README.md",
    "apps/web/src/app/main.tsx",
    "apps/web/src/i18n/index.ts",
    "apps/desktop/README.md",
    "apps/desktop/nsh.json",
    "apps/desktop/src/app/App.tsx",
    "apps/desktop/src/i18n/index.ts",
    "apps/openwrt/README.md",
    "apps/android/README.md",
    "crates/meshtern/src/api/mod.rs",
    "crates/meshtern/src/control/mod.rs",
    "crates/meshtern/src/domain/mod.rs",
    "crates/meshtern/src/domain/rbac.rs",
    "crates/meshtern/src/domain/satellites.rs",
    "crates/meshtern/src/engine/mod.rs",
    "crates/meshtern/src/infra/mod.rs",
    "crates/meshtern/src/infra/schema.sql",
    "deploy/Dockerfile",
    "deploy/compose.yaml",
    "docs/archive/p0/run.sh",
    "docs/archive/p0/lab.py",
    "docs/design/desktop.md",
    "docs/deployment.md",
    "docs/roadmap.md",
    "proto/control.proto",
    "tests/lab/mesh.py",
)
STRING = r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"""
COMMENT = r"//[^\n]*|/\*[\s\S]*?\*/"
ENTRY = re.compile(rf"""(\w+|"[^"]+"|'[^']+')\s*:\s*({STRING})\s*(?:,|(?=\}}))""")
GAP = rf"(?:\s|{COMMENT})*"
SKIP = re.compile(GAP)
LEGACY = re.compile(
    rf"{COMMENT}|{STRING}|(?P<call>\bt{GAP}\({GAP}{STRING}{GAP},{GAP}{STRING}{GAP},?{GAP}\))"
)


def dictionary(path):
    if not path.is_file():
        raise ValueError("missing dictionary")
    source = path.read_text(encoding="utf-8-sig")
    block = re.search(r"export\s+const\s+\w+[^=]*=\s*\{", source)
    if not block:
        raise ValueError("expected a flat exported message dictionary")
    entries = {}
    pos = block.end()
    while True:
        pos = SKIP.match(source, pos).end()
        if source.startswith("}", pos):
            break
        match = ENTRY.match(source, pos)
        if not match:
            line = source.count("\n", 0, pos) + 1
            raise ValueError(f"line {line}: expected a string message")
        key = match[1].strip("\"'")
        if key in entries:
            raise ValueError(f"duplicate key {key}")
        entries[key] = set(re.findall(r"\{(\w+)\}", match[2], re.ASCII))
        pos = match.end()
    if not entries:
        raise ValueError("empty dictionary")
    return entries


def check_i18n(root, app):
    src = root / "apps" / app / "src"
    errors = []
    dictionaries = []
    for locale in ("zh-CN", "en-US"):
        path = src / "i18n" / f"{locale}.ts"
        try:
            dictionaries.append(dictionary(path))
        except ValueError as error:
            errors.append(f"{path.relative_to(root).as_posix()}: {error}")
    if len(dictionaries) == 2:
        zh, en = dictionaries
        for kind, keys in (("missing", zh.keys() - en.keys()), ("extra", en.keys() - zh.keys())):
            if keys:
                errors.append(f"en-US {kind} keys: {', '.join(sorted(keys))}")
        for key in sorted(zh.keys() & en.keys()):
            if zh[key] != en[key]:
                errors.append(f"{key} placeholders: zh-CN={sorted(zh[key])}, en-US={sorted(en[key])}")

    for path in sorted(src.rglob("*")):
        if path.suffix not in {".ts", ".tsx", ".js", ".jsx"}:
            continue
        source = path.read_text(encoding="utf-8-sig")
        for match in LEGACY.finditer(source):
            if match["call"]:
                line = source.count("\n", 0, match.start()) + 1
                errors.append(f"{path.relative_to(root).as_posix()}:{line}: legacy two-string t() call")
    return [len(entries) for entries in dictionaries], errors


def markdown_lines(path):
    fence = ""
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if fence:
            if re.fullmatch(r" {0,3}" + fence + fence[0] + r"*\s*", line):
                fence = ""
            continue
        if opening := re.match(r"^ {0,3}(`{3,}|~{3,})", line):
            fence = opening[1]
            continue
        yield number, line


@cache
def anchors(path):
    result = set()
    previous = ""
    for _, line in markdown_lines(path):
        heading = re.match(r"^ {0,3}#{1,6}\s+(.+)", line)
        if not heading and not (previous and re.fullmatch(r" {0,3}(?:=+|-+)\s*", line)):
            previous = line.strip()
            continue
        title = re.sub(r"\s+#+\s*$", "", heading[1]) if heading else previous
        previous = ""
        text = re.sub(r"<[^>]+>", "", LINK.sub(r"\1", title))
        base = re.sub(r"[^\w -]", "", unescape(text).strip().lower()).replace(" ", "-")
        slug = base
        suffix = 0
        while slug in result:
            suffix += 1
            slug = f"{base}-{suffix}"
        result.add(slug)
    return result


def check_links(root, documents):
    count = 0
    broken = []
    for path in documents:
        for number, line in markdown_lines(path):
            line = re.sub(r"`[^`]*`", "", line)
            links = [match[2] for match in LINK.finditer(line)]
            links.extend(HTML_LINK.findall(line))
            if definition := REFERENCE.match(line):
                links.append(definition[1])
            for link in links:
                url = urlsplit(link.strip("<>"))
                if url.scheme or url.netloc:
                    continue
                count += 1
                name = unquote(url.path)
                parent = root if name.startswith("/") else path.parent
                target = parent / name.lstrip("/") if name else path
                location = f"{path.relative_to(root).as_posix()}:{number}"
                if not target.exists():
                    broken.append(f"{location} missing target: {link}")
                    continue
                if not url.fragment or target.suffix.lower() != ".md":
                    continue
                if unquote(url.fragment) not in anchors(target.resolve()):
                    broken.append(f"{location} missing anchor: {link}")
    return count, broken


def has_file(root, patterns):
    return any(path.is_file() for pattern in patterns for path in root.glob(pattern))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--snapshot", type=Path, help="Check staged files against the source root")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--skip-license", dest="strict_license", action="store_false", help="Local checks only")
    mode.add_argument("--strict-license", action="store_true", help="Require license and notices (default)")
    parser.set_defaults(strict_license=True)
    args = parser.parse_args()
    root = args.root.resolve()
    results = []

    def report(passed, label):
        results.append(passed)
        print("PASS" if passed else "FAIL", label)

    compliance = [("LICENSE", "LICENSE.*"), ("NOTICE", "THIRD_PARTY_NOTICES*")]
    required = [("README.md",)] + (compliance if args.strict_license else [])
    if not args.strict_license:
        print("SKIP Release compliance (LICENSE and NOTICE)")
    for patterns in required:
        label = " or ".join(patterns)
        present = has_file(root, patterns)
        report(present, label if present else f"Release blocked: missing {label}")

    directories = {path.name for path in root.glob("*") if not path.name.startswith(".") and path.is_dir()}
    missing_dirs = TOP_LEVEL - directories
    legacy_dirs = directories & LEGACY_DIRS
    unexpected = directories - TOP_LEVEL - LEGACY_DIRS - GENERATED_DIRS
    report(
        not (missing_dirs or legacy_dirs or unexpected),
        f"Top-level structure: {len(TOP_LEVEL)} required directories, {len(missing_dirs)} missing, "
        f"{len(legacy_dirs)} legacy, {len(unexpected)} unexpected",
    )
    for name in sorted(missing_dirs):
        print(f"  Missing directory: {name}/")
    for name in sorted(legacy_dirs):
        print(f"  Legacy top-level directory: {name}/")
    for name in sorted(unexpected):
        print(f"  Unexpected top-level directory: {name}/")

    missing = [name for name in STRUCTURE if not (root / name).is_file()]
    report(not missing, f"Structure: {len(STRUCTURE)} required files, {len(missing)} missing")
    for name in missing:
        print(f"  Missing: {name}")

    for app in ("web", "desktop"):
        counts, errors = check_i18n(root, app)
        report(not errors, f"i18n {app}: keys per locale={counts}, errors={len(errors)}")
        for error in errors:
            print(f"  {error}")

    readmes = [root / "README.md", root / "README.zh-CN.md"]
    readmes.extend(root / name for name in STRUCTURE if name.endswith("/README.md"))
    docs = [path for path in (root / "docs").rglob("*") if "__pycache__" not in path.parts and path.is_file()]
    specs = (root / ".trellis/spec").rglob("*.md")
    documents = sorted(
        path for path in [root / "AGENTS.md", root / "DESIGN.md", *readmes, *docs, *specs]
        if path.suffix.lower() == ".md" and path.is_file()
    )
    count, broken = check_links(root, documents)
    report(not broken, f"Markdown: files={len(documents)}, local links={count}, broken={len(broken)}")
    for error in broken:
        print(f"  {error}")

    if args.snapshot:
        expected = [path.relative_to(root) for path in [*readmes[1:], *docs] if path.is_file()]
        missing = [path.as_posix() for path in sorted(expected) if not (args.snapshot / path).is_file()]
        for patterns in required:
            if not has_file(args.snapshot, patterns):
                missing.append(" or ".join(patterns))
        total = len(expected) + len(required)
        report(not missing, f"Snapshot: {total} required files, {len(missing)} missing")
        for name in missing:
            print(f"  Missing: {name}")

    failures = results.count(False)
    print(f"Summary: {len(results) - failures} PASS, {failures} FAIL")
    return int(failures > 0)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
