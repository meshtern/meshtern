"""Check release files, local Markdown links and staged documentation offline."""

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

    readmes = [root / name for name in ("README.md", "web/README.md", "desktop/README.md")]
    docs = [path for path in (root / "docs").rglob("*") if path.is_file()]
    specs = (root / ".trellis/spec").rglob("*.md")
    documents = sorted(
        path for path in [*readmes, *docs, *specs] if path.suffix.lower() == ".md" and path.is_file()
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
