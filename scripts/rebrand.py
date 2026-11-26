#!/usr/bin/env python3
"""Rename the project everywhere (do this BEFORE the first public release).

    python scripts/rebrand.py NewName [--domain newname.dev] [--github-org neworg] [--dry-run]

Rewrites brand words in every text file (Deedmark / deedmark / DEEDMARK), the
domain, the GitHub organisation, the MCP registry name, and renames the Python
package directory. Protocol hash domains ("dm/str/v1" etc.) are left alone on
purpose; they are internal constants, not brand.
"""

from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT_EXT = {".py", ".md", ".toml", ".yml", ".yaml", ".json", ".html", ".css", ".js", ".txt", ".cfg", ".ini", ".sh",
            ".c", "", ".mjs", ".svg"}
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", "dist", "build", ".pytest_cache"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("name", help="new brand, e.g. Ownprint")
    ap.add_argument("--domain", help="new domain (default <slug>.dev)")
    ap.add_argument("--github-org", help="new GitHub org/user (default <slug>)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    new = args.name.strip()
    slug = re.sub(r"[^a-z0-9]", "", new.lower())
    if not slug:
        raise SystemExit("name must contain letters or digits")
    domain = args.domain or f"{slug}.dev"
    org = args.github_org or slug
    pairs = [
        ("deedmark.dev", domain),
        ("deedmark.org", domain),
        ("github.com/deedmark/deedmark", f"github.com/{org}/{slug}"),
        ("io.github.deedmark/deedmark", f"io.github.{org}/{slug}"),
        ("DEEDMARK", slug.upper()),
        ("Deedmark", new),
        ("deedmark", slug),
    ]
    changed = 0
    for p in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts) or not p.is_file() or p.suffix not in TEXT_EXT:
            continue
        if p.name == "rebrand.py":
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        out = text
        for a, b in pairs:
            out = out.replace(a, b)
        if out != text:
            changed += 1
            print(("would update " if args.dry_run else "updated ") + str(p.relative_to(ROOT)))
            if not args.dry_run:
                p.write_text(out, encoding="utf-8")
    pkg = ROOT / "src" / "deedmark"
    if pkg.exists() and not args.dry_run:
        shutil.move(str(pkg), str(ROOT / "src" / slug))
    print(f"{changed} files {'would change' if args.dry_run else 'changed'}; package directory -> src/{slug}")
    print("next: check the diff, run pytest, and update the 'stamp_' id prefix only if you also want new ids")


if __name__ == "__main__":
    main()
