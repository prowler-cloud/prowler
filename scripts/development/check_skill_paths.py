#!/usr/bin/env python3
"""Fail when a skills/*/SKILL.md references a repo-relative path that does not exist.

Checks markdown link targets (``](target)``) in every top-level skill
``SKILL.md``. External URLs, anchors, and template placeholders (``{name}``)
are skipped. Run before committing skill changes; CI runs the same check.
"""

from __future__ import annotations

import re
import sys
from argparse import ArgumentParser
from pathlib import Path
from urllib.parse import unquote

LINK_PATTERN = re.compile(r"\]\((?P<target>[^)\s]+)\)")
SKIP_PREFIXES = ("http://", "https://", "mailto:")
TEMPLATE_CHARS = ("{", "}")


def collect_targets(skill_file: Path) -> list[str]:
    """Return repo-relative link targets found in one SKILL.md."""
    targets = []
    for match in LINK_PATTERN.finditer(skill_file.read_text(encoding="utf-8")):
        target = match.group("target")
        if target.startswith(("#", *SKIP_PREFIXES)) or any(
            char in target for char in TEMPLATE_CHARS
        ):
            continue
        targets.append(unquote(target).split("#", 1)[0])
    return targets


def find_missing_paths(root: Path) -> list[tuple[Path, str]]:
    """Return (skill file, unresolved target) pairs for all skills."""
    missing = []
    for skill_file in sorted(root.glob("skills/*/SKILL.md")):
        skill_dir = skill_file.parent
        for target in collect_targets(skill_file):
            if target.startswith("/"):
                resolved: Path = root / target.lstrip("/")
            else:
                resolved = skill_dir / target
            if not resolved.exists():
                missing.append((skill_file, target))
    return missing


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="Repository root to scan. Defaults to the current directory.",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    missing = find_missing_paths(root)

    checked = len(list(root.glob("skills/*/SKILL.md")))
    if not missing:
        print(f"All file path references in {checked} skills/*/SKILL.md files exist.")
        return 0

    print("SKILL.md files reference paths that do not exist:")
    for skill_file, target in missing:
        print(f"{skill_file.relative_to(root)}: {target}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
