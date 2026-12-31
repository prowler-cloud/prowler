#!/usr/bin/env python3
"""Write the MCP Server version in every file that has it.

The compile workflow runs it with the version that it stamps in
mcp_server/CHANGELOG.md, so the package published on PyPI has the same version.
The version never goes down: a patch of an old release line can reach master
when master already has a newer version.
"""

import argparse
import re
import sys
from pathlib import Path

VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
VERSION_FILES = {
    "pyproject.toml": r'(?<=^version = ")[^"]+(?="$)',
    "uv.lock": r'(?<=^name = "prowler-mcp"\nversion = ")[^"]+(?="$)',
    "prowler_mcp_server/__init__.py": r'(?<=^__version__ = ")[^"]+(?="$)',
}


def version_key(version: str) -> tuple[int, ...]:
    """Return a version as numbers, or raise ValueError if it is not N.N.N."""
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid version '{version}' (must be N.N.N)")
    return tuple(int(part) for part in version.split("."))


def bump(component_dir: Path, version: str) -> list[str]:
    """Update the files with an older version and return their names.

    Nothing is written unless every file has exactly one version.
    """
    new_key = version_key(version)
    updates = {}
    for name, pattern in VERSION_FILES.items():
        path = component_dir / name
        text = path.read_text(encoding="utf-8")
        found = re.findall(pattern, text, re.MULTILINE)
        if len(found) != 1:
            raise ValueError(f"{path}: expected one version, found {len(found)}")
        if version_key(found[0]) < new_key:
            updates[path] = re.sub(pattern, version, text, flags=re.MULTILINE)
    for path, text in updates.items():
        path.write_text(text, encoding="utf-8")
    return [str(path) for path in updates]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("component_dir", type=Path)
    parser.add_argument("version")
    args = parser.parse_args()
    try:
        updated = bump(args.component_dir, args.version)
    except (OSError, ValueError) as error:
        print(f"::error::MCP Server version: {error}")
        return 1
    if updated:
        print(f"::notice::MCP Server version {args.version}: {', '.join(updated)}")
    else:
        print(f"::notice::MCP Server is already at {args.version} or a newer version")
    return 0


if __name__ == "__main__":
    sys.exit(main())
