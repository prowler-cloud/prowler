import importlib.util
import re
import shutil
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / ".github" / "scripts" / "bump_mcp_version.py"
SPEC = importlib.util.spec_from_file_location("bump_mcp_version", MODULE_PATH)
bump_mcp_version = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(bump_mcp_version)

FILES = tuple(bump_mcp_version.VERSION_FILES)
NEW_VERSION = "99.1.0"


@pytest.fixture
def component(tmp_path):
    """The real files, so the test fails if their format changes."""
    for name in FILES:
        target = tmp_path / name
        target.parent.mkdir(exist_ok=True)
        shutil.copy(ROOT / "mcp_server" / name, target)
    return tmp_path


def read(component):
    return {name: (component / name).read_text(encoding="utf-8") for name in FILES}


def test_updates_only_the_version_of_the_package(component):
    before = read(component)
    assert len(bump_mcp_version.bump(component, NEW_VERSION)) == 3
    after = read(component)
    for name in FILES:
        lines = zip(before[name].splitlines(), after[name].splitlines(), strict=True)
        changed = [new for old, new in lines if old != new]
        assert len(changed) == 1
        assert NEW_VERSION in changed[0]
    assert tomllib.loads(after["pyproject.toml"])["project"]["version"] == NEW_VERSION
    packages = tomllib.loads(after["uv.lock"])["package"]
    assert [p["name"] for p in packages if p["version"] == NEW_VERSION] == [
        "prowler-mcp"
    ]


def test_running_it_again_changes_nothing(component):
    bump_mcp_version.bump(component, NEW_VERSION)
    before = read(component)
    assert bump_mcp_version.bump(component, NEW_VERSION) == []
    assert read(component) == before


def test_never_lowers_the_version(component):
    bump_mcp_version.bump(component, "99.10.0")
    before = read(component)
    assert bump_mcp_version.bump(component, "99.9.9") == []
    assert read(component) == before


@pytest.mark.parametrize("version", ["", "1.2", "v1.2.3", '1.2.3"', "1.2.3\n"])
def test_rejects_a_wrong_version(component, version):
    before = read(component)
    with pytest.raises(ValueError, match="invalid version"):
        bump_mcp_version.bump(component, version)
    assert read(component) == before


def test_changes_no_file_when_one_has_no_version(component):
    (component / "prowler_mcp_server" / "__init__.py").write_text("")
    before = read(component)
    with pytest.raises(ValueError, match="expected one version"):
        bump_mcp_version.bump(component, NEW_VERSION)
    assert read(component) == before


def test_the_files_of_the_repository_have_the_same_version():
    versions = {
        re.search(pattern, (ROOT / "mcp_server" / name).read_text(), re.MULTILINE)[0]
        for name, pattern in bump_mcp_version.VERSION_FILES.items()
    }
    assert len(versions) == 1
