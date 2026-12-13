"""Tests for packaging metadata, gitignore hygiene, and .venv entrypoint paths."""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_packaging_config():
    pyproject_path = REPO_ROOT / "pyproject.toml"
    assert pyproject_path.exists(), "pyproject.toml must exist"

    with open(pyproject_path, "rb") as f:
        data = tomllib.load(f)

    # Verify [build-system]
    assert "build-system" in data, "pyproject.toml must have [build-system]"
    build_system = data["build-system"]
    assert "setuptools" in "".join(build_system.get("requires", [])).lower()
    assert build_system.get("build-backend") == "setuptools.build_meta"

    # Verify project.scripts
    project = data.get("project", {})
    scripts = project.get("scripts", {})
    assert scripts.get("key-manager") == "key_manager.cli:main"

    # Verify tool.setuptools package discovery and package-data
    tool = data.get("tool", {})
    setuptools = tool.get("setuptools", {})
    packages_find = setuptools.get("packages", {}).get("find", {})
    assert "key_manager*" in packages_find.get("include", []), (
        "tool.setuptools.packages.find.include must contain 'key_manager*'"
    )
    package_data = setuptools.get("package-data", {})
    key_manager_data = package_data.get("key_manager", [])
    assert "ui_dist/*.html" in key_manager_data, (
        "key_manager package-data must include 'ui_dist/*.html'"
    )


def test_gitignore_entries():
    gitignore_path = REPO_ROOT / ".gitignore"
    assert gitignore_path.exists(), ".gitignore must exist"

    content = gitignore_path.read_text(encoding="utf-8")
    lines = [line.strip() for line in content.splitlines()]

    assert "ui/node_modules/" in lines, ".gitignore must contain ui/node_modules/"
    assert "ui/dist-tmp/" in lines, ".gitignore must contain ui/dist-tmp/"


def test_venv_bin_hygiene():
    venv_bin = REPO_ROOT / ".venv" / "bin"
    if not venv_bin.exists():
        return  # Skip if .venv is not present in this test environment

    pytest_bin = venv_bin / "pytest"
    if pytest_bin.exists():
        first_line = pytest_bin.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
        assert "hermes/key-manager-mcp" not in first_line, (
            f"Found stale hermes path in pytest shebang: {first_line}"
        )

    for child in venv_bin.iterdir():
        if child.is_symlink() or not child.is_file():
            continue
        content = child.read_text(encoding="utf-8", errors="ignore")
        assert "hermes/key-manager-mcp" not in content, (
            f"Found stale hermes path in venv file {child.name}"
        )
