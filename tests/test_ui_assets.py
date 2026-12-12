"""Tests for key_manager.ui_assets resolution order, bundle integrity, CSP hygiene, and fallback HTML."""

from __future__ import annotations

import asyncio
from html import escape as html_escape
import importlib.resources
import re
import tomllib
import zipfile
from pathlib import Path

import pytest

from key_manager import server, ui_assets

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_DIST_DIR = REPO_ROOT / "key_manager" / "ui_dist"
UI_SRC_DIR = REPO_ROOT / "ui" / "src"
MAX_UI_BUNDLE_BYTES = 10 * 1024 * 1024
FALLBACK_MARKER = "PR-02 Vite UI bundle has not been built yet"

FORBIDDEN_CSP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("external script src", re.compile(r"<script[^>]+src=", re.IGNORECASE)),
    (
        "external stylesheet link",
        re.compile(r"""<link[^>]+rel=["']stylesheet["']""", re.IGNORECASE),
    ),
    ("remote link href", re.compile(r"""<link[^>]+href=["']https?:""", re.IGNORECASE)),
    (
        "remote CSS @import",
        re.compile(r"""@import\s+url\(["']?https?:""", re.IGNORECASE),
    ),
    ("remote fetch() literal", re.compile(r"""fetch\(\s*["']https?:""", re.IGNORECASE)),
    (
        "remote WebSocket() literal",
        re.compile(r"""new\s+WebSocket\(\s*["']wss?:""", re.IGNORECASE),
    ),
)

FORBIDDEN_BROWSER_STORAGE_TOKENS: tuple[str, ...] = (
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "document.cookie",
)


def test_constants_match_contract():
    """Verify canonical resource URIs and MCP App MIME type."""
    assert ui_assets.VAULT_RESOURCE_URI == "ui://key-manager/vault.html"
    assert ui_assets.UNLOCK_CARD_RESOURCE_URI == "ui://key-manager/unlock-card.html"
    assert ui_assets.UI_MIME_TYPE == "text/html;profile=mcp-app"


def test_env_dir_override_takes_precedence(tmp_path, monkeypatch):
    """KEY_MANAGER_UI_DIR overrides package ui_dist and fallback HTML."""
    override_dir = tmp_path / "ui_override"
    override_dir.mkdir()
    (override_dir / "vault.html").write_text("<html>override-vault</html>", encoding="utf-8")

    # Even if ui_dist were present, env var must win.
    fake_dist = tmp_path / "pkg"
    (fake_dist / "ui_dist").mkdir(parents=True)
    (fake_dist / "ui_dist" / "vault.html").write_text("<html>pkg-vault</html>", encoding="utf-8")
    monkeypatch.setattr(importlib.resources, "files", lambda _pkg: fake_dist)
    monkeypatch.setenv("KEY_MANAGER_UI_DIR", str(override_dir))

    assert ui_assets.load_ui_html("vault.html") == "<html>override-vault</html>"


def test_package_ui_dist_used_when_env_unset_or_missing_file(tmp_path, monkeypatch):
    """Falls back from missing KEY_MANAGER_UI_DIR file to packaged ui_dist."""
    empty_override = tmp_path / "empty_override"
    empty_override.mkdir()
    monkeypatch.setenv("KEY_MANAGER_UI_DIR", str(empty_override))

    fake_pkg = tmp_path / "pkg"
    ui_dist = fake_pkg / "ui_dist"
    ui_dist.mkdir(parents=True)
    (ui_dist / "unlock-card.html").write_text("<html>dist-unlock</html>", encoding="utf-8")
    monkeypatch.setattr(importlib.resources, "files", lambda _pkg: fake_pkg)

    assert ui_assets.load_ui_html("unlock-card.html") == "<html>dist-unlock</html>"


def test_diagnostic_fallback_html_when_bundle_absent(tmp_path, monkeypatch):
    """Returns self-contained, zero-network fallback HTML when no bundle exists."""
    monkeypatch.delenv("KEY_MANAGER_UI_DIR", raising=False)
    monkeypatch.setattr(importlib.resources, "files", lambda _pkg: tmp_path / "missing_pkg")

    html = ui_assets.load_ui_html("vault.html")
    assert html.lower().startswith("<!doctype html>")
    assert "vault.html" in html
    assert "PR-02" in html
    assert "http://" not in html
    assert "https://" not in html
    assert "<script src=" not in html
    assert "<link " not in html


def test_path_traversal_filename_uses_escaped_fallback(tmp_path, monkeypatch):
    """Path traversal filenames never read host files and are HTML-escaped."""
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP_SECRET_DATA", encoding="utf-8")
    override_dir = tmp_path / "ui"
    override_dir.mkdir()
    monkeypatch.setenv("KEY_MANAGER_UI_DIR", str(override_dir))

    html = ui_assets.load_ui_html("../secret.txt")
    assert "TOP_SECRET_DATA" not in html
    assert "PR-02" in html

    xss_html = ui_assets.load_ui_html("<script>alert(1)</script>.html")
    assert "<script>alert(1)</script>" not in xss_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;.html" in xss_html


def test_allowed_ui_files_contract():
    """Verify the strict allowlist of permitted UI bundle filenames."""
    assert ui_assets.ALLOWED_UI_FILES == frozenset({"vault.html", "unlock-card.html"})


@pytest.mark.parametrize("filename", sorted(ui_assets.ALLOWED_UI_FILES))
def test_built_bundles_exist_non_empty_and_under_limit(filename: str):
    """Verify both built HTML bundles exist, are non-empty, and stay < 10 MiB."""
    bundle_path = UI_DIST_DIR / filename
    assert bundle_path.is_file(), f"Missing built bundle: {bundle_path}"

    size_bytes = bundle_path.stat().st_size
    assert 0 < size_bytes < MAX_UI_BUNDLE_BYTES, (
        f"Bundle {filename} size {size_bytes} must be in (0, {MAX_UI_BUNDLE_BYTES})"
    )


@pytest.mark.parametrize("filename", sorted(ui_assets.ALLOWED_UI_FILES))
def test_built_bundles_self_contained_and_csp_compliant(filename: str):
    """Verify built HTML bundles are single-file documents compatible with default-src 'none'."""
    content = (UI_DIST_DIR / filename).read_text(encoding="utf-8")

    assert content.lstrip().lower().startswith("<!doctype html>")
    assert "<script" in content.lower()
    assert "<style" in content.lower()
    assert FALLBACK_MARKER not in content

    for label, pattern in FORBIDDEN_CSP_PATTERNS:
        match = pattern.search(content)
        assert match is None, f"{filename} contains forbidden {label}: {match.group(0)!r}"


def test_ui_sources_avoid_browser_storage():
    """Verify TypeScript sources never rely on persistent or blocked browser storage APIs."""
    ts_files = sorted(UI_SRC_DIR.rglob("*.ts"))
    assert ts_files, f"Expected TypeScript files under {UI_SRC_DIR}"

    for ts_file in ts_files:
        source = ts_file.read_text(encoding="utf-8")
        for token in FORBIDDEN_BROWSER_STORAGE_TOKENS:
            assert token not in source, f"{ts_file} must not use {token}"


@pytest.mark.parametrize("filename", sorted(ui_assets.ALLOWED_UI_FILES))
def test_default_load_ui_html_returns_built_bundle(monkeypatch, filename: str):
    """With KEY_MANAGER_UI_DIR unset, load_ui_html returns the built bundle."""
    monkeypatch.delenv("KEY_MANAGER_UI_DIR", raising=False)

    loaded = ui_assets.load_ui_html(filename)
    expected = (UI_DIST_DIR / filename).read_text(encoding="utf-8")
    assert loaded == expected
    assert FALLBACK_MARKER not in loaded


@pytest.mark.parametrize(
    "filename",
    [
        "other.html",
        "index.html",
        "../secret.txt",
        "..\\secret.txt",
        "sub/vault.html",
        "",
    ],
)
def test_disallowed_and_traversal_filenames_fall_back_safely(
    tmp_path: Path, monkeypatch, filename: str
):
    """Unknown or traversal filenames never read files from overrides or ui_dist."""
    sentinel = "SHOULD_NOT_BE_READ_OUTSIDE_ALLOWLIST"
    (tmp_path / "secret.txt").write_text(sentinel, encoding="utf-8")

    override_dir = tmp_path / "override"
    override_dir.mkdir()
    (override_dir / "other.html").write_text(sentinel, encoding="utf-8")
    (override_dir / "index.html").write_text(sentinel, encoding="utf-8")
    monkeypatch.setenv("KEY_MANAGER_UI_DIR", str(override_dir))

    fake_pkg = tmp_path / "pkg"
    (fake_pkg / "ui_dist").mkdir(parents=True)
    (fake_pkg / "ui_dist" / "other.html").write_text(sentinel, encoding="utf-8")
    (fake_pkg / "ui_dist" / "index.html").write_text(sentinel, encoding="utf-8")
    monkeypatch.setattr(importlib.resources, "files", lambda _pkg: fake_pkg)

    result = ui_assets.load_ui_html(filename)
    assert sentinel not in result
    assert FALLBACK_MARKER in result
    assert html_escape(filename, quote=True) in result


def test_package_data_config_and_zip_wheel_resource_loading(tmp_path: Path, monkeypatch):
    """Verify pyproject.toml package-data matches importlib.resources loading inside a wheel zip."""
    pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    setuptools_cfg = pyproject_data["tool"]["setuptools"]
    assert "key_manager*" in setuptools_cfg["packages"]["find"]["include"]
    assert "ui_dist/*.html" in setuptools_cfg["package-data"]["key_manager"]

    monkeypatch.delenv("KEY_MANAGER_UI_DIR", raising=False)
    for filename in sorted(ui_assets.ALLOWED_UI_FILES):
        resource = importlib.resources.files("key_manager").joinpath("ui_dist", filename)
        assert resource.is_file()
        assert resource.read_text(encoding="utf-8") == (UI_DIST_DIR / filename).read_text(
            encoding="utf-8"
        )

    wheel_zip = tmp_path / "fake_wheel.whl"
    with zipfile.ZipFile(wheel_zip, "w") as zf:
        zf.writestr("key_manager/__init__.py", "")
        for filename in sorted(ui_assets.ALLOWED_UI_FILES):
            zf.write(UI_DIST_DIR / filename, arcname=f"key_manager/ui_dist/{filename}")

    with zipfile.ZipFile(wheel_zip, "r") as zf:
        monkeypatch.setattr(
            importlib.resources,
            "files",
            lambda pkg: zipfile.Path(zf, f"{pkg}/"),
        )
        for filename in sorted(ui_assets.ALLOWED_UI_FILES):
            loaded = ui_assets.load_ui_html(filename)
            assert loaded == (UI_DIST_DIR / filename).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("uri", "filename"),
    [
        (ui_assets.VAULT_RESOURCE_URI, "vault.html"),
        (ui_assets.UNLOCK_CARD_RESOURCE_URI, "unlock-card.html"),
    ],
)
def test_server_registers_ui_resources_with_built_bundles(
    monkeypatch, uri: str, filename: str
):
    """MCPServer registers both ui:// resources with required MIME, meta, and built HTML."""
    monkeypatch.delenv("KEY_MANAGER_UI_DIR", raising=False)

    resources = asyncio.run(server.mcp.list_resources())
    by_uri = {str(r.uri): r for r in resources}
    assert uri in by_uri

    res = by_uri[uri]
    assert res.mime_type == "text/html;profile=mcp-app"
    assert res.meta == {"ui": {"prefersBorder": False}}

    contents = asyncio.run(server.mcp.read_resource(uri))
    assert len(contents) == 1
    assert contents[0].mime_type == "text/html;profile=mcp-app"
    expected = (UI_DIST_DIR / filename).read_text(encoding="utf-8")
    assert contents[0].content == expected


def test_built_v2_bundles_include_compiled_v2_tool_bindings_and_no_storage():
    """Verify rebuilt v2 bundles contain compiled v2 MCP tool bindings and zero browser storage."""
    vault_html = (UI_DIST_DIR / "vault.html").read_text(encoding="utf-8")
    unlock_card_html = (UI_DIST_DIR / "unlock-card.html").read_text(encoding="utf-8")

    # Vault Console v2 bundle must include full v2 setup, slot management, and unlock bindings.
    for tool_name in (
        "km_app_vault_init",
        "km_app_vault_migrate",
        "km_app_vault_session",
        "km_app_slot_enroll",
        "km_app_slot_revoke",
        "km_app_change_master_password",
        "km_app_unlock",
    ):
        assert tool_name in vault_html, f"vault.html missing v2 tool binding {tool_name}"

    # Unlock Card v2 bundle must include v2 unlock and import bindings.
    for tool_name in ("km_app_unlock", "km_app_import_secret", "km_app_add_service"):
        assert tool_name in unlock_card_html, (
            f"unlock-card.html missing v2 tool binding {tool_name}"
        )

    # Both bundles must ship the compiled [hidden] override, Details/View manifest.yaml, and Try another way.
    for filename, html in (("vault.html", vault_html), ("unlock-card.html", unlock_card_html)):
        assert "[hidden]{display:none!important}" in html, (
            f"{filename} missing compiled [hidden]{{display:none!important}} CSS rule"
        )
    assert "View manifest.yaml" in vault_html, "vault.html missing 'View manifest.yaml' modal trigger"
    assert "Details" in vault_html, "vault.html missing 'Details' card disclosure"
    assert "Try another way" in unlock_card_html, (
        "unlock-card.html missing compiled 'Try another way' least-friction unlock flow"
    )

    # Neither compiled bundle may reference blocked browser storage APIs.
    for filename, html in (("vault.html", vault_html), ("unlock-card.html", unlock_card_html)):
        for token in FORBIDDEN_BROWSER_STORAGE_TOKENS:
            assert token not in html, f"{filename} must not reference {token}"
