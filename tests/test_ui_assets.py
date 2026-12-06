"""Tests for key_manager.ui_assets resolution order and fallback HTML."""

from __future__ import annotations

import importlib.resources
from pathlib import Path

from key_manager import ui_assets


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
