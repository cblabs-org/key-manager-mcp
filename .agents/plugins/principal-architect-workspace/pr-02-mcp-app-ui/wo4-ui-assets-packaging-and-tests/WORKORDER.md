---
schema_version: 1
wo_id: WO-02.4
pr_id: PR-02
title: "Finalize UI Asset Loader, Package Data Config, and Bundle/CSP Verification Tests"
complexity: standard
status: PENDING
allowed_files:
  - key_manager/ui_assets.py
  - key_manager/ui_dist/**
  - tests/test_ui_assets.py
  - pyproject.toml
forbidden_files:
  - ui/**
  - key_manager/server.py
  - key_manager/store.py
  - key_manager/vault.py
  - key_manager/manifest.py
  - key_manager/cli.py
  - .gitignore
required_skills:
  - mcp-app-development
verification_command: "cd ui && npx tsc --noEmit && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v"
max_attempts: 5
max_structural_failures: 2
spec_hash: null
completion: null
---

# WO-02.4 — Finalize UI Asset Loader, Package Data Config, and Bundle/CSP Verification Tests

## 1. Role & Objective

Finalize `key_manager/ui_assets.py` and Python package-data configuration (`pyproject.toml` / `key_manager/ui_dist/__init__.py`) so the built single-file MCP App HTML bundles (`vault.html`, `unlock-card.html`) are reliably loaded in both editable installs and packaged wheels, and add comprehensive verification tests in `tests/test_ui_assets.py` enforcing size, strict CSP hygiene, `KEY_MANAGER_UI_DIR` override behavior, and MCP server resource metadata compliance.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `key_manager/ui_assets.py`, `key_manager/ui_dist/**`, `tests/test_ui_assets.py`, `pyproject.toml`.
- **Forbidden:** Do NOT edit `ui/**`, `key_manager/server.py`, `key_manager/store.py`, `key_manager/vault.py`, `key_manager/manifest.py`, `key_manager/cli.py`, or `.gitignore`.
- **Preserve fallback safety:** Keep `KEY_MANAGER_UI_DIR` override resolution order (`KEY_MANAGER_UI_DIR` -> `importlib.resources` `key_manager/ui_dist/` -> clean diagnostic fallback HTML if missing) and ensure no path traversal is possible via filename parameter.

## 3. Line-Item Instructions

1. **Inspect & Finalize `key_manager/ui_assets.py` and `key_manager/ui_dist/`:**
   - Verify `key_manager/ui_dist/__init__.py` exists if `importlib.resources.files("key_manager.ui_dist")` is used (or ensure `importlib.resources.files("key_manager").joinpath("ui_dist", filename)` works identically in editable and wheel installs).
   - Confirm `load_ui_html` (and any helper functions introduced in PR-01) validates allowed filenames (`vault.html`, `unlock-card.html`), resolves `KEY_MANAGER_UI_DIR` first (with `os.environ.get("KEY_MANAGER_UI_DIR")`), reads UTF-8 from `key_manager/ui_dist/<filename>` second, and falls back to diagnostic HTML only when missing.
   - Verify both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` are present and up to date from the `ui/` build.
2. **Verify `pyproject.toml` Package Data:**
   - Ensure `pyproject.toml` includes `key_manager/ui_dist/*.html` (and `ui_assets.py`) in package distribution artifacts (e.g. `[tool.setuptools.package-data]` or `[tool.hatch.build...]` depending on existing build backend config from PR-01; add `[build-system]` / `[tool.setuptools.package-data]` cleanly if still absent).
3. **Create `tests/test_ui_assets.py`:**
   - Test **bundle existence & size**: both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` exist, are non-empty, and are strictly `< 10 * 1024 * 1024` bytes (10 MiB MCP App limit).
   - Test **self-contained singlefile & strict `default-src 'none'` CSP compliance** on both built HTML files:
     - Contain `<!doctype html>` (case-insensitive), inlined `<script`, and inlined `<style`.
     - Do NOT contain `<script[^>]+src=`, `<link[^>]+href=["']https?:`, `@import\s+url\(["']?https?:`, `fetch\(\s*["']https?:`, `new\s+WebSocket\(\s*["']wss?:`, or `localStorage` / `sessionStorage` / `indexedDB` calls.
     - Do NOT contain diagnostic fallback markers (confirm real Vite bundles are loaded, not PR-01 placeholder fallback).
   - Test **`ui_assets.py` resolution order**:
     - Default load returns the bundled `vault.html` and `unlock-card.html`.
     - Setting `KEY_MANAGER_UI_DIR` to a `tmp_path` containing custom HTML overrides the loaded HTML without restarting Python.
     - Unknown filenames or traversal attempts (`../secret`) are rejected cleanly (`ValueError` or safe fallback without reading outside directory — matching PR-01's API contract).
   - Test **MCP server resource registration**:
     - Inspect `key_manager.server` resources (`ui://key-manager/vault.html` and `ui://key-manager/unlock-card.html`) to verify MIME type `text/html;profile=mcp-app`, `_meta.ui.prefersBorder is False`, and returned resource content matches `key_manager/ui_dist/*.html`.
4. **Run Full PR-02 Verification Floor:**
   - Execute `cd ui && npx tsc --noEmit && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run exact `verification_command`:
  `cd ui && npx tsc --noEmit && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Confirm zero failures and zero skipped tests across both frontend (`vitest`, `tsc`, `vite build`) and Python (`pytest`) suites.
- Run `pa wo verify WO-02.4` to stamp the cryptographic receipt and commit.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
