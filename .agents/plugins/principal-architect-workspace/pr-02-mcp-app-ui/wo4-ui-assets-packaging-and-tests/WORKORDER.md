---
schema_version: 1
wo_id: WO-02.4
pr_id: PR-02
title: Finalize UI Asset Loader, Package Data Config, and Bundle/CSP Verification
  Tests
complexity: standard
status: COMPLETED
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
verification_command: cd ui && npx tsc --noEmit && npm test && npm run build && cd
  .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
  -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 0771de4d95a768d6758cadd01e9de0c558985f66d08e78818eb7ca1e9389bc55
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_5613f137fa3b
  commit_sha: 89a01dca989f5a6f415f312928b5384a0c59b737
  files_modified:
  - key_manager/ui_assets.py
  - tests/test_ui_assets.py
  verification_summary: 'cd ui && npx tsc --noEmit && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 250 passed in 15.83s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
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
   - `ui_assets.py` already uses `importlib.resources.files("key_manager").joinpath("ui_dist", filename)` (matching `pyproject.toml` `[tool.setuptools.package-data] key_manager = ["ui_dist/*.html"]`), so `key_manager/ui_dist/__init__.py` is not required unless `importlib.resources.files("key_manager.ui_dist")` were used.
   - Tighten `_is_safe_filename` / `load_ui_html` to allowlist `ALLOWED_UI_FILES = frozenset({"vault.html", "unlock-card.html"})` while preserving the existing resolution order (`KEY_MANAGER_UI_DIR` first -> `key_manager/ui_dist/<filename>` second -> escaped diagnostic fallback HTML when missing or disallowed, keeping PR-01's `test_path_traversal_filename_uses_escaped_fallback` contract intact).
   - Verify both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` are present and up to date from the `ui/` build.
2. **Verify `pyproject.toml` Package Data:**
   - Verify `pyproject.toml` includes `key_manager = ["ui_dist/*.html"]` under `[tool.setuptools.package-data]` and `[tool.setuptools.packages.find] include = ["key_manager*"]`, and test packaging discovery/wheel inclusion if `setuptools` build metadata is exercised.
3. **Extend `tests/test_ui_assets.py` (preserving all existing PR-01 tests):**
   - Keep all 5 existing PR-01 tests (`test_constants_match_contract`, `test_env_dir_override_takes_precedence`, `test_package_ui_dist_used_when_env_unset_or_missing_file`, `test_diagnostic_fallback_html_when_bundle_absent`, `test_path_traversal_filename_uses_escaped_fallback`).
   - Add tests for **bundle existence & size**: both `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` exist, are non-empty, and are strictly `< 10 * 1024 * 1024` bytes (10 MiB MCP App limit).
   - Add tests for **self-contained singlefile & strict `default-src 'none'` CSP compliance** on both built HTML files and `ui/src/`:
     - Built HTML files contain `<!doctype html>` (case-insensitive), inlined `<script`, and inlined `<style`.
     - Built HTML files do NOT contain `<script[^>]+src=`, `<link[^>]+rel=["']stylesheet["']`, `<link[^>]+href=["']https?:`, `@import\s+url\(["']?https?:`, `fetch\(\s*["']https?:`, or `new\s+WebSocket\(\s*["']wss?:`.
     - `ui/src/` TypeScript source files do NOT call `localStorage`, `sessionStorage`, `indexedDB`, or `document.cookie`.
     - Built HTML files do NOT contain PR-01 diagnostic fallback markers (`"PR-02 Vite UI bundle has not been built yet"`).
   - Add tests for **default `ui_assets.py` load & unknown/traversal filenames**:
     - With `KEY_MANAGER_UI_DIR` unset, `load_ui_html("vault.html")` and `load_ui_html("unlock-card.html")` return the real Vite bundles (matching `key_manager/ui_dist/*.html`).
     - Arbitrary filenames (`"other.html"`, `"../secret.txt"`) never read outside `ui_dist` and return escaped diagnostic fallback HTML.
   - Add tests for **MCP server resource registration**:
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
