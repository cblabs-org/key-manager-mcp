---
schema_version: 1
wo_id: WO-01.4
pr_id: PR-01
title: Packaging Config (pyproject.toml, .gitignore) & .venv Entrypoint Hygiene
complexity: mechanical
status: COMPLETED
allowed_files:
- pyproject.toml
- .gitignore
- tests/test_packaging.py
forbidden_files:
- key_manager/**
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 0ee3d314c84760030f6913c2d8fda70beb683823eecb99816c1ce2d193160300
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_64949ddb7e45
  commit_sha: f91b70b5eda371ab466ac493756d5fd45894151a
  files_modified:
  - .gitignore
  - pyproject.toml
  - tests/test_packaging.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 233 passed in 16.24s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-01.4 — Packaging Config (pyproject.toml, .gitignore) & .venv Entrypoint Hygiene

## 1. Role & Objective

Configure `pyproject.toml` so `key_manager/ui_dist/*.html` is included in packaged distributions, update `.gitignore` for frontend build artifacts (`ui/node_modules/`, `ui/dist-tmp/`), repair stale `.venv/bin/*` entrypoints pointing to `/Users/mcneillm/Documents/Projects/hermes/key-manager-mcp/.venv`, verify `~/.local/bin/key-manager` works, and add packaging/hygiene unit tests.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `pyproject.toml`, `.gitignore`, `tests/test_packaging.py`.
- **Forbidden files:** `key_manager/**`, and any file outside `allowed_files`.
- **Preserve existing metadata:** Keep all existing `[project]`, `[project.scripts]`, and `[dependency-groups]` entries in `pyproject.toml` and all existing patterns in `.gitignore`.
- **Do not break `~/.local/bin/key-manager`:** Verify the symlink `/Users/mcneillm/.local/bin/key-manager -> /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/key-manager` remains valid and executable.

## 3. Line-Item Instructions

1. **Update `pyproject.toml`:**
   - Add `[build-system]` using `setuptools`:
     ```toml
     [build-system]
     requires = ["setuptools>=68.0"]
     build-backend = "setuptools.build_meta"
     ```
   - Add package discovery and package data configuration:
     ```toml
     [tool.setuptools.packages.find]
     include = ["key_manager*"]

     [tool.setuptools.package-data]
     key_manager = ["ui_dist/*.html"]
     ```
2. **Update `.gitignore`:**
   - Append `ui/node_modules/` and `ui/dist-tmp/` (keeping all existing ignore rules intact).
3. **Repair stale `.venv/bin/*` entrypoints:**
   - Inspect `.venv/bin/` for any files referencing `/Users/mcneillm/Documents/Projects/hermes/key-manager-mcp`.
   - Run `uv sync --reinstall` (or `uv sync --offline --reinstall` if offline; if `uv` cannot rewrite `activate*` scripts in-place, recreate `.venv` cleanly with `uv venv --clear && uv sync` or `uv sync --reinstall`) so all `.venv/bin/*` entrypoints (`pytest`, `py.test`, `key-manager`, `mcp`, `uvicorn`, `activate*`, etc.) point to `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv`.
   - Verify `grep -rn "hermes/key-manager-mcp" .venv/bin/ || true` outputs zero matches.
   - Verify `/Users/mcneillm/.local/bin/key-manager --help` exits 0.
4. **Add `tests/test_packaging.py`:**
   - Parse `pyproject.toml` with `tomllib` (stdlib in Python 3.11+) and assert:
     - `[build-system]` is configured.
     - `tool.setuptools.package-data.key_manager` includes `"ui_dist/*.html"`.
     - `project.scripts["key-manager"] == "key_manager.cli:main"`.
   - Read `.gitignore` and assert `ui/node_modules/` and `ui/dist-tmp/` are present.
   - Check `.venv/bin/pytest` (if present) does not contain `"hermes/key-manager-mcp"` in its shebang.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass.
- Run `pa wo verify WO-01.4` to stamp the verification receipt and commit `WO-01.4: Packaging Config & .venv Entrypoint Hygiene`.
- If any blocker lies outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-01.4 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary
- **`pyproject.toml`:** Added `[build-system]` (`setuptools>=68.0`, `setuptools.build_meta`), `[tool.setuptools.packages.find]` (`include = ["key_manager*"]`), and `[tool.setuptools.package-data]` (`key_manager = ["ui_dist/*.html"]`) while preserving all existing `[project]`, `[project.scripts]`, and `[dependency-groups]` entries.
- **`.gitignore`:** Appended `ui/node_modules/` and `ui/dist-tmp/` while keeping all existing ignore rules intact.
- **`.venv` & CLI symlink hygiene:** Confirmed zero stale `hermes/key-manager-mcp` references across `.venv/bin/*` (`grep -rn "hermes/key-manager-mcp" .venv/bin/` returned zero matches) and confirmed `/Users/mcneillm/.local/bin/key-manager` (symlinked to `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/key-manager`) runs `--help` with exit code `0`.
- **`tests/test_packaging.py`:** Added packaging, `.gitignore`, and `.venv/bin/` hygiene unit tests.

### Decisions Made & Dead Ends
- **Decisions made:** Refined `tests/test_packaging.py` to anchor file lookups to `Path(__file__).resolve().parent.parent`, verify `tool.setuptools.packages.find.include`, explicitly assert `.venv/bin/pytest` shebang hygiene, scan all non-symlink regular files in `.venv/bin/` (including `activate*`), and avoid wrapping assertions in `try ... except Exception: pass`.
- **Dead ends:** None encountered in this execution session (`esc_0ace6df0871d` was already resolved upstream in `pa-daemon` v0.2.0-33-g6c0413b prior to dispatch).

### Verification
- `grep -rn "hermes/key-manager-mcp" .venv/bin/` -> 0 matches.
- `/Users/mcneillm/.local/bin/key-manager --help` -> exited `0`.
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` -> `233 passed` (exit code `0`).
