---
schema_version: 1
charter:
  pr_id: PR-03
  programme_id: prog-mcp-apps
  slug: pr-03-antigravity-plugin
  title: Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script
  branch: feat/pr-03-antigravity-plugin
  base_branch: feat/pr-02-mcp-app-ui
  depends_on:
  - PR-02
  allowed_modules:
  - plugin/**
  - scripts/**
  - README.md
  - tests/test_plugin_manifest.py
  required_skills:
  - plugin
  - mcp-app-development
  verification_floor:
  - /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
    -v
  charter_locked: true
  charter_hash: 07290bf95054dc067945bdd292275b69e3500d48b079a174a2d2dbea17867cbe
status: GRADUATED
approved_at: '2026-12-06T21:41:23.087223Z'
github_pr: 3
work_orders:
- id: WO-03.1
  slug: wo1-plugin-bundle
  title: Author Antigravity Plugin Bundle (plugin/)
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 11d12d57a2349fe35fe21f513bc869a6c5fb7c3b
- id: WO-03.2
  slug: wo2-install-migration-script
  title: Implement Plugin Installer & Safe mcp_config.json Migration Script
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 67d5b346ad4be09aeb909431a5aa9f56930b248a
- id: WO-03.3
  slug: wo3-docs-and-plugin-tests
  title: Update README.md & Add Plugin Manifest / Migration Unit Tests
  complexity: standard
  status: COMPLETED
  attempts: 1
  commit_sha: 879c2b7848b5d8ee9028aa33751d7c6ad6fbf579
---

# PR-03 — Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **Antigravity Plugin Bundle (`plugin/`):**
   - `plugin/plugin.json`: Valid Antigravity plugin manifest (`name: "key-manager"`, `displayName: "Key Manager"`, `version`, `description`, `logo: "assets/logo.svg"`, `repository`, and exactly 3 `suggestedPrompts` — strictly no unknown top-level fields).
   - `plugin/mcp_config.json`: Defines `"mcpServers": {"vault": ...}` (namespaced as `key-manager_vault`) launching the repo's `.venv/bin/python -m key_manager.server` (or wrapper script using `${PLUGIN_ROOT}` / repo path) cleanly over stdio.
   - `plugin/assets/logo.svg`: Crisp square (`128x128` viewBox, ~10% padding, high-contrast dual-theme palette) vector vault/key emblem.
   - `plugin/skills/key-manager/SKILL.md`: Concise agent skill explaining the `key-manager_vault` workflow (`list_credentials` -> `open_vault` / `request_unlock` -> `authenticated_request` / `run_with_credential` / `ssh_command`), password-required TTL policy, and `key-manager` CLI fallback.
   - `plugin/rules/AGENTS.md`: Plain markdown operating rules (no YAML frontmatter, `< 8 KB`) reminding agents never to ask users to paste secrets in chat or attempt interactive `getpass` commands via `run_command`.
2. **Installation & Standalone Migration Tooling (`scripts/install_plugin.py`):**
   - Validates `plugin/` structure (and invokes `agy plugin validate` if `agy` CLI is available).
   - Installs/links `plugin/` into `~/.gemini/config/plugins/key-manager/` (or copies assets + launcher cleanly).
   - Ensures `~/.local/bin/key-manager` symlink points to `<repo>/.venv/bin/key-manager`.
   - Safely migrates off any standalone `key-manager` server entry in `~/.gemini/config/mcp_config.json` (with `--dry-run`, timestamped `.bak` backup, and atomic write preserving permissions) so two server instances never fight over `~/.key-manager/sock`, while leaving `~/.key-manager/` vault & manifest untouched.
3. **Documentation & Tests (`README.md`, `tests/test_plugin_manifest.py`):**
   - Update `README.md` with MCP App features (`open_vault`, inline `request_unlock`, `aux_pane`/`global` views, audit log, SSH unlock/lock, password-required TTL extension), Antigravity plugin installation/migration instructions, and `KEY_MANAGER_UI_DIR` dev mode.
   - Add `tests/test_plugin_manifest.py` validating `plugin/plugin.json` schema (no unknown top-level fields, `<= 3` `suggestedPrompts`, valid `logo` path), `plugin/mcp_config.json`, `plugin/rules/AGENTS.md` (no YAML frontmatter, `< 8 KB`), `plugin/skills/key-manager/SKILL.md` frontmatter, and `scripts/install_plugin.py` migration logic against `tmp_path`.

### Non-Goals
- Mutating `~/.gemini/config/config.json` or calling restricted Language Server RPCs (`JetboxWriteState`, `InstallCustomization`, `DeletePlugin`) from scripts.
- Actually overwriting the user's live `~/.gemini/config/mcp_config.json` during automated unit tests or PR build (live install/migration runs only explicitly by the user or after graduation approval).

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Plugin Spec Compliance (`plugin` skill):** Strictly follow the allowed top-level fields in `plugin.json`; keep `rules/AGENTS.md` free of YAML frontmatter; name the MCP server `"vault"` (avoiding generic collisions); ensure `plugin/` is self-contained and passes `agy plugin validate <path> --strict`.
- **Single-Socket Invariant:** `scripts/install_plugin.py` MUST detect any existing `key-manager` entry in `~/.gemini/config/mcp_config.json` and document/perform safe migration with backup before enabling the plugin.
- **Verification Floor:** `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` (all PR-01 + PR-02 + PR-03 tests pass).
- **Required Skills:** `plugin`, `mcp-app-development`.

## 3. Implementation Plan & Work Order Breakdown

PR-03 decomposes into three sequential, non-overlapping Work Orders strictly inside `charter.allowed_modules` (`plugin/**`, `scripts/**`, `README.md`, `tests/test_plugin_manifest.py`):

| WO-ID | Slug | Complexity | Allowed Files | Required Skills | Verification Command |
|---|---|---|---|---|---|
| `WO-03.1` | `wo1-plugin-bundle` | `standard` | `plugin/plugin.json`, `plugin/mcp_config.json`, `plugin/assets/logo.svg`, `plugin/skills/key-manager/SKILL.md`, `plugin/rules/AGENTS.md`, `plugin/scripts/**` | `plugin`, `mcp-app-development` | `agy plugin validate plugin --strict && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` |
| `WO-03.2` | `wo2-install-migration-script` | `standard` | `scripts/install_plugin.py` | `plugin` | `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python scripts/install_plugin.py --dry-run && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` |
| `WO-03.3` | `wo3-docs-and-plugin-tests` | `standard` | `README.md`, `tests/test_plugin_manifest.py` | `plugin`, `mcp-app-development` | `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v && agy plugin validate plugin --strict` |

### Execution Order & Rationale
1. **WO-03.1 (`wo1-plugin-bundle`)** authors the Antigravity plugin bundle (`plugin/plugin.json`, `plugin/mcp_config.json`, `plugin/scripts/launch-vault.sh`, `plugin/assets/logo.svg`, `plugin/skills/key-manager/SKILL.md`, `plugin/rules/AGENTS.md`) and validates strict loader compliance via `agy plugin validate plugin --strict`.
2. **WO-03.2 (`wo2-install-migration-script`)** depends on `plugin/` existing to implement `scripts/install_plugin.py` with bundle validation, symlink installation (`~/.gemini/config/plugins/key-manager` and `~/.local/bin/key-manager`), and atomic, permission-preserving `--dry-run` + timestamped `.bak` migration of standalone `"key-manager"` from `mcp_config.json`.
3. **WO-03.3 (`wo3-docs-and-plugin-tests`)** updates `README.md` (covering MCP Apps, security invariants, CLI, plugin install/migration, and `KEY_MANAGER_UI_DIR` dev mode) and adds `tests/test_plugin_manifest.py` verifying every plugin schema invariant and `scripts/install_plugin.py` behavior in isolated `tmp_path` fixtures.

## 4. Outcome & Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-06 | `pa` | Authored PR-03 Implementation Plan & Work Orders (`WO-03.1`–`WO-03.3`) | Planning-only mode; Part I Charter preserved untouched. |

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-03` / `pr-03-antigravity-plugin` — `GRADUATED`)

- **Completed Date:** 2026-12-06
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`cd24115b0505`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-03.1 | COMPLETED | 1 | `11d12d57a234` |
| WO-03.2 | COMPLETED | 1 | `67d5b346ad4b` |
| WO-03.3 | COMPLETED | 1 | `879c2b7848b5` |
<!-- pa:graduation-summary end -->
