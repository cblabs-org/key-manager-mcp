---
schema_version: 1
wo_id: WO-03.3
pr_id: PR-03
title: Update README.md & Add Plugin Manifest / Migration Unit Tests
complexity: standard
status: PENDING
allowed_files:
- README.md
- tests/test_plugin_manifest.py
forbidden_files: []
required_skills:
- plugin
- mcp-app-development
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v && agy plugin validate plugin --strict
max_attempts: 5
max_structural_failures: 2
spec_hash: 645e4e0461121453d77d10c83a24a609221730b1420d36b2cf8927717cd3efcf
completion: null
---

# WO-03.3 — Update README.md & Add Plugin Manifest / Migration Unit Tests

## 1. Role & Objective

You are a Tier 3 Execution Worker (`pa-engineer`) implementing **WO-03.3** for **PR-03** (`pr-03-antigravity-plugin`).

Your objective is to update `README.md` with complete, accurate documentation for the MCP App workflows, security model, CLI, Antigravity plugin installation/migration, and UI dev mode, and to create `tests/test_plugin_manifest.py` thoroughly testing the `plugin/` bundle contract and `scripts/install_plugin.py` migration/installation logic against `tmp_path`.

## 2. Strict Boundary Box & Constraints

- **Allowed files (write/create ONLY within these paths):**
  - `README.md`
  - `tests/test_plugin_manifest.py`
  - Part II (`status`, `completion`, and `## Completion Report`) of this `WORKORDER.md`
- **Forbidden:** Do NOT edit `plugin/`, `scripts/`, `key_manager/`, `ui/`, or `PROJECT.md`. Do NOT run branch/remote git commands (`git push`, `git checkout`, `git switch`, `git branch`, `git rebase`, `git merge`, `gh pr *`).
- **Test Isolation:** `tests/test_plugin_manifest.py` MUST use `tmp_path` and `monkeypatch` for all install/symlink/migration tests — NEVER read or write `~/.gemini/config/mcp_config.json`, `~/.gemini/config/plugins/`, `~/.local/bin/`, or `~/.key-manager/`.
- **Factuality in README:** Only document tool names, CLI subcommands, env vars, and file paths that actually exist in this repository (`key_manager/`, `ui/`, `plugin/`, `scripts/`). Read `key_manager/server.py` and `key_manager/cli.py` signatures if needed before writing docs.

## 3. Line-Item Instructions

1. **Update `README.md`:**
   Replace/expand the minimal placeholder `README.md` into clear, well-structured documentation covering:
   - **Overview & Security Architecture:**
     - Fernet + 480,000-iteration PBKDF2-HMAC-SHA256 encrypted vault (`~/.key-manager/vault/*.enc`), `0o700`/`0o600` filesystem and Unix socket (`~/.key-manager/sock`) permissions, strict service slug validation (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`).
     - One-way secret flow: secrets flow strictly inward and are never returned in MCP tool outputs, UI HTML, errors, or audit logs.
     - Brute-force `UnlockRateLimiter` (5 failed UI attempts -> 60 s cooldown).
     - In-memory `AuditLog` ring buffer (last 100 proxied requests/commands/SSH invocations, sanitized targets only).
   - **MCP App Features & Tools:**
     - `open_vault` (`ui://key-manager/vault.html`, `aux_pane` & `global` entrypoints): full vault console with live TTL countdown bars, lock/unlock, password-required TTL extension, SSH `ssh-agent` unlock & `ssh-add -d` lock, unified Add & Import wizard, and Audit Log tab.
     - `request_unlock` (`ui://key-manager/unlock-card.html`, inline chat card): compact unlock/register card with CLI fallback text for non-UI clients.
     - Execution proxy tools (`list_credentials`, `credential_status`, `authenticated_request`, `run_with_credential`, `ssh_command`) and app-only capability-gated `km_app_*` tools (`io.modelcontextprotocol/ui`).
     - Password-required TTL extension policy (no passwordless `extend_ttl`).
   - **Antigravity Plugin Installation & Standalone Migration:**
     - Bundle overview (`plugin/`, namespaced as `key-manager_vault`).
     - Previewing and running `scripts/install_plugin.py`:
       ```bash
       .venv/bin/python scripts/install_plugin.py --dry-run
       .venv/bin/python scripts/install_plugin.py
       ```
     - Explain what the script does: validates `plugin/` (including `agy plugin validate plugin --strict`), symlinks `~/.gemini/config/plugins/key-manager`, ensures `~/.local/bin/key-manager`, and safely migrates off any standalone `"key-manager"` entry in `~/.gemini/config/mcp_config.json` (with timestamped `.bak` backup, preserving `~/.key-manager/` vault & manifest) to enforce single-instance socket ownership.
   - **CLI Reference & Local UI Development:**
     - Document existing `key-manager` CLI subcommands (`status`, `add`, `import`, `unlock`, `lock`, `encrypt`, `generate`, `remove`) and `uv sync` / `.venv/bin/python -m key_manager.server`.
     - Document frontend build & fast dev reload (`cd ui && npm run build`, and `KEY_MANAGER_UI_DIR=/path/to/ui/dist` env var for live HTML reload without restarting the server).

2. **Create `tests/test_plugin_manifest.py`:**
   Import `scripts/install_plugin.py` cleanly (e.g., via `importlib` or `sys.path` adjustment for `scripts/`) and cover all of the following test cases:
   - **Plugin Manifest (`plugin/plugin.json`):**
     - Valid JSON; `name == "key-manager"`, `displayName == "Key Manager"`, non-empty `version`, `description`, `repository`, `logo == "assets/logo.svg"`.
     - **No unknown top-level keys:** `set(data.keys()) <= ALLOWED_PLUGIN_FIELDS`.
     - `suggestedPrompts` has `1 <= len(...) <= 3` (specifically 3 non-empty strings).
     - `logo` resolves to an existing SVG inside `plugin/` containing `viewBox="0 0 128 128"`.
   - **MCP Config (`plugin/mcp_config.json`):**
     - Valid JSON with `"mcpServers"` containing `"vault"` (and NOT `"key-manager"`), specifying a valid `command` (and if referencing `${PLUGIN_ROOT}/scripts/...`, verify the referenced script file exists inside `plugin/` and is executable).
   - **Rules & Skill (`plugin/rules/AGENTS.md`, `plugin/skills/key-manager/SKILL.md`):**
     - `AGENTS.md` exists, is valid UTF-8, `< 8192` bytes, and does NOT start with `---` (no YAML frontmatter).
     - `SKILL.md` exists, starts with `---` YAML frontmatter containing `name: key-manager` and non-empty `description`, and references `open_vault`, `request_unlock`, and `key-manager` CLI fallback.
   - **Optional `agy plugin validate` integration check:**
     - If `shutil.which("agy")` is available, run `agy plugin validate plugin --strict` and assert returncode `0` (use `pytest.mark.skipif` if `agy` is absent so CI without `agy` still passes).
   - **Installer & Migration Logic (`scripts/install_plugin.py` against `tmp_path`):**
     - `validate_plugin_bundle(REPO_ROOT / "plugin", run_agy=False)` passes; mutated copies with an unknown `plugin.json` field, missing `vault` server, `> 3` `suggestedPrompts`, or YAML frontmatter in `AGENTS.md` raise `ValueError`/validation failure.
     - `install_plugin_link` creates the symlink in `tmp_path`, is idempotent on re-run, updates a stale symlink, and refuses to overwrite a non-symlink directory unless `force=True` (and supports `copy=True`).
     - `ensure_cli_symlink` creates the `key-manager` symlink in `tmp_path/bin` pointing to a mock `.venv/bin/key-manager`.
     - `migrate_mcp_config`:
       - With `dry_run=True`: does NOT modify `mcp_config.json` and creates NO `.bak` file, while returning `changed=True` / planned details.
       - With `dry_run=False`: removes `"key-manager"`, preserves sibling servers (e.g., `"github"`, `"postgres"`) and other top-level keys, writes a timestamped `.bak.*` file with exact original contents, and preserves `0o600` file permissions.
       - When `"key-manager"` is absent or `mcp_config.json` does not exist: returns `changed=False` and creates no backup file.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

1. Run the full PR verification floor:
   ```bash
   /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v
   agy plugin validate plugin --strict
   ```
2. Ensure every test (PR-01 + PR-02 + PR-03) passes without skipped/relaxed assertions (except `agy` CLI check only if `agy` binary is absent).
3. Stamp the cryptographic receipt using `pa wo verify WO-03.3` (if required by your workflow) and complete Part II (`status`, `completion`, and `## Completion Report`) of this `WORKORDER.md`.
4. If any blocker requires modifying a file outside `allowed_files`, set `status: ESCALATED_TO_PA` and stop cleanly.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
