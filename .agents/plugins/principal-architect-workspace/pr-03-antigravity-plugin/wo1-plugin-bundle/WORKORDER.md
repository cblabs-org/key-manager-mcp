---
schema_version: 1
wo_id: WO-03.1
pr_id: PR-03
title: Author Antigravity Plugin Bundle (plugin/)
complexity: standard
status: COMPLETED
allowed_files:
- plugin/plugin.json
- plugin/mcp_config.json
- plugin/assets/logo.svg
- plugin/skills/key-manager/SKILL.md
- plugin/rules/AGENTS.md
- plugin/scripts/**
forbidden_files: []
required_skills:
- plugin
- mcp-app-development
verification_command: agy plugin validate plugin --strict && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 02967f81050cfcd5f8b2ef6be1a76a6f7d5dbf0ddb2538f4cac45c1ce5543da4
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_5b53264fef89
  commit_sha: 11d12d57a2349fe35fe21f513bc869a6c5fb7c3b
  files_modified:
  - plugin/assets/logo.svg
  - plugin/mcp_config.json
  - plugin/plugin.json
  - plugin/rules/AGENTS.md
  - plugin/scripts/launch-vault.sh
  - plugin/skills/key-manager/SKILL.md
  verification_summary: 'agy plugin validate plugin --strict && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 250 passed in 16.23s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-03.1 — Author Antigravity Plugin Bundle (plugin/)

## 1. Role & Objective

You are a Tier 3 Execution Worker (`pa-engineer`) implementing **WO-03.1** for **PR-03** (`pr-03-antigravity-plugin`).

Your objective is to create the complete, self-contained Antigravity plugin bundle under `plugin/` so `key-manager-mcp` can be installed and managed as a single namespaced Antigravity plugin (`key-manager`, MCP server `key-manager_vault`), passing `agy plugin validate plugin --strict` with zero errors and zero warnings.

## 2. Strict Boundary Box & Constraints

- **Allowed files (write/create ONLY within these paths):**
  - `plugin/plugin.json`
  - `plugin/mcp_config.json`
  - `plugin/assets/logo.svg`
  - `plugin/skills/key-manager/SKILL.md`
  - `plugin/rules/AGENTS.md`
  - `plugin/scripts/**` (if using a `${PLUGIN_ROOT}` launcher script)
  - Part II (`status`, `completion`, and `## Completion Report`) of this `WORKORDER.md`
- **Forbidden:** Do NOT edit `scripts/`, `README.md`, `tests/`, `key_manager/`, `ui/`, or `PROJECT.md`. Do NOT run branch/remote git commands (`git push`, `git checkout`, `git switch`, `git branch`, `git rebase`, `git merge`, `gh pr *`).
- **Required Skills:** Read and follow the `plugin` and `mcp-app-development` skills injected in your context, especially the `plugin.json` schema table and `rules/AGENTS.md` restrictions.
- **No Unknown Top-Level Fields:** `plugin/plugin.json` MUST contain ONLY fields from the official Antigravity allowlist (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
- **No YAML Frontmatter in Rules:** `plugin/rules/AGENTS.md` MUST be plain markdown with **no** `---` YAML frontmatter and MUST be strictly under `8 KB` (`< 8192` bytes).
- **One-Way Secret Flow:** Neither `SKILL.md` nor `AGENTS.md` may ever instruct an agent to ask for, read, echo, or pass plaintext secrets/passwords in chat or shell commands.

## 3. Line-Item Instructions

1. **Create `plugin/plugin.json`:**
   - Use valid JSON with ONLY allowed top-level fields:
     - `"name": "key-manager"`
     - `"displayName": "Key Manager"`
     - `"version": "0.1.0"` (matching `pyproject.toml`)
     - `"description"`: Concise 1–2 sentence description covering the encrypted credential vault, zero-leakage execution proxy (`authenticated_request`, `run_with_credential`, `ssh_command`), and interactive MCP App UI (`open_vault`, `request_unlock`).
     - `"logo": "assets/logo.svg"`
     - `"repository": {"type": "git", "url": "https://github.com/matthewmcneill/key-manager-mcp"}`
     - `"suggestedPrompts"`: Array of **exactly 3** concise, high-signal starter prompts (e.g., opening the Key Manager vault console, checking credential status and unlocking a service, and registering/importing a new API token or SSH key).
   - Verify no unknown top-level fields are present.

2. **Create `plugin/assets/logo.svg`:**
   - Author a crisp, clean square SVG (`viewBox="0 0 128 128"`, `width="128"`, `height="128"`).
   - Include roughly 10% empty margin inside the `128x128` frame so center-cropping does not clip edges.
   - Design a clear vault/shield + key emblem using a high-contrast palette (e.g., rich slate/indigo/emerald strokes & fills or explicit accessible fills) that reads crisply on both light and dark Antigravity themes without external font or image references.

3. **Create `plugin/mcp_config.json` (and optional `plugin/scripts/launch-vault.sh`):**
   - Define `"mcpServers": { "vault": { ... } }` so Antigravity namespaces the tools under `key-manager_vault`. (Do NOT name the server `"key-manager"` or a generic name like `"server"`.)
   - Configure stdio launch of the repo's `.venv/bin/python -m key_manager.server`:
     - Prefer a clean POSIX shell launcher `plugin/scripts/launch-vault.sh` (`chmod +x`) invoked via `"command": "${PLUGIN_ROOT}/scripts/launch-vault.sh"` (or direct `args` if preferred), where the launcher:
       1. Resolves `${KEY_MANAGER_REPO_ROOT}/.venv/bin/python` if `KEY_MANAGER_REPO_ROOT` is set.
       2. Resolves `$(cd "${PLUGIN_ROOT}/.." && pwd)/.venv/bin/python` (works automatically when `~/.gemini/config/plugins/key-manager` is symlinked to `<repo>/plugin`).
       3. Falls back to resolving `~/.local/bin/key-manager` (or `command -v key-manager`) realpath to locate its sibling `.venv/bin/python`, or `uv` / `python3 -m key_manager.server`.
       4. `exec`s `"$PYTHON_BIN" -m key_manager.server` cleanly over stdio without writing anything to stdout.
     - Run `agy plugin validate plugin --strict` after creating `plugin/scripts/launch-vault.sh` to confirm the loader emits **zero errors and zero warnings**. If `agy plugin validate --strict` warns about any path/script inside `plugin/`, adapt immediately so `--strict` passes cleanly.

4. **Create `plugin/skills/key-manager/SKILL.md`:**
   - Include valid YAML frontmatter:
     ```yaml
     ---
     name: key-manager
     description: ...
     ---
     ```
   - Document the end-to-end `key-manager_vault` agent workflow:
     - **Discovery:** Call `list_credentials` (or `credential_status` for a specific service) first to inspect configured services, types (`secret`, `ssh`, `oauth`), and lock state.
     - **Interactive Unlock / Management (MCP App UI):**
       - Call `request_unlock(service, ttl, suggested_env_var?, suggested_description?)` when a needed service is locked or missing so the user receives the compact inline unlock/register card (`ui://key-manager/unlock-card.html`).
       - Call `open_vault(filter?, focus_service?)` to open the full Key Manager Vault Console (`ui://key-manager/vault.html`) in the `aux_pane` / `global` view for multi-service management, secret import, SSH unlock/lock, and the `AuditLog` view.
     - **Secure Execution (No Secret Leakage):** Use `authenticated_request`, `run_with_credential`, and `ssh_command` with service names — credentials are injected server-side and never returned to the model.
     - **Password-Required TTL Policy:** Extending or refreshing an unlocked credential's TTL always requires re-entering the vault password (or SSH passphrase) in the UI or CLI; there is no passwordless `extend_ttl`.
     - **CLI Fallback (Non-UI / `agy` CLI clients):** `key-manager status`, `key-manager unlock <service> [ttl]`, `key-manager lock <service> | --all`, `key-manager add`, `key-manager import <service>`. Note that `km_app_*` tools are app-only (`io.modelcontextprotocol/ui`) and reject non-UI callers.

5. **Create `plugin/rules/AGENTS.md`:**
   - Plain markdown only — **NO YAML frontmatter** (must not begin with `---`), and keep size well under `8 KB` (aim for ~1–2 KB).
   - State clear operating rules for any agent when the plugin is active:
     1. **Never ask users to paste secrets, API tokens, or vault passwords into chat.** Use `request_unlock` or `open_vault` so passwords enter strictly through the MCP App `<input type="password">` form, or tell the user to run `key-manager unlock <service>` in their own terminal.
     2. **Never run interactive `getpass` CLI commands via `run_command`** (`key-manager unlock`, `key-manager import`, `key-manager add` when prompting, `key-manager encrypt`, `key-manager generate`) because headless subshells cannot handle interactive password prompts safely.
     3. **Never echo, log, or inspect `~/.key-manager/vault/*.enc` or attempt to bypass `CredentialStore` / `km_app_*` capability gating.**
     4. **Respect password-required TTL extension:** Do not look for or suggest passwordless TTL extension; prompt via `request_unlock` / `open_vault` or terminal `key-manager unlock`.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

1. Run:
   ```bash
   agy plugin validate plugin --strict
   /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v
   ```
2. Verify `plugin/rules/AGENTS.md` has size `< 8192` bytes and no leading `---`, and `plugin/plugin.json` contains only allowed top-level fields and 3 `suggestedPrompts`.
3. Stamp the cryptographic receipt using `pa wo verify WO-03.1` (if required by your workflow) and complete Part II (`status`, `completion`, and `## Completion Report`) of this `WORKORDER.md`.
4. If any blocker requires modifying a file outside `allowed_files`, set `status: ESCALATED_TO_PA` and stop cleanly.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Implemented Bundle Files
- `plugin/plugin.json`: Antigravity plugin manifest (`name: "key-manager"`, `displayName: "Key Manager"`, `version: "0.1.0"`, `logo: "assets/logo.svg"`, `repository`, 3 `suggestedPrompts`; strictly allowlisted top-level fields).
- `plugin/mcp_config.json`: Defines server `"vault"` (`key-manager_vault`) running `sh` with `"${PLUGIN_ROOT}/scripts/launch-vault.sh"` in `args`.
- `plugin/scripts/launch-vault.sh`: Executable POSIX `sh` launcher resolving Python via `KEY_MANAGER_REPO_ROOT`, physical `cd -P` relative `.venv/bin/python`, `~/.local/bin/key-manager` / `PATH` `key-manager` symlink realpath, or `uv` / `python3`, exec'ing `key_manager.server` over stdio with zero stdout noise.
- `plugin/assets/logo.svg`: `128x128` square vault-dial and key emblem (~11% margin, high-contrast slate/indigo/emerald/white palette).
- `plugin/skills/key-manager/SKILL.md`: Agent skill covering `list_credentials` / `credential_status` -> `request_unlock` / `open_vault` -> `authenticated_request` / `run_with_credential` / `ssh_command`, password-required TTL extension, `io.modelcontextprotocol/ui` app-only gating on `km_app_*`, and CLI fallbacks.
- `plugin/rules/AGENTS.md`: Plain markdown operating rules (1,867 bytes, no YAML frontmatter) enforcing one-way secret flow, forbidding `getpass` CLI calls in `run_command`, forbidding `.enc` inspection or capability bypass, and enforcing password-required TTL extension.

### Decisions Made & Dead Ends
- **Decision (`mcp_config.json` `${PLUGIN_ROOT}` expansion):** `agy plugin validate --strict` flagged `"command": "${PLUGIN_ROOT}/scripts/launch-vault.sh"` (warning: `${PLUGIN_ROOT}` is only expanded in `args`/`env`/`cwd`, not `command`) and flagged `"env": {"PLUGIN_ROOT": "${PLUGIN_ROOT}"}` (warning: `PLUGIN_ROOT` is already injected automatically). Switched to `"command": "sh"` with `"args": ["${PLUGIN_ROOT}/scripts/launch-vault.sh"]`, achieving zero findings under `--strict`.
- **Decision (`launch-vault.sh` symlink resolution):** Resolved `key-manager` binary's realpath (`~/.local/bin/key-manager` -> `<repo>/.venv/bin/key-manager`) rather than `.venv/bin/python`'s realpath (which points to the base interpreter without `key_manager`), and verified `import key_manager` before `exec`.

### Verification
- `agy plugin validate plugin --strict`: `✔ Validation passed` (1 skill, 1 rule, 1 mcpServer, 0 errors, 0 warnings).
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: `250 passed in 14.90s`.
- Verified `launch-vault.sh` MCP `initialize` stdio handshake across symlinked `PLUGIN_ROOT`, `KEY_MANAGER_REPO_ROOT` override, and `~/.local/bin/key-manager` symlink fallback.
