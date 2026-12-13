---
schema_version: 1
pr_id: PR-03
github_pr: 3
audit_round: 1
head_sha: cd24115b0505486cf2fddd3f6c1abd1c26d97588
auditor_harness: antigravity
verdict: APPROVED
findings:
- id: NON-BLOCKING-1
  axis: edge_cases
  file_path: scripts/install_plugin.py
  line_range: L193-L300
  summary: Local fallback validation in validate_plugin_bundle() checks name, allowlisted
    keys, suggestedPrompts, and logo path safety, but when agy CLI is unavailable
    or --skip-agy is passed it does not verify non-empty version/description in plugin.json,
    exact SKILL.md frontmatter name match (key-manager), or existence/executable bits
    of ${PLUGIN_ROOT}/scripts/... targets referenced in mcp_config.json.
  remediation: Tighten _validate_plugin_manifest(), _validate_mcp_config(), and _validate_skill_markdown()
    to enforce non-empty version/description, skill_name == EXPECTED_PLUGIN_NAME,
    and existence/executable checks for ${PLUGIN_ROOT}/scripts/... arguments even
    when --skip-agy is used.
- id: NON-BLOCKING-2
  axis: edge_cases
  file_path: plugin/scripts/launch-vault.sh
  line_range: L28-L103
  summary: When KEY_MANAGER_REPO_ROOT is explicitly set to a checkout that has pyproject.toml
    without a .venv yet (intending uv run fallback), Steps 2-3 continue probing PLUGIN_ROOT
    and ~/.local/bin/key-manager and may exec a different checkout's .venv Python
    if one exists on the machine.
  remediation: When KEY_MANAGER_REPO_ROOT is explicitly set and lacks .venv/bin/python*,
    prefer uv run --directory "$KEY_MANAGER_REPO_ROOT" if uv is available and pyproject.toml
    exists before falling back to unrelated checkouts.
---

<!-- pa:audit pr_id=PR-03 round=1 head_sha=cd24115b0505486cf2fddd3f6c1abd1c26d97588 verdict=APPROVED blocking=0 major=2 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 2 non-blocking)

# Cold-Firewall Audit Report — PR-03 (Round 1)

**PR:** `PR-03` (`pr-03-antigravity-plugin`, GitHub PR #3)
**Branch:** `feat/pr-03-antigravity-plugin` (base: `feat/pr-02-mcp-app-ui`)
**Audited HEAD SHA:** `cd24115b0505486cf2fddd3f6c1abd1c26d97588`
**Verdict:** `APPROVED`



## 1. Verification Floor & Runtime Checks

- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **268 passed in 18.53s** (0 failures, 0 skipped), including all 18 tests in `tests/test_plugin_manifest.py` (`test_agy_plugin_validate_strict` executed and passed without skipping).
- `agy plugin validate plugin --strict` (and `--strict --json`): exited `0` (`skills 1 · agents 0 · rules 1 · hooks 0 · mcpServers 1 · sidecars 0`, `"findings": []`).
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python scripts/install_plugin.py --dry-run`: exited `0`, validated `plugin/`, reported planned symlink creation (`~/.gemini/config/plugins/key-manager -> .../plugin`), confirmed `~/.local/bin/key-manager` symlink status, previewed `mcp_config.json` backup + removal of standalone `key-manager` (preserving 13 sibling servers), and left live `~/.gemini/config/plugins/key-manager` and `~/.gemini/config/mcp_config.json.bak*` uncreated.
- `sh -n plugin/scripts/launch-vault.sh`: exited `0`.
- `cd ui && npm run typecheck && npm test`: `tsc --noEmit` exited `0`; `vitest run` passed **4 test files, 36 tests**.



## 2. Five-Axis Evaluation

1. **Spec Alignment (`spec_alignment`):**
   - `plugin/plugin.json`: declares `name: "key-manager"`, `displayName: "Key Manager"`, `version: "0.1.0"`, `description`, `logo: "assets/logo.svg"`, `repository`, and 3 `suggestedPrompts` with zero unknown top-level fields.
   - `plugin/mcp_config.json` & `plugin/scripts/launch-vault.sh`: defines `mcpServers.vault` (namespaced `key-manager_vault`, avoiding `"key-manager"` collision) invoking `sh ${PLUGIN_ROOT}/scripts/launch-vault.sh` cleanly over stdio; `launch-vault.sh` (`0o755`) resolves `.venv/bin/python` via `KEY_MANAGER_REPO_ROOT`, physical `${PLUGIN_ROOT}/..`, or `~/.local/bin/key-manager` / `PATH`, with `uv` / `python3` fallbacks and zero stdout output prior to `exec`.
   - `plugin/assets/logo.svg`: `128x128` viewBox with ~12.5% outer margin and high-contrast dual-theme vault/key emblem.
   - `plugin/skills/key-manager/SKILL.md`: valid YAML frontmatter (`name: key-manager`, `description`) accurately documenting `list_credentials`, `credential_status`, `request_unlock`, `open_vault`, `authenticated_request`, `run_with_credential`, `ssh_command`, password-required TTL extension, `km_app_*` capability boundaries, and `key-manager` CLI commands.
   - `plugin/rules/AGENTS.md`: plain markdown without YAML frontmatter, `1,867` bytes (`< 8,192`), covering chat secret prohibition, non-interactive `getpass` restriction, ciphertext/proxy isolation, and password-required TTL extension.
   - `scripts/install_plugin.py`: stdlib-only installer/migrator supporting bundle validation + `agy plugin validate --strict`, symlink or `--copy` plugin installation, `~/.local/bin/key-manager` symlink safety, and atomic `mcp_config.json` migration with `--dry-run`, exclusive `O_EXCL` `.bak.<YYYYMMDDTHHMMSS>` backup, and permission preservation.
   - `README.md`: accurately documents Security Architecture, MCP App UI (`open_vault`, `request_unlock`), model-facing & `km_app_*` tools, password-required TTL policy, Antigravity plugin install/migration, CLI reference, environment variables, and UI dev/test commands.
2. **System Invariants (`invariants`):**
   - Single-instance socket ownership enforced via `mcpServers.vault` namespace and standalone `"key-manager"` removal in `migrate_mcp_config()`.
   - Non-goals upheld: zero mutations or references to `~/.gemini/config/config.json`, `JetboxWriteState`, `InstallCustomization`, or `DeletePlugin`, and live `~/.gemini/` and `~/.key-manager/` remain untouched during tests and `--dry-run`.
3. **Edge Cases (`edge_cases`):**
   - Broken symlink replacement, non-symlink collision preservation unless `--force` is passed, relative vs. absolute symlink resolution, exclusive backup creation (`O_CREAT | O_EXCL`), permission bit preservation across backup and atomic replace, CRLF/BOM frontmatter handling, and `logo` traversal checks are handled safely. Two non-blocking edge cases recorded (`NON-BLOCKING-1`, `NON-BLOCKING-2`).
4. **Test Quality (`test_quality`):**
   - `tests/test_plugin_manifest.py` (18 tests) verifies `plugin.json` schema and logo SVG, `mcp_config.json` and launcher executable permissions, `AGENTS.md` size/UTF-8/no-frontmatter, `SKILL.md` PyYAML frontmatter, live `agy plugin validate plugin --strict`, validator rejection paths, symlink/copy/collision/CLI-guard lifecycles, `mcp_config.json` `--dry-run` / backup / mode-preservation / sibling-preservation, and end-to-end `main()` isolated under `tmp_path`.
5. **Scope Hygiene (`scope_hygiene`):**
   - All product changes in `git diff --name-only feat/pr-02-mcp-app-ui..HEAD` reside strictly within `charter.allowed_modules` (`plugin/**`, `scripts/**`, `README.md`, `tests/test_plugin_manifest.py`), alongside PA control-plane files under `.agents/plugins/principal-architect-workspace/pr-03-antigravity-plugin/`. Working tree is clean (`git status --porcelain` empty) with zero hardcoded local `/Users/` or `/home/` paths or `hermes` references.
