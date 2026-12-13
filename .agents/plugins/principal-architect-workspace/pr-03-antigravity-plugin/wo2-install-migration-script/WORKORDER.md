---
schema_version: 1
wo_id: WO-03.2
pr_id: PR-03
title: Implement Plugin Installer & Safe mcp_config.json Migration Script
complexity: standard
status: COMPLETED
allowed_files:
- scripts/install_plugin.py
forbidden_files: []
required_skills:
- plugin
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  scripts/install_plugin.py --dry-run && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 81f02aacbfc6a992be8224c731d12d7731c41bfa0c0c76f2df155f203cc863bb
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_7b512e0cc5c3
  commit_sha: 67d5b346ad4be09aeb909431a5aa9f56930b248a
  files_modified:
  - scripts/install_plugin.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    scripts/install_plugin.py --dry-run && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 250 passed in 16.17s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-03.2 — Implement Plugin Installer & Safe mcp_config.json Migration Script

## 1. Role & Objective

You are a Tier 3 Execution Worker (`pa-engineer`) implementing **WO-03.2** for **PR-03** (`pr-03-antigravity-plugin`).

Your objective is to implement `scripts/install_plugin.py` to validate the `plugin/` bundle, install/link it into `~/.gemini/config/plugins/key-manager`, ensure the `~/.local/bin/key-manager` CLI symlink points to `<repo>/.venv/bin/key-manager`, and safely migrate off any standalone `"key-manager"` entry in `~/.gemini/config/mcp_config.json` (with `--dry-run`, timestamped backup, and atomic permission-preserving writes) so two server instances never compete for `~/.key-manager/sock`.

## 2. Strict Boundary Box & Constraints

- **Allowed files (write/create ONLY within these paths):**
  - `scripts/install_plugin.py`
  - Part II (`status`, `completion`, and `## Completion Report`) of this `WORKORDER.md`
- **Forbidden:** Do NOT edit `plugin/`, `README.md`, `tests/`, `key_manager/`, `ui/`, or `PROJECT.md`. Do NOT run branch/remote git commands (`git push`, `git checkout`, `git switch`, `git branch`, `git rebase`, `git merge`, `gh pr *`).
- **DO NOT mutate live user files during execution:** When verifying `scripts/install_plugin.py`, run ONLY with `--dry-run` (or against a temporary directory in tests) — NEVER overwrite the user's live `~/.gemini/config/mcp_config.json` or `~/.gemini/config/config.json`.
- **Never touch `~/.gemini/config/config.json` or `~/.key-manager/`:** Per PR-03 Charter Non-Goals and `plugin` skill rules, the script must NEVER read/write `~/.gemini/config/config.json` or modify `~/.key-manager/` vault/manifest files.

## 3. Line-Item Instructions

1. **Design `scripts/install_plugin.py` with clean, testable functions (stdlib-only, Python >= 3.11):**
   Keep core operations as importable, path-parameterized functions so `tests/test_plugin_manifest.py` (WO-03.3) can unit-test every step against `tmp_path`:
   - `ALLOWED_PLUGIN_FIELDS`: `frozenset({"name", "displayName", "version", "description", "logo", "suggestedPrompts", "author", "homepage", "repository", "disabled"})`.
   - `validate_plugin_bundle(plugin_dir: Path, run_agy: bool = True) -> list[str]`:
     - Checks `plugin_dir / "plugin.json"` exists, parses JSON, rejects any unknown top-level keys outside `ALLOWED_PLUGIN_FIELDS`, verifies `name` is `"key-manager"`, `suggestedPrompts` (if present) is a list of `1..3` non-empty strings, and `logo` (if present) is a relative path pointing to an existing file inside `plugin_dir` (rejecting absolute paths or `..` traversal).
     - Checks `plugin_dir / "mcp_config.json"` exists, parses JSON, has `"mcpServers"` containing `"vault"` (and warns/errors if named `"key-manager"`).
     - Checks `plugin_dir / "rules" / "AGENTS.md"` (if present) is valid UTF-8, `< 8192` bytes, and does NOT start with YAML frontmatter (`---`).
     - Checks `plugin_dir / "skills" / "key-manager" / "SKILL.md"` exists and starts with YAML frontmatter containing `name` and `description`.
     - When `run_agy=True` and `shutil.which("agy")` is found, invokes `agy plugin validate <plugin_dir> --strict` (raising a clear error if non-zero). If `agy` is not on `PATH`, records a non-fatal note and still succeeds on local validation.
   - `install_plugin_link(plugin_dir: Path, target_dir: Path, *, copy: bool = False, force: bool = False, dry_run: bool = False) -> str`:
     - Default mode (`copy=False`): ensures `target_dir.parent` exists (`mkdir(parents=True, exist_ok=True)` unless `dry_run`), creates/updates symlink `target_dir -> plugin_dir.resolve()`.
     - Idempotent: if `target_dir` is already a symlink pointing to `plugin_dir.resolve()`, reports already up-to-date without touching it.
     - If `target_dir` is a symlink pointing elsewhere, replaces it atomically (`unlink` + `symlink_to`, or planned action in `dry_run`).
     - If `target_dir` is a real directory/file: raises an informative error unless `force=True` (in which case backs it up to a timestamped `.bak` or replaces when `--copy` is used).
     - Optional `copy=True`: copies `plugin_dir` tree cleanly to `target_dir` (preserving executable bits on scripts).
   - `ensure_cli_symlink(venv_cli: Path, bin_link: Path, *, dry_run: bool = False) -> str`:
     - Validates `venv_cli` exists (or warns clearly in `dry_run` if missing).
     - Ensures `bin_link.parent` exists (`~/.local/bin`), creates/updates symlink `bin_link -> venv_cli.resolve()` idempotently.
     - Does not clobber a non-symlink regular binary at `bin_link` unless `force=True`.
   - `migrate_mcp_config(mcp_config_path: Path, *, server_key: str = "key-manager", dry_run: bool = False) -> dict`:
     - Returns structured status dict (e.g. `{"changed": bool, "backup_path": Path | None, "removed_key": str | None, "message": str}`).
     - If `mcp_config_path` does not exist or `server_key` is not in `data.get("mcpServers", {})`, returns `changed=False` without creating any backup or rewriting the file.
     - If `server_key` IS present in `mcpServers`:
       - In `dry_run=True`: reports the exact backup path and removal plan without writing or modifying anything on disk.
       - In `dry_run=False`:
         - Creates a timestamped backup `<mcp_config_path>.bak.<YYYYMMDDTHHMMSS>` (preserving mode bits, or ensuring `0o600` if original was restrictive; never overwriting an existing backup name).
         - Removes `mcpServers[server_key]` while preserving all other entries in `mcpServers` and all other top-level keys untouched.
         - Writes updated JSON (`indent=2` + trailing newline) via a temporary file in `mcp_config_path.parent`, copies original file mode (`os.chmod(tmp, st_mode)`), and atomically replaces `mcp_config_path` with `os.replace`.

2. **CLI interface (`main(argv: list[str] | None = None) -> int`):**
   - Resolve repo root automatically from `Path(__file__).resolve().parent.parent`.
   - Flags:
     - `--dry-run`: Print every planned validation, symlink, and migration step without mutating disk.
     - `--plugin-dir`: Default `<repo>/plugin`.
     - `--target-dir`: Default `~/.gemini/config/plugins/key-manager`.
     - `--mcp-config`: Default `~/.gemini/config/mcp_config.json`.
     - `--bin-dir`: Default `~/.local/bin` (symlink name `key-manager` -> `<repo>/.venv/bin/key-manager`).
     - `--copy`: Copy plugin files instead of symlinking.
     - `--force`: Replace conflicting non-symlink targets (backing up existing directory if present).
     - `--skip-agy`: Skip calling `agy plugin validate` CLI.
     - `--skip-migrate`: Skip removing standalone `key-manager` from `mcp_config.json`.
   - Print clear human-readable summary at the end reminding the user to enable/manage the plugin via `[key-manager](customization://key-manager)` or reload Antigravity, and confirming `~/.key-manager/` was left untouched.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

1. Run:
   ```bash
   /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python scripts/install_plugin.py --dry-run
   /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v
   ```
2. Verify `--dry-run` exits `0`, performs full validation on `plugin/`, reports the planned plugin symlink, `~/.local/bin/key-manager` check, and standalone `mcp_config.json` migration plan without modifying any file on disk.
3. Stamp the cryptographic receipt using `pa wo verify WO-03.2` (if required by your workflow) and complete Part II (`status`, `completion`, and `## Completion Report`) of this `WORKORDER.md`.
4. If any blocker requires modifying a file outside `allowed_files`, set `status: ESCALATED_TO_PA` and stop cleanly.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Implemented Installer & Migration Script
- [`scripts/install_plugin.py`](file:///Users/mcneillm/Documents/Projects/key-manager-mcp/scripts/install_plugin.py): Stdlib-only Python >= 3.11 module and CLI (`main(argv=None) -> int`):
  - `ALLOWED_PLUGIN_FIELDS`: Exact allowlist of the 10 Antigravity `plugin.json` top-level keys (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
  - `validate_plugin_bundle(plugin_dir, run_agy=True) -> list[str]`: Validates `plugin.json` (allowlisted keys, `name == "key-manager"`, `1..3` non-empty string `suggestedPrompts`, safe relative `logo` inside `plugin_dir`), `mcp_config.json` (`mcpServers.vault` present, `"key-manager"` collision rejected), `rules/AGENTS.md` (UTF-8, `< 8192` bytes, no leading `---`), `skills/key-manager/SKILL.md` (valid YAML frontmatter with non-empty `name` and `description`), and optional `agy plugin validate <dir> --strict` (non-fatal note when `agy` is absent, `ValueError` on non-zero exit).
  - `install_plugin_link(plugin_dir, target_dir, *, copy=False, force=False, dry_run=False) -> str`: Idempotent symlink installation (atomic temp-symlink + `os.replace` for stale/broken symlinks), `FileExistsError` on non-symlink collisions unless `force=True` (backs up existing directory/file to unique `.bak.<YYYYMMDDTHHMMSS>`), and `--copy` mode via `shutil.copytree(..., copy_function=shutil.copy2)` preserving script executable bits.
  - `ensure_cli_symlink(venv_cli, bin_link, *, force=False, dry_run=False) -> str`: Idempotently links `bin_link -> venv_cli.resolve()`, warns cleanly in `--dry-run` if `venv_cli` is missing, and refuses to overwrite non-symlink files unless `force=True`.
  - `migrate_mcp_config(mcp_config_path, *, server_key="key-manager", dry_run=False) -> dict`: Returns `{"changed", "backup_path", "removed_key", "message"}`; performs zero disk writes when `dry_run=True` or `server_key` is absent; creates non-colliding timestamped `<path>.bak.<YYYYMMDDTHHMMSS>` preserving exact bytes/permissions, preserves sibling `mcpServers` and top-level keys, and writes updated JSON atomically via temp file in `mcp_config_path.parent` + `os.chmod` + `os.replace`.
  - CLI flags: `--dry-run`, `--plugin-dir`, `--target-dir`, `--mcp-config`, `--bin-dir`, `--copy`, `--force`, `--skip-agy`, `--skip-migrate`, printing a `[key-manager](customization://<dir>)` management link and confirming `~/.key-manager/` and `~/.gemini/config/config.json` were untouched.

### Decisions Made & Dead Ends
- **Decision (Stdlib YAML frontmatter parser):** Implemented `_parse_yaml_frontmatter` using stdlib only so `scripts/install_plugin.py` has zero third-party dependencies while supporting folded/literal multiline YAML scalars (`>-`, `>`, `|-`, `|`) used by `plugin/skills/key-manager/SKILL.md`.
- **Decision (Restrictive-mode backup & atomic symlink replacement):** `_write_backup_bytes` creates backup files exclusively (`O_CREAT | O_EXCL`) with mode `0o600` (if source lacks owner-write) before calling `os.chmod(backup_path, orig_mode)` to preserve even read-only restrictive modes (`0o400`/`0o600`) without transient world-readable exposure; `_atomic_symlink` uses a temp symlink + `os.replace` in `link_path.parent` to update stale symlinks atomically.
- **Dead ends:** None encountered.

### Verification
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python scripts/install_plugin.py --dry-run`: Exited `0`, validated `plugin/` (`plugin.json`, `mcp_config.json`, `rules/AGENTS.md` 1867 bytes, `skills/key-manager/SKILL.md`, and `agy plugin validate --strict`), reported planned plugin symlink, confirmed `~/.local/bin/key-manager` already up-to-date, and reported dry-run migration plan for `~/.gemini/config/mcp_config.json` (preserving 13 sibling servers) with zero mutations on disk.
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: `250 passed in 16.13s`.
- Verified all validation failure branches, symlink/copy/force transitions, and permission-preserving `migrate_mcp_config` flows in an isolated ephemeral `TemporaryDirectory`.
