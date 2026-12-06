---
schema_version: 1
wo_id: WO-01.2
pr_id: PR-01
title: AuditLog Ring Buffer & SSH Lock/Unlock Lifecycle
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/store.py
- key_manager/ssh.py
- key_manager/cli.py
- tests/test_store.py
- tests/test_ssh.py
- tests/test_cli.py
forbidden_files:
- key_manager/server.py
- key_manager/ui_assets.py
- pyproject.toml
- .gitignore
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 65d25d5c31ed9c348d0100773dfceaf3796e98f3d61aa9e788ff42b96a542fed
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_8ad664e5e7b3
  commit_sha: 6be4dfc06fcf579d65cd49af07f7f4fd92e20a67
  files_modified:
  - key_manager/cli.py
  - key_manager/ssh.py
  - key_manager/store.py
  - tests/test_cli.py
  - tests/test_ssh.py
  - tests/test_store.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 152 passed in 14.45s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-01.2 — AuditLog Ring Buffer & SSH Lock/Unlock Lifecycle

## 1. Role & Objective

Add an in-memory `AuditLog` ring buffer (capped at 100 events) with target-sanitization helpers in `key_manager/store.py`, implement shared SSH agent lifecycle helpers (`remove_ssh_key` via `ssh-add -d` and `add_ssh_key_with_askpass` via an ephemeral `0o700` `SSH_ASKPASS` helper) in `key_manager/ssh.py`, and wire `ssh-add -d` into `cli.py` `cmd_lock`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/store.py`, `key_manager/ssh.py`, `key_manager/cli.py`, `tests/test_store.py`, `tests/test_ssh.py`, `tests/test_cli.py`.
- **Forbidden files:** `key_manager/server.py`, `key_manager/ui_assets.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **One-way secret flow:**
  - `AuditLog` MUST NEVER store secrets, passwords, HTTP headers, HTTP bodies, query strings, or environment variable values.
  - `add_ssh_key_with_askpass` MUST NEVER write the SSH passphrase to disk (pass it via environment variable `KM_SSH_PASSPHRASE` read by a static `0o700` helper script, and unlink the script in `finally`).

## 3. Line-Item Instructions

1. **`AuditEvent` & `AuditLog` (`key_manager/store.py`):**
   - Define `AuditEvent` dataclass with fields matching `PROGRAM.md` §2:
     - `timestamp: str` (ISO-8601 UTC, e.g. `datetime.now(timezone.utc).isoformat()`)
     - `service: str`
     - `tool: str` (`"authenticated_request"`, `"run_with_credential"`, `"ssh_command"`, etc.)
     - `target: str`
     - `ok: bool`
     - `detail: str = ""`
     - `to_dict(self) -> dict[str, Any]`
   - Add target-sanitization helpers:
     - `sanitize_http_target(method: str, url_or_path: str) -> str`: parses path via `urllib.parse.urlparse(url_or_path).path or "/"`, strips query string/fragment/userinfo/host, returns `f"{method.upper()} {path}"`.
     - `sanitize_command_target(command: str) -> str`: extracts only the first token of `command` (using `shlex.split` with fallback to `command.strip().split()`), returning `""` if empty, never storing arguments/flags/env values.
   - Define thread-safe `AuditLog` (`maxlen: int = 100`, `collections.deque(maxlen=maxlen)`, `threading.Lock`):
     - `record(self, service: str, tool: str, target: str, ok: bool, detail: str = "") -> AuditEvent`
     - `recent(self, limit: int = 100) -> list[dict[str, Any]]` (returns up to `limit` serialized `AuditEvent` dicts in newest-first order).
     - `clear(self) -> None`
2. **SSH agent lifecycle helpers (`key_manager/ssh.py`):**
   - Create `key_manager/ssh.py` with:
     - `remove_ssh_key(key_path: str | Path) -> bool`:
       - If `not key_path`, return `False`.
       - Expand `Path(key_path).expanduser()`.
       - Best-effort invoke `subprocess.run(["ssh-add", "-d", str(expanded)], capture_output=True, text=True, timeout=5)` inside `try ... except (OSError, subprocess.SubprocessError)`. Return `True` iff `returncode == 0`, else `False`.
     - `add_ssh_key_with_askpass(key_path: str | Path, passphrase: str, ttl_seconds: int) -> tuple[bool, str]`:
       - Expand `Path(key_path).expanduser()`. If missing, return `(False, f"SSH key not found: {expanded}")`.
       - Create a temporary directory with `tempfile.mkdtemp(prefix="km-askpass-", dir=None)` and `os.chmod(tmp_dir, 0o700)` (or `0o700` script inside `0o700` dir).
       - Write static helper script `askpass.sh`:
         ```sh
         #!/bin/sh
         printf '%s\n' "$KM_SSH_PASSPHRASE"
         ```
         with `os.chmod(script_path, 0o700)`. Never write `passphrase` into any file!
       - Prepare `env = dict(os.environ)` with `env["SSH_ASKPASS"] = str(script_path)`, `env["SSH_ASKPASS_REQUIRE"] = "force"`, `env.setdefault("DISPLAY", "dummy:0")`, and `env["KM_SSH_PASSPHRASE"] = passphrase`.
       - Run `subprocess.run(["ssh-add", "-t", str(ttl_seconds), str(expanded)], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)`.
       - In `finally`, always delete `script_path` and `tmp_dir` (`shutil.rmtree(tmp_dir, ignore_errors=True)`).
       - Return `(True, "")` if `returncode == 0`, else return `(False, msg)` ensuring `passphrase` never appears in `msg`.
3. **Wire SSH lock hygiene into CLI (`key_manager/cli.py`):**
   - Import `remove_ssh_key` from `key_manager.ssh`.
   - In `cmd_lock`:
     - When `args.all` is set: load `manifest = _manifest()`, unload all from store via `client.unload_all()`, and for every service in `manifest.list_services()` where `svc.type == ServiceType.SSH and svc.key_path`, call `remove_ssh_key(svc.key_path)`.
     - When `args.service` is set: after `client.unload_credential(args.service)`, load `manifest = _manifest()` and if `args.service in manifest` and `svc.type == ServiceType.SSH and svc.key_path`, call `remove_ssh_key(svc.key_path)`.
4. **Unit tests:**
   - `tests/test_store.py`: test `AuditLog` ring buffer caps at 100 events, returns newest-first order, and `sanitize_http_target` / `sanitize_command_target` strip query strings, hosts, arguments, and secrets.
   - `tests/test_ssh.py`: test `remove_ssh_key` calls `ssh-add -d <expanded_path>` and handles missing `ssh-agent` / `OSError` / non-zero exit gracefully; test `add_ssh_key_with_askpass` passes `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE=force`, `KM_SSH_PASSPHRASE` env var, `stdin=DEVNULL`, never writes passphrase to the askpass script, verifies `0o700` permissions on script/dir during execution, and verifies temp dir/script cleanup even when `subprocess.run` fails or raises.
   - `tests/test_cli.py`: test `cmd_lock` invokes `remove_ssh_key` for SSH services (both `lock <service>` and `lock --all`).

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass.
- Run `pa wo verify WO-01.2` to stamp the verification receipt and commit `WO-01.2: AuditLog Ring Buffer & SSH Lock/Unlock Lifecycle`.
- If any blocker lies outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-01.2 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
