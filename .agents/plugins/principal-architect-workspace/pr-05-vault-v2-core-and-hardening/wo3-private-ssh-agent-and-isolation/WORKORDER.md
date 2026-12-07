---
schema_version: 1
wo_id: WO-05.3
pr_id: PR-05
title: Isolated Private SSH Agent Lifecycle & In-Memory Vault Key Loading
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/ssh.py
- tests/test_ssh.py
forbidden_files:
- key_manager/platform_sec.py
- key_manager/slots.py
- key_manager/vault.py
- key_manager/providers/__init__.py
- key_manager/providers/base.py
- key_manager/manifest.py
- key_manager/store.py
- key_manager/server.py
- key_manager/cli.py
- pyproject.toml
- .gitignore
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 670b35ceb48269386784cf063f7e8e1dd5a34000c2ab484bb1df006efc4634a1
completion:
  status: COMPLETED
  attempt_num: 2
  receipt_id: rcpt_3b38667e78e8
  commit_sha: a33553860d9cc080f90ffd896ae0cc0ed69baa73
  files_modified:
  - key_manager/ssh.py
  - tests/test_ssh.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 370 passed in 23.60s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-05.3 — Isolated Private SSH Agent Lifecycle & In-Memory Vault Key Loading

## 1. Role & Objective

Upgrade `key_manager/ssh.py` to manage an isolated `PrivateSshAgent` subprocess (`~/.key-manager/ssh-agent.sock`, `0o600`, lazy start + clean `stop()`, with POSIX `AF_UNIX` 104-byte path-length fallback and Windows OpenSSH pipe isolation checks) supporting both **vault-stored SSH private keys** (`ssh-add -t <ttl> -` via `stdin` pipe without ever writing a private key file to disk) and **linked SSH key files** (`key_path` + cross-platform ephemeral `SSH_ASKPASS`), completely isolated from the user's global `SSH_AUTH_SOCK`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/ssh.py`, `tests/test_ssh.py`.
- **Forbidden files:** `key_manager/platform_sec.py`, `key_manager/slots.py`, `key_manager/vault.py`, `key_manager/providers/__init__.py`, `key_manager/providers/base.py`, `key_manager/manifest.py`, `key_manager/store.py`, `key_manager/server.py`, `key_manager/cli.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **System invariants (`PROGRAM.md` §1 Invariants 1, 2 & 6):**
  - Never write decrypted SSH private keys or passphrases to temporary files on disk.
  - Never echo or leak SSH private key lines or passphrases in returned error tuples or exception strings.
  - Never fall back to or mutate the user's global `os.environ["SSH_AUTH_SOCK"]` inside `PrivateSshAgent`.
  - Keep existing module-level `remove_ssh_key(key_path)` and `add_ssh_key_with_askpass(key_path, passphrase, ttl_seconds)` signatures 100% backward compatible so all existing tests in `tests/test_ssh.py`, `tests/test_cli.py`, and `tests/test_server.py` pass unchanged.

## 3. Line-Item Instructions

1. **Extend existing helpers in `key_manager/ssh.py` with optional `auth_sock` & cross-platform `SSH_ASKPASS`:**
   - Import `secure_chmod_file` and `secure_mkdir` from `key_manager.platform_sec`.
   - Define `DEFAULT_PRIVATE_SSH_SOCKET = Path.home() / ".key-manager" / "ssh-agent.sock"` and `_WIN_ASKPASS_SCRIPT = "@echo off\r\necho %KM_SSH_PASSPHRASE%\r\n"`.
   - Update `_sanitize_error(message: str, passphrase: str = "", private_key_bytes: bytes | bytearray | None = None) -> str`:
     - Redact `passphrase` (when non-empty) with `"[REDACTED]"`.
     - When `private_key_bytes` is provided, decode UTF-8 lines (`errors="ignore"`) and redact any non-empty trimmed line of length `>= 6` (as well as `"PRIVATE KEY"` PEM blocks) with `"[REDACTED]"` so malformed key errors from `ssh-add` never leak key material.
   - Extend `remove_ssh_key(key_path: str | Path, *, auth_sock: str | Path | None = None) -> bool`:
     - Preserve exact existing `subprocess.run(["ssh-add", "-d", str(expanded)], capture_output=True, text=True, timeout=5)` call **without** `env=` when `auth_sock is None` (preserving `tests/test_ssh.py::TestRemoveSshKey::test_calls_ssh_add_d_with_expanded_path`).
     - When `auth_sock is not None`, pass `env=_isolated_agent_env(auth_sock)` (copy of `os.environ` with `SSH_AGENT_PID` popped and `SSH_AUTH_SOCK=str(auth_sock)`).
   - Extend `add_ssh_key_with_askpass(key_path: str | Path, passphrase: str, ttl_seconds: int, *, auth_sock: str | Path | None = None) -> tuple[bool, str]`:
     - Preserve existing validation and behavior when `auth_sock is None`.
     - When `auth_sock is not None`, set `env["SSH_AUTH_SOCK"] = str(auth_sock)` and `env.pop("SSH_AGENT_PID", None)`.
     - Use `askpass.bat` (`_WIN_ASKPASS_SCRIPT`) when `os.name == "nt"` and `askpass.sh` (`_ASKPASS_SCRIPT`) on POSIX, applying `secure_chmod_file(script_path, 0o700)` and cleaning up `tmp_dir` in `finally:`.

2. **Add in-memory private-key loading & isolated agent key management (`key_manager/ssh.py`):**
   - `add_ssh_key_from_memory(private_key_bytes: bytes | bytearray, ttl_seconds: int, *, passphrase: str = "", auth_sock: str | Path) -> tuple[bool, str]`:
     - Require `auth_sock` to be non-empty (`ValueError` / `(False, "Isolated SSH agent socket is required")` if missing so vault keys are never accidentally piped into a global agent).
     - Validate `ttl_seconds` (`not isinstance(ttl_seconds, bool) and isinstance(ttl_seconds, int) and ttl_seconds > 0`) and non-empty `private_key_bytes`.
     - Build isolated `env = _isolated_agent_env(auth_sock)`.
     - If `passphrase` is non-empty: create ephemeral `0o700` askpass script (`SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE="force"`, `KM_SSH_PASSPHRASE=passphrase`, `DISPLAY`). Else set `env["SSH_ASKPASS_REQUIRE"] = "never"`.
     - Run `subprocess.run(["ssh-add", "-t", str(ttl_seconds), "-"], input=bytes(private_key_bytes), env=env, capture_output=True, timeout=15)` and clean up any askpass directory in `finally:`.
     - Return `(True, "")` on `returncode == 0`, else `(False, _sanitize_error(stderr_or_stdout, passphrase, private_key_bytes))`.
   - `remove_all_ssh_keys(*, auth_sock: str | Path) -> bool`:
     - Require non-empty `auth_sock` (return `False` if empty/None — never run `ssh-add -D` without an explicit isolated `auth_sock`!).
     - Run `subprocess.run(["ssh-add", "-D"], env=_isolated_agent_env(auth_sock), capture_output=True, text=True, timeout=5)` and return `returncode == 0`.

3. **Implement `PrivateSshAgent` (`key_manager/ssh.py`):**
   - Thread-safe manager for an isolated `ssh-agent` subprocess:
     - `__init__(self, socket_path: Path = DEFAULT_PRIVATE_SSH_SOCKET)`:
       - Store `self._configured_socket_path = Path(socket_path).expanduser()`.
       - Internal state: `_lock = threading.Lock()`, `_proc: subprocess.Popen | None = None`, `_effective_sock: Path | None = None`, `_temp_runtime_dir: Path | None = None`, `_service_pubkeys: dict[str, list[str]] = {}`, `_service_key_paths: dict[str, str] = {}`.
     - `@property def socket_path(self) -> Path`: returns `self._configured_socket_path`.
     - `@property def auth_sock(self) -> Path`: returns `self._effective_sock or self._configured_socket_path`.
     - `@property def is_running(self) -> bool`: returns `self._proc is not None and self._proc.poll() is None`.
     - `ensure_started(self) -> Path`:
       - Under `self._lock`: if `self.is_running` and (`os.name == "nt"` or (self._effective_sock is not None and self._effective_sock.exists())): return `self._effective_sock`.
       - Clean up any dead `_proc` residue first.
       - Determine bind target:
         - On Windows (`os.name == "nt"`): use unique private named pipe `Path(rf"\\.\pipe\km-ssh-agent-{os.getpid()}-{os.urandom(4).hex()}")` (never defaulting to global `\\.\pipe\openssh-ssh-agent` so global keys remain strictly isolated).
         - On POSIX: ensure `secure_mkdir(self._configured_socket_path.parent, 0o700)`. If `len(str(self._configured_socket_path).encode("utf-8")) > 100` (e.g. deep `pytest` `tmp_path` exceeding macOS 104-byte `AF_UNIX` limit), allocate `self._temp_runtime_dir = Path(tempfile.mkdtemp(prefix="km-ssh-", dir="/tmp"))`, `secure_chmod_file(self._temp_runtime_dir, 0o700)`, and bind `bind_sock = self._temp_runtime_dir / "agent.sock"`; else `bind_sock = self._configured_socket_path`.
         - If `os.name != "nt"` and (`bind_sock.exists()` or `bind_sock.is_symlink()`): inspect `st = bind_sock.lstat()`; if not `stat.S_ISSOCK(st.st_mode)`, raise `RuntimeError(f"Refusing to overwrite non-socket path: {bind_sock}")`; unlink stale socket (`bind_sock.unlink(missing_ok=True)`).
       - Spawn `self._proc = subprocess.Popen(["ssh-agent", "-D", "-a", str(bind_sock)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)`.
       - Poll up to `3.0s` (every `25ms`): check `self._proc.poll() is not None` (if exited early, read `stderr` and raise `RuntimeError(f"Failed to start private ssh-agent: {err}")`); on POSIX wait until `bind_sock.exists()` and enforce `secure_chmod_file(bind_sock, 0o600)`; on Windows probe `ssh-add -l` with `SSH_AUTH_SOCK=str(bind_sock)` returning `0` or `1`.
       - Store `self._effective_sock = bind_sock` and return `bind_sock`.
     - `build_ssh_env(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]`:
       - Call `sock = self.ensure_started()`.
       - Copy `dict(base_env if base_env is not None else os.environ)`, pop `"SSH_AGENT_PID"`, set `env["SSH_AUTH_SOCK"] = str(sock)`, and return `env`.
     - `_list_pubkeys(self, sock: Path) -> list[str]`:
       - Run `subprocess.run(["ssh-add", "-L"], env=_isolated_agent_env(sock), capture_output=True, text=True, timeout=5)`. If `returncode == 0`, return `[line.strip() for line in result.stdout.splitlines() if line.strip()]`; else `[]`.
     - `load_key_file(self, service: str, key_path: str | Path, passphrase: str, ttl_seconds: int) -> tuple[bool, str]`:
       - Validate positive int `ttl_seconds` and existing `expanded = Path(key_path).expanduser()`.
       - Start agent (`sock = self.ensure_started()`), snapshot `before = set(self._list_pubkeys(sock))`.
       - If `passphrase`: call `ok, err = add_ssh_key_with_askpass(expanded, passphrase, ttl_seconds, auth_sock=sock)`.
       - Else (unencrypted key file): run `subprocess.run(["ssh-add", "-t", str(ttl_seconds), str(expanded)], env={**_isolated_agent_env(sock), "SSH_ASKPASS_REQUIRE": "never"}, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)` -> `(returncode == 0, err)`.
       - On `ok`: snapshot `after = self._list_pubkeys(sock)`, record `[k for k in after if k not in before]` in `self._service_pubkeys[service]`, and record `self._service_key_paths[service] = str(expanded)`. Return `(ok, err)`.
     - `load_key_bytes(self, service: str, private_key_bytes: bytes | bytearray, ttl_seconds: int, *, passphrase: str = "") -> tuple[bool, str]`:
       - Start agent (`sock = self.ensure_started()`), snapshot `before = set(self._list_pubkeys(sock))`.
       - Call `ok, err = add_ssh_key_from_memory(private_key_bytes, ttl_seconds, passphrase=passphrase, auth_sock=sock)`.
       - On `ok`: snapshot `after = self._list_pubkeys(sock)` and store `[k for k in after if k not in before]` under `self._service_pubkeys[service]`. Return `(ok, err)`.
     - `unload_service(self, service: str, key_path: str | Path | None = None) -> bool`:
       - Pop `pubkeys = self._service_pubkeys.pop(service, [])` and `tracked_path = self._service_key_paths.pop(service, None)`.
       - If `not self.is_running` or `self._effective_sock is None`, return `False`.
       - `sock = self._effective_sock`; `removed = False`.
       - For `pub` in `pubkeys`: run `subprocess.run(["ssh-add", "-d", "-"], input=(pub + "\n").encode("utf-8"), env=_isolated_agent_env(sock), capture_output=True, timeout=5)` -> `removed = removed or (rc == 0)`.
       - Effective file fallback `candidate = key_path or tracked_path`: if `not removed` and `candidate`: `removed = remove_ssh_key(candidate, auth_sock=sock)`.
       - Return `removed`.
     - `unload_all(self) -> bool`:
       - Clear `self._service_pubkeys.clear()` and `self._service_key_paths.clear()`.
       - If `not self.is_running` or `self._effective_sock is None`, return `False`.
       - Return `remove_all_ssh_keys(auth_sock=self._effective_sock)`.
     - `stop(self) -> None`:
       - Under `self._lock`: clear tracking dicts; if `self._proc is not None`: best-effort `remove_all_ssh_keys(auth_sock=self._effective_sock)` when running, `self._proc.terminate()`, `wait(timeout=3)` (calling `kill()` on `TimeoutExpired`), close `self._proc.stderr` if open, `self._proc = None`.
       - Unlink `self._effective_sock` (`missing_ok=True`) and `self._configured_socket_path` if socket (`missing_ok=True`), `shutil.rmtree(self._temp_runtime_dir, ignore_errors=True)`, reset `_effective_sock = None` and `_temp_runtime_dir = None`.

4. **Unit & Integration Tests (`tests/test_ssh.py`):**
   - Keep all existing `TestRemoveSshKey` and `TestAddSshKeyWithAskpass` tests passing.
   - Add mocked unit tests for:
     - `add_ssh_key_from_memory` (pipes private key bytes via `input=`, never writes key files to disk, sets `SSH_AUTH_SOCK`, uses `askpass.bat` when `os.name == "nt"` is monkeypatched, redacts both `passphrase` and private-key lines on failure).
     - `remove_all_ssh_keys` refusal when `auth_sock` is empty.
     - `PrivateSshAgent` refusal to overwrite a non-socket regular file, Windows named-pipe bind path (`\\.\pipe\km-ssh-agent-...` rather than global `\\.\pipe\openssh-ssh-agent`), and `build_ssh_env()` stripping `SSH_AGENT_PID` and overriding `SSH_AUTH_SOCK`.
   - Add a real local `PrivateSshAgent` integration test (`@pytest.mark.skipif(shutil.which("ssh-agent") is None or shutil.which("ssh-keygen") is None, ...)`):
     - Generate two temporary `ed25519` keys in `tmp_path` (one unencrypted loaded via `load_key_bytes` from memory after deleting the private key file on disk, and one passphrase-protected loaded via `load_key_file`).
     - Verify `0o600` socket permissions, verify both identities are listed in `PrivateSshAgent` while a dummy `os.environ["SSH_AUTH_SOCK"]` is untouched, call `unload_service` on the in-memory service and verify only that single identity was removed (`ssh-add -d -`) while the second remains loaded, then call `agent.stop()` and verify subprocess termination and socket file cleanup.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass.
- Run `pa wo verify WO-05.3` to stamp the verification receipt and commit `WO-05.3: Isolated Private SSH Agent Lifecycle & In-Memory Vault Key Loading`.
- If any blocker requires editing files outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-05.3 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **Cross-Platform Ephemeral Askpass & Isolated SSH Helpers (`key_manager/ssh.py`):**
   - Imported `secure_chmod_file` and `secure_mkdir` from `key_manager.platform_sec` and defined `DEFAULT_PRIVATE_SSH_SOCKET` (`~/.key-manager/ssh-agent.sock`) and `_WIN_ASKPASS_SCRIPT`.
   - Updated `_sanitize_error` to redact both `passphrase` and private-key material (PEM `PRIVATE KEY` blocks via regex and UTF-8 decoded trimmed lines of length `>= 6`) with `"[REDACTED]"`.
   - Extended `remove_ssh_key` and `add_ssh_key_with_askpass` with optional keyword-only `auth_sock` while preserving 100% backward compatibility when `auth_sock is None`; added cross-platform `_ephemeral_askpass_script` selecting `askpass.bat` on Windows (`os.name == "nt"`) and `askpass.sh` on POSIX with `0o700` permissions and `finally:` cleanup.
   - Added `add_ssh_key_from_memory` (`ssh-add -t <ttl> -` piping `bytes(private_key_bytes)` via `input=` without writing private keys to disk, requiring non-empty `auth_sock`) and `remove_all_ssh_keys` (`ssh-add -D` strictly requiring an explicit non-empty `auth_sock`).
2. **Isolated `PrivateSshAgent` Subprocess Manager (`key_manager/ssh.py`):**
   - Implemented `PrivateSshAgent` with lazy thread-safe `ensure_started()`, `build_ssh_env()`, `load_key_file()`, `load_key_bytes()`, `unload_service()` (per-service `ssh-add -d -` public-key removal with `remove_ssh_key` fallback), `unload_all()`, and `stop()`.
   - Enforced POSIX `0o700` parent directory and `0o600` socket permissions, `> 100`-byte `AF_UNIX` path fallback to `/tmp/km-ssh-*/agent.sock`, non-socket regular-file/symlink refusal (`RuntimeError`), and Windows private named-pipe isolation (`\\.\pipe\km-ssh-agent-<pid>-<rand>` rather than global `\\.\pipe\openssh-ssh-agent`).
3. **Unit & Real `ssh-agent` Integration Tests (`tests/test_ssh.py`):**
   - Preserved all existing `TestRemoveSshKey` and `TestAddSshKeyWithAskpass` tests and added tests for `auth_sock` isolation, `remove_all_ssh_keys`, `add_ssh_key_from_memory` (including mocked Windows `askpass.bat` and key-line/passphrase redaction), `PrivateSshAgent` non-socket refusal, Windows named-pipe isolation, `build_ssh_env`, and a real local `ssh-agent` integration test verifying `0o600` socket creation, in-memory + passphrase-protected key loading, selective per-service unloading, global `SSH_AUTH_SOCK` preservation, and clean `stop()`.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **370 passed** (0 failures, 0 regressions).

### Distillation Notes
- **decisions_made:**
  - Used `_NATIVE_PATH_CLS = type(Path("."))` via `_as_path()` throughout `key_manager/ssh.py` so monkeypatching `os.name == "nt"` on POSIX never triggers `NotImplementedError: cannot instantiate 'WindowsPath' on your system` when constructing paths or private Windows named-pipe targets.
  - Used `threading.RLock()` on `PrivateSshAgent` so multi-step operations (`load_key_file`, `load_key_bytes`) hold the lock across `ensure_started()`, key loading, and public-key diffing without deadlocking or racing against `stop()`.
  - Checked `self._configured_socket_path` for non-socket files/symlinks prior to the `> 100`-byte `AF_UNIX` fallback so a regular file at a deep configured socket path is still rejected rather than silently bypassed.
- **dead_ends:**
  - Initially `test_refuses_to_overwrite_non_socket_regular_file` placed the dummy file directly under pytest's `tmp_path` (> 100 bytes on macOS), which triggered the short-path fallback before checking `bind_sock`; resolved by checking `_configured_socket_path` before fallback and testing both `< 100`-byte and `> 100`-byte regular-file paths.
