---
schema_version: 1
wo_id: WO-01.1
pr_id: PR-01
title: Security & Filesystem Hardening (0o700/0o600, Slug Validation, UnlockRateLimiter)
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/vault.py
- key_manager/manifest.py
- key_manager/store.py
- key_manager/cli.py
- tests/test_vault.py
- tests/test_manifest.py
- tests/test_store.py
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
spec_hash: d40088655dbeb393adad4e506c68cf8c9f161343ad28aee39a24fcc1077f877e
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_b38104ea6c7d
  commit_sha: 16e65cbe144939ae440ef0f9edbd6248235dd31c
  files_modified:
  - key_manager/cli.py
  - key_manager/manifest.py
  - key_manager/store.py
  - key_manager/vault.py
  - tests/test_cli.py
  - tests/test_manifest.py
  - tests/test_store.py
  - tests/test_vault.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 140 passed in 14.42s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-01.1 — Security & Filesystem Hardening (0o700/0o600, Atomic Writes, Slug Validation, Strict Duration & IPC Hardening, UnlockRateLimiter)

## 1. Role & Objective

Implement foundational filesystem permission hardening (`0o700` directories, `0o600` files and Unix socket), atomic `0o600` temp-file + `os.replace()` writes in `Vault.store` and `Manifest.save`, strict service-name slug validation (`validate_service_name`), strict full-match `parse_duration` validation, hardened `SocketServer` and `SocketClient` (5.0s timeouts, IPC payload validation, live-socket probe before unlinking, `<= 1_000_000` byte response cap), and a thread-safe per-service `UnlockRateLimiter` (5 failed attempts -> 60 s cooldown, reset on success) in `key_manager/store.py`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/vault.py`, `key_manager/manifest.py`, `key_manager/store.py`, `key_manager/cli.py`, `tests/test_vault.py`, `tests/test_manifest.py`, `tests/test_store.py`, `tests/test_cli.py`.
- **Forbidden files:** `key_manager/server.py`, `key_manager/ui_assets.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Backward compatibility:**
  - Do not break any existing `Vault`, `Manifest`, `CredentialStore`, `SocketServer`, or CLI behavior for valid service names (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`).
  - Keep `CredentialStore.load(..., ttl_seconds=0)` working in-process for existing expiration unit tests (`TestCredentialStore` / `TestCredentialReaper`) while enforcing `ttl > 0` at `parse_duration`, IPC (`SocketServer._dispatch`), and CLI boundaries.
  - Preserve `"Could not parse"` in `parse_duration` `ValueError` messages so existing `test_store.py` assertions continue to match.
- **One-way secret flow:** Never log or include secret values or passwords in error messages.

## 3. Line-Item Instructions

1. **Service-name slug validation (`key_manager/vault.py` & `key_manager/manifest.py`):**
   - In `key_manager/vault.py`, define:
     - `SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")`
     - `validate_service_name(name: str) -> str`: raises `ValueError` with a clear non-secret message if `not isinstance(name, str)` or `not SERVICE_NAME_RE.fullmatch(name)` (rejecting empty strings, `../foo`, `/etc/passwd`, leading `.` or `-`, spaces, or names > 64 chars), and returns `name` unchanged when valid.
   - Re-export `SERVICE_NAME_RE` and `validate_service_name` from `key_manager/manifest.py`.
   - Call `validate_service_name(service)` inside `Vault._enc_path(self, service: str)` (which protects `store`, `load`, `exists`, and `delete`).
   - Call `validate_service_name` inside `ServiceConfig.__post_init__`, `Manifest.add_service`, `Manifest.get_service`, `Manifest.remove_service`, and when loading entries in `Manifest._load_from_data`.
2. **Filesystem permissions (`0o700` / `0o600`) & atomic writes (`Vault.store`, `Manifest.save`):**
   - In `Vault.__post_init__`: `self.vault_dir.mkdir(parents=True, exist_ok=True)` and `os.chmod(self.vault_dir, 0o700)`. If `self.vault_dir.parent.name == ".key-manager"`, also `os.chmod(self.vault_dir.parent, 0o700)`.
   - In `Vault.store`: write encrypted bytes atomically via `tempfile.NamedTemporaryFile(dir=path.parent, prefix=".tmp-", suffix=".enc", delete=False)` (ensuring `os.chmod(tmp_path, 0o600)`), flush + close, and `os.replace(tmp_path, path)`, unlinking `tmp_path` in `except` on failure, and `os.chmod(path, 0o600)`.
   - In `Manifest.save`: record `parent_existed = self.path.parent.exists()`, call `self.path.parent.mkdir(parents=True, exist_ok=True)`, call `os.chmod(self.path.parent, 0o700)` if `self.path.parent.name == ".key-manager"` or `not parent_existed` or `self.path.parent.stat().st_uid == os.getuid()` (never attempting `chmod` on root-owned `/tmp`), then write `dumped` atomically via `tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent, prefix=".tmp-", suffix=".yaml", delete=False)`, `os.chmod(tmp_path, 0o600)`, flush + close, `os.replace(tmp_path, self.path)` (cleaning up `tmp_path` on exception), and `os.chmod(self.path, 0o600)`.
   - In `SocketServer.start` (`key_manager/store.py`): record `parent_existed = self.socket_path.parent.exists()`, call `self.socket_path.parent.mkdir(parents=True, exist_ok=True)`, and call `os.chmod(self.socket_path.parent, 0o700)` when `self.socket_path.parent.name == ".key-manager"` or `not parent_existed` (do NOT `os.chmod("/tmp", 0o700)` since `TestSocketIPC` creates sockets in `/tmp`); immediately after `self._server_socket.bind(str(self.socket_path))`, call `os.chmod(self.socket_path, 0o600)`.
3. **Strict `parse_duration` validation (`key_manager/store.py`):**
   - Update `parse_duration(s: str) -> int`:
     - Validate `isinstance(s, str)`; strip whitespace.
     - Accept positive integer strings (`s.isdigit()` with `int(s) > 0`), or strict full-match `re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", s)`.
     - Reject trailing garbage (e.g. `"4h foo"`), out-of-order units, empty strings, `"0"`, `"0h"`, `"0m"`, `"0s"`, negative numbers (`"-5"`, `"-4h"`), and any computed `seconds <= 0` by raising `ValueError(f"Could not parse duration: '{s}'")`.
4. **Hardened `SocketServer` and `SocketClient` (`key_manager/store.py`):**
   - Define `DEFAULT_SOCKET_TIMEOUT = 5.0` and `MAX_MESSAGE_BYTES = 1_000_000`.
   - In `SocketServer.start()`: before unlinking an existing `self.socket_path` (check `self.socket_path.exists() or self.socket_path.is_symlink()`):
     - Inspect `self.socket_path.lstat()`; if `not stat.S_ISSOCK(st.st_mode)`, raise `RuntimeError(f"Refusing to overwrite non-socket path: {self.socket_path}")`.
     - Probe with a short-timeout `AF_UNIX` client socket (`probe.settimeout(0.5); probe.connect(str(self.socket_path))`). If `connect` succeeds (a live server is already listening!), close `probe` and raise `RuntimeError(f"Socket path is already served by a live process: {self.socket_path}")`. If `connect` raises `ConnectionRefusedError` or `FileNotFoundError` (stale socket), close `probe` and `self.socket_path.unlink(missing_ok=True)`.
   - In `SocketServer._handle_connection(conn)`: enforce `conn.settimeout(DEFAULT_SOCKET_TIMEOUT)` before reading/dispatching.
   - In `SocketServer._dispatch(request)`:
     - Validate `isinstance(request, dict)` and `isinstance(request.get("action"), str)`.
     - For `"load"`: validate `service` via `validate_service_name(request.get("service"))`, validate `request.get("value")` is a `str` and decode via `base64.b64decode(raw_val, validate=True)`, and validate `ttl = request.get("ttl", 14400)` is an `int` (`not isinstance(ttl, bool)`) with `ttl > 0`. On invalid types/values return `{"ok": False, "error": ...}` (never echoing `value`).
     - For `"unload"` and `"is_unlocked"`: validate `service` via `validate_service_name(request.get("service"))` (returning `{"ok": False, "error": ...}` on invalid slug).
   - In `SocketClient`:
     - Add optional `timeout: float = DEFAULT_SOCKET_TIMEOUT` parameter to `__init__` (`self.timeout = timeout`).
     - In `_send_request`: call `sock.settimeout(self.timeout)` before `sock.connect(...)`.
     - After unpacking `length = struct.unpack("!I", header)[0]`, enforce `if length > MAX_MESSAGE_BYTES: raise ValueError(f"Response too large: {length}")` before calling `_recv_exact`.
5. **CLI slug & duration validation (`key_manager/cli.py`):**
   - Import `validate_service_name` from `key_manager.manifest` (or `key_manager.vault`).
   - Validate `args.service` in `cmd_unlock`, `cmd_lock` (when `not args.all` and `args.service` is provided), `cmd_add`, `cmd_import`, `cmd_encrypt`, `cmd_generate`, and `cmd_remove`. On `ValueError`, print a clear `❌ ...` error message and call `sys.exit(1)`.
   - Wrap `parse_duration` in `cmd_unlock` (and validate `args.ttl` via `parse_duration` in `cmd_add` and `cmd_generate` when provided) so invalid or non-positive durations print `❌ ...` and `sys.exit(1)`.
6. **Per-service `UnlockRateLimiter` (`key_manager/store.py`):**
   - Add a thread-safe `UnlockRateLimiter` class (with `threading.Lock`, configurable `max_attempts: int = 5`, `cooldown_seconds: int = 60`, and injectable `clock: Callable[[], float] = time.monotonic` for deterministic tests):
     - `check(self, service: str) -> int`: returns `0` if unlock attempt is currently allowed (clearing expired cooldown state if cooldown elapsed), or remaining cooldown seconds (`>= 1`, using `math.ceil`) if the service is locked out.
     - `record_failure(self, service: str) -> int`: increments failure count; when count reaches `max_attempts`, starts a `cooldown_seconds` lockout and returns remaining cooldown seconds (otherwise returns `0`).
     - `record_success(self, service: str) -> None`: resets failure count and cooldown for `service`.
7. **Unit tests:**
   - `tests/test_vault.py`: test `0o700` on `vault_dir` and `0o600` on `.enc` files; test atomic `Vault.store` leaves no leftover `.tmp-*` files and keeps existing `.enc` intact if write/replace fails; test `validate_service_name` rejects `../foo`, `/etc/passwd`, `.hidden`, `-dash`, `""`, `"a" * 65` across `store`/`load`/`exists`/`delete`.
   - `tests/test_manifest.py`: test `0o700` on manifest parent dir (for `.key-manager` / newly created subdirs) and `0o600` on `manifest.yaml`; test atomic `Manifest.save` leaves no leftover `.tmp-*` files and preserves existing manifest on simulated write failure; test slug validation on `ServiceConfig`, `add_service`, `get_service`, `remove_service`, and `from_yaml`.
   - `tests/test_store.py`: test `0o700` on newly created socket parent dir (e.g. `tmp_path / ".key-manager" / "sock"`) and `0o600` on `sock`; test strict `parse_duration` rejects `"4h foo"`, `"0"`, `"0h"`, `"-5"`, `"-4h"`, `""`, `"30m1h"`; test `SocketServer` enforces 5.0s connection timeout, validates IPC `service` slug / `ttl > 0` / valid base64, refuses to hijack a live server socket while cleaning up stale sockets; test `SocketClient` enforces socket timeout and `> 1_000_000` byte response cap; test `UnlockRateLimiter` allows 4 failures without lockout, locks out on 5th failure for 60 s, blocks during cooldown with positive `retry_after_seconds`, unblocks after cooldown expires, and resets counter on `record_success`.
   - `tests/test_cli.py`: test CLI commands (`add`, `unlock`, `import`, `remove`, `lock`) reject invalid service slugs (`../evil`, `/etc/passwd`) and invalid TTLs (`"4h foo"`, `"0"`) with exit code 1 without touching files.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all existing 79 tests plus all new tests pass.
- Run `pa wo verify WO-01.1` to stamp the verification receipt and commit `WO-01.1: Security & Filesystem Hardening`.
- If any blocker lies outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-01.1 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._
