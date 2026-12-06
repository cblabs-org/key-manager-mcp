---
schema_version: 1
wo_id: WO-01.1
pr_id: PR-01
title: "Security & Filesystem Hardening (0o700/0o600, Slug Validation, UnlockRateLimiter)"
complexity: standard
status: PENDING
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
verification_command: "/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v"
max_attempts: 5
max_structural_failures: 2
spec_hash: null
completion: null
---

# WO-01.1 — Security & Filesystem Hardening (0o700/0o600, Slug Validation, UnlockRateLimiter)

## 1. Role & Objective

Implement foundational filesystem permission hardening (`0o700` directories, `0o600` files and Unix socket), strict service-name slug validation (`validate_service_name`) across `Vault`, `Manifest`, and `cli.py` to prevent path traversal, and a thread-safe per-service `UnlockRateLimiter` (5 failed attempts -> 60 s cooldown, reset on success) in `key_manager/store.py`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/vault.py`, `key_manager/manifest.py`, `key_manager/store.py`, `key_manager/cli.py`, `tests/test_vault.py`, `tests/test_manifest.py`, `tests/test_store.py`, `tests/test_cli.py`.
- **Forbidden files:** `key_manager/server.py`, `key_manager/ui_assets.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Backward compatibility:** Do not break any existing `Vault`, `Manifest`, `CredentialStore`, `SocketServer`, or CLI behavior for valid service names (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`).
- **One-way secret flow:** Never log or include secret values or passwords in error messages.

## 3. Line-Item Instructions

1. **Service-name slug validation (`key_manager/vault.py` & `key_manager/manifest.py`):**
   - In `key_manager/vault.py`, define:
     - `SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")`
     - `validate_service_name(name: str) -> str`: raises `ValueError` with a clear non-secret message if `not isinstance(name, str)` or `not SERVICE_NAME_RE.fullmatch(name)` (rejecting empty strings, `../foo`, `/etc/passwd`, leading `.` or `-`, spaces, or names > 64 chars), and returns `name` unchanged when valid.
   - Re-export `SERVICE_NAME_RE` and `validate_service_name` from `key_manager/manifest.py`.
   - Call `validate_service_name(service)` inside `Vault._enc_path(self, service: str)` (which protects `store`, `load`, `exists`, and `delete`).
   - Call `validate_service_name` inside `ServiceConfig.__post_init__`, `Manifest.add_service`, `Manifest.get_service`, `Manifest.remove_service`, and when loading entries in `Manifest._load_from_data`.
2. **Filesystem & socket permissions (`0o700` / `0o600`):**
   - In `Vault.__post_init__`: `self.vault_dir.mkdir(parents=True, exist_ok=True)` and `os.chmod(self.vault_dir, 0o700)`. If `self.vault_dir.parent.name == ".key-manager"`, also `os.chmod(self.vault_dir.parent, 0o700)`.
   - In `Vault.store`: after writing encrypted bytes to `path`, call `os.chmod(path, 0o600)`.
   - In `Manifest.save`: after `self.path.parent.mkdir(parents=True, exist_ok=True)`, call `os.chmod(self.path.parent, 0o700)`, write `dumped`, and call `os.chmod(self.path, 0o600)`.
   - In `SocketServer.start` (`key_manager/store.py`): after `self.socket_path.parent.mkdir(parents=True, exist_ok=True)`, call `os.chmod(self.socket_path.parent, 0o700)`; immediately after `self._server_socket.bind(str(self.socket_path))`, call `os.chmod(self.socket_path, 0o600)`.
3. **CLI slug validation (`key_manager/cli.py`):**
   - Import `validate_service_name` from `key_manager.manifest` (or `key_manager.vault`).
   - Validate `args.service` in `cmd_unlock`, `cmd_lock` (when `not args.all` and `args.service` is provided), `cmd_add`, `cmd_import`, `cmd_encrypt`, `cmd_generate`, and `cmd_remove`. On `ValueError`, print a clear `❌ ...` error message and call `sys.exit(1)`.
4. **Per-service `UnlockRateLimiter` (`key_manager/store.py`):**
   - Add a thread-safe `UnlockRateLimiter` class (with `threading.Lock`, configurable `max_attempts: int = 5`, `cooldown_seconds: int = 60`, and injectable `clock: Callable[[], float] = time.monotonic` for deterministic tests):
     - `check(self, service: str) -> int`: returns `0` if unlock attempt is currently allowed (clearing expired cooldown state if cooldown elapsed), or remaining cooldown seconds (`>= 1`, using `math.ceil`) if the service is locked out.
     - `record_failure(self, service: str) -> int`: increments failure count; when count reaches `max_attempts`, starts a `cooldown_seconds` lockout and returns remaining cooldown seconds (otherwise returns `0`).
     - `record_success(self, service: str) -> None`: resets failure count and cooldown for `service`.
5. **Unit tests:**
   - `tests/test_vault.py`: test `0o700` on `vault_dir` and `0o600` on `.enc` files; test `validate_service_name` rejects `../foo`, `/etc/passwd`, `.hidden`, `-dash`, `""`, `"a" * 65` across `store`/`load`/`exists`/`delete`.
   - `tests/test_manifest.py`: test `0o700` on manifest parent dir and `0o600` on `manifest.yaml`; test slug validation on `ServiceConfig`, `add_service`, `get_service`, `remove_service`, and `from_yaml`.
   - `tests/test_store.py`: test `0o700` on socket parent dir and `0o600` on `sock`; test `UnlockRateLimiter` allows 4 failures without lockout, locks out on 5th failure for 60 s, blocks during cooldown with positive `retry_after_seconds`, unblocks after cooldown expires, and resets counter on `record_success`.
   - `tests/test_cli.py`: test CLI commands (`add`, `unlock`, `import`, `remove`, `lock`) reject invalid service slugs (`../evil`, `/etc/passwd`) with exit code 1 without touching files.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all existing 79 tests plus all new tests pass.
- Run `pa wo verify WO-01.1` to stamp the verification receipt and commit `WO-01.1: Security & Filesystem Hardening`.
- If any blocker lies outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-01.1 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

_Pending execution._