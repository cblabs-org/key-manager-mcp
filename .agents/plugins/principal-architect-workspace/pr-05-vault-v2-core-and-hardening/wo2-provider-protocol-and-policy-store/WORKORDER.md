---
schema_version: 1
wo_id: WO-05.2
pr_id: PR-05
title: UnlockProvider Protocol, Policy-Pinned Manifest & Zeroable Authenticated Store
complexity: standard
status: COMPLETED
allowed_files:
- key_manager/providers/__init__.py
- key_manager/providers/base.py
- key_manager/manifest.py
- key_manager/store.py
- tests/test_providers_base.py
- tests/test_manifest.py
- tests/test_store.py
forbidden_files:
- key_manager/platform_sec.py
- key_manager/slots.py
- key_manager/vault.py
- key_manager/ssh.py
- key_manager/server.py
- key_manager/cli.py
- pyproject.toml
- .gitignore
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 725bf33e0e983674f1eb26ec9141bf67ea7e95b0d538ab9a162e14dbf532bb7b
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_7b410c1db855
  commit_sha: cae7d9c84248199e690aa4c114bb0ff1deb23ace
  files_modified:
  - key_manager/manifest.py
  - key_manager/providers/__init__.py
  - key_manager/providers/base.py
  - key_manager/store.py
  - tests/test_manifest.py
  - tests/test_providers_base.py
  - tests/test_store.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 357 passed in 23.25s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-05.2 — UnlockProvider Protocol, Policy-Pinned Manifest & Zeroable Authenticated Store

## 1. Role & Objective

Implement the pluggable `UnlockProvider` protocol, `ProviderRegistry`, and zeroable `VaultSessionStore` (`key_manager/providers/base.py`, `key_manager/providers/__init__.py`); extend `ServiceConfig` and `Manifest` with immutable `PinnedPolicy`, `allowed_commands` / `allow_shell` / `lock_on_sleep` / `confirm_each_use` / `ssh_managed_in_vault`, canonical bytes for `manifest_mac`, and SSH host-to-service resolution (`key_manager/manifest.py`); and harden `CredentialStore`, `SocketServer`, and `SocketClient` (`key_manager/store.py`) with zeroable `bytearray` secret storage, `PinnedPolicy` attachment, sleep-sensitive selective unloading, bearer-token IPC authentication (`~/.key-manager/ipc.token`), and `127.0.0.1` loopback TCP fallback (`~/.key-manager/ipc.json`).

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/providers/__init__.py`, `key_manager/providers/base.py`, `key_manager/manifest.py`, `key_manager/store.py`, `tests/test_providers_base.py`, `tests/test_manifest.py`, `tests/test_store.py`.
- **Forbidden files:** `key_manager/platform_sec.py`, `key_manager/slots.py`, `key_manager/vault.py`, `key_manager/ssh.py`, `key_manager/server.py`, `key_manager/cli.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Reuse `WO-05.1` helpers:** Import `zero_bytes`, `secure_mkdir`, `secure_chmod_file`, and `atomic_write_bytes` from `key_manager.platform_sec` and `TAP_SLOT_TYPES` from `key_manager.slots`.
- **Backward compatibility:**
  - All existing tests in `tests/test_manifest.py` and `tests/test_store.py` (including `TestRoundTrip` YAML serialization and `TestSocketIPC` / `TestSocketHardening` using `/tmp/km_*.sock` paths) MUST continue passing without regressions.
  - Never expose secret bytes, `Share_session`, `Share_tap`, or bearer tokens in `ProviderStatus`, `AuditLog`, or exception/error messages.

## 3. Line-Item Instructions

1. **Create `key_manager/providers/base.py` (`PROGRAM.md` §2.B & `VaultSessionStore`):**
   - Exceptions:
     - `class ProviderError(RuntimeError)`
     - `class ProviderUnavailableError(ProviderError)`
     - `class UserCancelledError(ProviderError)`
   - `@dataclass(frozen=True) class ProviderStatus` matching `PROGRAM.md` §2.B:
     - `slot_type: str`
     - `available: bool`
     - `label: str`
     - `enforces_user_presence: bool`
     - `detail: str = ""`
     - `to_dict(self) -> dict[str, Any]` returning `{"slot_type": self.slot_type, "available": self.available, "label": self.label, "enforces_user_presence": self.enforces_user_presence, "detail": self.detail}`.
   - `@runtime_checkable class UnlockProvider(Protocol)` with exact method signatures from `PROGRAM.md` §2.B:
     - `slot_type: str`
     - `def probe(self) -> ProviderStatus: ...`
     - `def enroll(self, vault_id: str, slot_id: str, label: str, reason: str) -> tuple[bytes, dict[str, Any]]: ...`
     - `def request_tap_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any], reason: str) -> bytes: ...`
     - `def store_session_share(self, vault_id: str, slot_id: str, share_session: bytes, provider_params: dict[str, Any]) -> None: ...`
     - `def load_session_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any]) -> bytes: ...`
     - `def revoke(self, vault_id: str, slot_id: str, provider_params: dict[str, Any]) -> None: ...`
   - `class VaultSessionStore`:
     - Thread-safe RAM holder for `Share_session` in `"password_session_plus_tap"` mode (`default_ttl = 28800` / `8h`).
     - Holds `_share: bytearray | None = None`, `_expires_at: datetime | None = None`, `_lock = threading.Lock()`.
     - `unseal(self, share_session: bytes | bytearray, ttl_seconds: int = 28800) -> datetime`: validate `len(share_session) == 32` and `isinstance(ttl_seconds, int) and not isinstance(ttl_seconds, bool) and ttl_seconds > 0`; under lock, `zero_bytes(self._share)` if present, store `self._share = bytearray(share_session)`, set `self._expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)`, return `self._expires_at`.
     - `seal(self) -> bool`: under lock, if `self._share is not None`, call `zero_bytes(self._share)`, clear `self._share = None` and `self._expires_at = None`, return `True`; else return `False`.
     - `get_share(self) -> bytearray | None`: under lock, if `self._share is None` or `(self._expires_at is not None and datetime.now(timezone.utc) >= self._expires_at)`, wipe & clear (`zero_bytes(self._share)`, `self._share = None`, `self._expires_at = None`) and return `None`; else return a fresh `bytearray(self._share)` copy so callers can safely `zero_bytes` their copy in `finally:`.
     - `@property def is_unsealed(self) -> bool`: checks `get_share()` liveness (wiping temporary copy) without leaking bytes.
     - `@property def expires_at_iso(self) -> str | None`: returns `self._expires_at.isoformat()` if unsealed and unexpired, else `None`.

2. **Create `key_manager/providers/__init__.py` (`ProviderRegistry`):**
   - Re-export `ProviderError`, `ProviderUnavailableError`, `UserCancelledError`, `ProviderStatus`, `UnlockProvider`, and `VaultSessionStore`.
   - `class ProviderRegistry`:
     - `__init__(self, providers: Iterable[UnlockProvider] | None = None)`: initializes `_providers: dict[str, UnlockProvider] = {}` and registers any passed `providers`.
     - `register(self, provider: UnlockProvider) -> None`:
       - Require `provider.slot_type in TAP_SLOT_TYPES` (`ValueError` otherwise).
       - Mechanical user-presence guard (`PROGRAM.md` §1 Invariant 4): probe `status = provider.probe()`; if `status.available` and not `status.enforces_user_presence`, raise `ValueError(f"Provider '{provider.slot_type}' must enforce user presence")`.
       - Store `self._providers[provider.slot_type] = provider`.
     - `unregister(self, slot_type: str) -> None`: `self._providers.pop(slot_type, None)`.
     - `get(self, slot_type: str) -> UnlockProvider`: return registered provider or raise `ProviderUnavailableError(f"No unlock provider registered for '{slot_type}'")`.
     - `get_available(self, slot_type: str) -> UnlockProvider`: fetch via `get(slot_type)`, call `status = provider.probe()`; if `not status.available`, raise `ProviderUnavailableError(status.detail or f"Provider '{slot_type}' is not available")`; if `not status.enforces_user_presence`, raise `ProviderError(f"Provider '{slot_type}' does not enforce user presence")`; return `provider`.
     - `probe_all(self) -> list[ProviderStatus]`: iterate registered providers in registration order, catching any probe exception into `ProviderStatus(slot_type=st, available=False, label=st, enforces_user_presence=False, detail=str(exc))`.
     - `discover_default_providers(self) -> None`: attempt conditional optional imports for:
       - `key_manager.providers.macos_touchid` (`MacOSTouchIDProvider`)
       - `key_manager.providers.fido2_hmac` (`Fido2HmacProvider`)
       - `key_manager.providers.windows_hello` (`WindowsHelloProvider`)
       Silently skip `ImportError` so PR-06 and PR-07 drop in cleanly without breaking PR-05. Never auto-register mock providers here.

3. **Extend `key_manager/manifest.py` (`PinnedPolicy`, v2 `ServiceConfig` Fields & Canonical Serialization):**
   - `@dataclass(frozen=True) class PinnedPolicy`:
     - Fields: `type: str`, `base_url: str = ""`, `auth_header: str = ""`, `auth_prefix: str = ""`, `env_var: str = ""`, `ssh_host: str = ""`, `key_path: str = ""`, `allowed_commands: tuple[str, ...] = ()`, `allow_shell: bool = True`, `confirm_each_use: bool = False`, `lock_on_sleep: bool = False`, `ssh_managed_in_vault: bool = False`.
   - Extend `@dataclass class ServiceConfig` with v2 policy fields (placed after `metadata` with backward-compatible defaults so positional callers remain unaffected):
     - `allowed_commands: list[str] = field(default_factory=list)`
     - `allow_shell: bool | None = None`
     - `lock_on_sleep: bool = False`
     - `confirm_each_use: bool = False`
     - `ssh_managed_in_vault: bool = False`
   - In `ServiceConfig.__post_init__`:
     - Validate `allowed_commands` is a list/tuple of non-empty strings (stripping whitespace; rejecting control chars); normalize to `list[str]`.
     - If `self.allow_shell is None`: set `self.allow_shell = (len(self.allowed_commands) == 0)`.
     - Else coerce `self.allow_shell = bool(self.allow_shell)`, and if `self.allowed_commands` is non-empty and `self.allow_shell is True`, raise `ValueError("allow_shell cannot be True when allowed_commands is non-empty")`.
     - Coerce `lock_on_sleep`, `confirm_each_use`, and `ssh_managed_in_vault` to `bool`.
   - Update `ServiceConfig.to_dict()` and `ServiceConfig.from_dict()`:
     - To keep existing YAML files and `TestRoundTrip` 100% clean, `to_dict()` emits `allowed_commands` when non-empty, `allow_shell` when `self.allow_shell != (len(self.allowed_commands) == 0)`, `lock_on_sleep` when `True`, `confirm_each_use` when `True`, and `ssh_managed_in_vault` when `True`.
     - `from_dict()` pops `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, and `ssh_managed_in_vault` before collecting leftover keys into `metadata`.
   - Add `ServiceConfig.policy_snapshot(self) -> PinnedPolicy` returning the frozen `PinnedPolicy` snapshot.
   - Extend `Manifest`:
     - Update `Manifest.save()` to use `secure_mkdir` and `atomic_write_bytes` from `key_manager.platform_sec`.
     - Add `canonical_bytes(self) -> bytes`: `json.dumps({"services": {name: self.services[name].to_dict() for name in sorted(self.services)}}, sort_keys=True, separators=(",", ":")).encode("utf-8")`.
     - Add `canonical_sha256(self) -> str`: `hashlib.sha256(self.canonical_bytes()).hexdigest()`.
     - Add `resolve_ssh_service(self, host: str, service: str | None = None) -> ServiceConfig`:
       - If `service is not None`: validate `service` slug, look up `svc = self.get_service(service)` (`KeyError` if missing), require `svc.type == ServiceType.SSH` (`ValueError` otherwise), and require `svc.ssh_host == host` (`ValueError` if empty or mismatched). Return `svc`.
       - If `service is None`: find `[s for s in self.list_services() if s.type == ServiceType.SSH and s.ssh_host == host]`; raise `KeyError(f"No registered SSH service configured for host '{host}'")` if `0` matches, `ValueError(f"Multiple SSH services match host '{host}'; pass service explicitly")` if `> 1` matches, else return the unique `ServiceConfig`.

4. **Harden `key_manager/store.py` (Zeroable `CredentialEntry`, Policy Pinning & Cross-Platform Authenticated IPC):**
   - `CredentialEntry`:
     - Replace immutable `bytes` retention with mutable `_secret: bytearray` initialized in `__init__(self, service: str, value: bytes | bytearray, loaded_at: datetime, expires_at: datetime, pinned_policy: PinnedPolicy | None = None, pinned_manifest_mac: str | None = None)` via `self._secret = bytearray(value)`.
     - Expose `@property def value(self) -> bytes` returning `bytes(self._secret)` (preserving 100% compatibility with existing callers/tests), `@property def secret_buffer(self) -> bytearray` returning `self._secret`, and `wipe(self) -> None` calling `zero_bytes(self._secret)`.
   - `CredentialStore`:
     - Update `load(self, service: str, value: bytes | bytearray, ttl_seconds: int, *, pinned_policy: PinnedPolicy | None = None, pinned_manifest_mac: str | None = None) -> CredentialEntry`: under `self._lock`, if `service` already exists in `self._entries`, call `self._entries[service].wipe()` before replacing it.
     - Call `entry.wipe()` in `unload()`, `unload_all()`, `_sweep_expired()`, `get()` (on expiration), and `status()` (on expiration).
     - Add `unload_sleep_sensitive(self) -> list[str]`: under `self._lock`, wipe and remove only entries where `entry.pinned_policy is not None and entry.pinned_policy.lock_on_sleep is True`, returning the removed service names.
     - Add `clear_pinned_manifest_mac(self) -> None`: under `self._lock`, sets `entry.pinned_manifest_mac = None` on active entries while keeping `entry.pinned_policy` intact (used by authorized UI manifest edits when `manifest_mac` is reset).
   - Authenticated Cross-Platform IPC (`SocketServer` & `SocketClient`):
     - Define `MUTATING_IPC_ACTIONS = frozenset({"load", "unload", "unload_all"})`.
     - Helper `_derive_ipc_paths(socket_path: Path, token_path: Path | None, endpoint_path: Path | None) -> tuple[Path, Path]`:
       - When `socket_path.name == "sock"` (canonical `~/.key-manager/sock`), default to `(socket_path.parent / "ipc.token", socket_path.parent / "ipc.json")`.
       - Otherwise (e.g., isolated test sockets like `/tmp/km_abc123.sock`), default to `(socket_path.with_name(f"{socket_path.name}.token"), socket_path.with_name(f"{socket_path.name}.json"))` so multiple test sockets in `/tmp` never collide or attempt `chmod` on `/tmp`!
     - Extend `SocketServer.__init__(self, store: CredentialStore, socket_path: Path = DEFAULT_SOCKET_PATH, *, token_path: Path | None = None, endpoint_path: Path | None = None, transport: str = "auto", policy_provider: Callable[[str], PinnedPolicy | None] | None = None)`:
       - `transport`: `"auto"` selects `"unix"` if `hasattr(socket, "AF_UNIX")` else `"tcp"`; `"unix"` and `"tcp"` are also explicitly selectable so TCP loopback mode can be tested deterministically on macOS/Linux.
       - On `start()`:
         - If `socket_path.parent.name == ".key-manager"` or not `socket_path.parent.exists()`, call `secure_mkdir(socket_path.parent, 0o700)`.
         - Generate `self._ipc_token = secrets.token_hex(32)` and write `atomic_write_bytes(self.token_path, self._ipc_token.encode("utf-8"), 0o600)`.
         - In `"unix"` mode: keep existing non-socket file check, live-socket probe, `AF_UNIX` bind + `secure_chmod_file(self.socket_path, 0o600)`, and write `self.endpoint_path` (`0o600`) with `{"transport": "unix", "socket_path": str(self.socket_path), "token_path": str(self.token_path)}`.
         - In `"tcp"` mode: if `self.endpoint_path.is_file()`, probe existing `127.0.0.1:<port>` with `{"action": "ping"}` (raise `RuntimeError("IPC endpoint is already served by a live process")` if live, unlink stale file otherwise); bind `AF_INET` strictly to `("127.0.0.1", 0)`, record `self.bound_port = self._server_socket.getsockname()[1]`, and write `self.endpoint_path` (`0o600`) with `{"transport": "tcp", "host": "127.0.0.1", "port": self.bound_port, "token_path": str(self.token_path)}`.
       - On `stop()`: close listener, join thread, unlink `socket_path` (if unix), `token_path`, and `endpoint_path` (`missing_ok=True`), and clear `self._ipc_token = ""`.
       - In `_dispatch(request)`:
         - If `action in MUTATING_IPC_ACTIONS`: require `isinstance(request.get("token"), str)` and `hmac.compare_digest(request["token"], self._ipc_token)`; if missing or invalid, return `{"ok": False, "error": "Unauthorized: invalid or missing IPC token"}` without mutating `self.store`.
         - On `"load"`: resolve `pinned = self.policy_provider(service)` if `self.policy_provider is not None` else `None`, pass `pinned_policy=pinned` into `self.store.load(...)`, and zero any temporary decoded buffer after loading.
     - Extend `SocketClient.__init__(self, socket_path: Path = DEFAULT_SOCKET_PATH, timeout: float = DEFAULT_SOCKET_TIMEOUT, *, token_path: Path | None = None, endpoint_path: Path | None = None)`:
       - Resolve `(self.token_path, self.endpoint_path)` via `_derive_ipc_paths`.
       - Connect via `AF_UNIX` when `self.socket_path.exists()` and `hasattr(socket, "AF_UNIX")`; otherwise read `self.endpoint_path` (`ipc.json`) and connect via `AF_INET` strictly to `("127.0.0.1", int(port))` (refusing any non-`127.0.0.1` host!).
       - In `_send_request(self, request: dict[str, Any])`: if `request.get("action") in MUTATING_IPC_ACTIONS` and `"token"` is not already in `request`, read `self.token_path` (if `is_file()`) and send `{**request, "token": token}` so existing `SocketClient` callers and tests work seamlessly while unauthenticated raw clients or wrong tokens are rejected!

5. **Unit Tests (`tests/test_providers_base.py`, `tests/test_manifest.py`, `tests/test_store.py`):**
   - `tests/test_providers_base.py`: test `ProviderStatus.to_dict()`, `UnlockProvider` protocol conformance with a mock provider, `ProviderRegistry` registration/lookup/unavailability/rejection of available providers with `enforces_user_presence=False`, `discover_default_providers()` graceful `ImportError` handling, and `VaultSessionStore` (`unseal`, `get_share`, TTL expiry auto-wipe, `seal()` in-place `bytearray` zeroing).
   - `tests/test_manifest.py`: test new `ServiceConfig` v2 fields (`allowed_commands`, `allow_shell` auto-defaulting to `False` when `allowed_commands` is non-empty and `True` when empty, `ValueError` when `allowed_commands` is non-empty with `allow_shell=True`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`), YAML round-trip, `PinnedPolicy` immutability (`policy_snapshot()`), `canonical_bytes()` / `canonical_sha256()` determinism across service insertion orders, and `resolve_ssh_service` (unique match, unknown host `KeyError`, ambiguous multi-service host `ValueError`, explicit `service` override & type/host mismatch errors).
   - `tests/test_store.py`: test `CredentialEntry` in-place `secret_buffer` zeroing on `unload`, `unload_all`, overwrite, and reaper/access TTL expiration; `PinnedPolicy` retention and `unload_sleep_sensitive()` (unloads `lock_on_sleep=True` while preserving `lock_on_sleep=False`); bearer-token rejection on missing/wrong `"token"` for `load`, `unload`, `unload_all` while allowing `ping`; canonical `~/.key-manager/ipc.token` + `ipc.json` naming when `socket_path.name == "sock"`; and full `transport="tcp"` `127.0.0.1` loopback IPC round-trip + live-server collision detection!

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass.
- Run `pa wo verify WO-05.2` to stamp the verification receipt and commit `WO-05.2: UnlockProvider Protocol, Policy-Pinned Manifest & Zeroable Authenticated Store`.
- If any blocker requires editing files outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-05.2 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **Pluggable `UnlockProvider` Protocol, `ProviderRegistry`, and `VaultSessionStore` (`key_manager/providers/base.py`, `key_manager/providers/__init__.py`):**
   - Implemented `ProviderError`, `ProviderUnavailableError`, `UserCancelledError`, frozen `ProviderStatus` with `to_dict()`, `@runtime_checkable class UnlockProvider`, and thread-safe `VaultSessionStore` holding `Share_session` in a zeroable `bytearray(32)` buffer with bounded TTL (`28800s` default), defensive copy on `get_share()`, automatic expiry zeroing, and instant `seal()`.
   - Implemented `ProviderRegistry` with `register`, `unregister`, `get`, `get_available`, registration-ordered `probe_all`, mechanical enforcement of `TAP_SLOT_TYPES` and `enforces_user_presence`, and conditional `discover_default_providers()` skipping missing PR-06/PR-07 modules cleanly.
2. **Policy-Pinned Manifest & SSH Service Resolution (`key_manager/manifest.py`):**
   - Added frozen `PinnedPolicy` and extended `ServiceConfig` with `allowed_commands`, `allow_shell` (auto-defaulting to `len(allowed_commands) == 0` and rejecting `allow_shell=True` when `allowed_commands` is non-empty), `lock_on_sleep`, `confirm_each_use`, and `ssh_managed_in_vault`, plus `policy_snapshot()` and backward-compatible YAML serialization/deserialization.
   - Updated `Manifest.save()` to use `secure_mkdir` and `atomic_write_bytes` from `key_manager.platform_sec`, and added deterministic `canonical_bytes()`, `canonical_sha256()`, and `resolve_ssh_service(host, service=None)`.
3. **Zeroable Memory Store & Authenticated Cross-Platform IPC (`key_manager/store.py`):**
   - Upgraded `CredentialEntry` to hold secrets in a mutable `bytearray` (`secret_buffer`), preserving `.value` compatibility while adding `wipe()`, `pinned_policy`, and `pinned_manifest_mac`.
   - Updated `CredentialStore` to wipe buffers on `unload()`, `unload_all()`, `load()` overwrite, and TTL expiration (`get()`, `status()`, `_sweep_expired()`), and added `unload_sleep_sensitive()` and `clear_pinned_manifest_mac()`.
   - Hardened `SocketServer` and `SocketClient` with `MUTATING_IPC_ACTIONS` (`load`, `unload`, `unload_all`) bearer-token authentication (`ipc.token` / `<name>.token` at `0o600`), `policy_provider` pinning + decoded buffer zeroing on `load`, and `127.0.0.1` loopback TCP fallback (`ipc.json` / `<name>.json`).
4. **Unit Tests (`tests/test_providers_base.py`, `tests/test_manifest.py`, `tests/test_store.py`):**
   - Added 33 new unit tests covering `ProviderStatus`, `UnlockProvider`, `ProviderRegistry`, `VaultSessionStore`, v2 `ServiceConfig`/`PinnedPolicy`/`Manifest` canonical serialization and SSH resolution, `CredentialStore` buffer zeroing and sleep unloading, and bearer-token/TCP loopback IPC.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **357 passed** (0 failures, 0 regressions).

### Distillation Notes
- **decisions_made:**
  - Ordered `SocketServer.start()` to validate non-socket paths and probe live Unix/TCP endpoints *before* generating and atomically writing `token_path` and `endpoint_path`, ensuring a colliding server startup failure never clobbers a live server's `ipc.token` or `ipc.json`.
  - Normalized `ServiceConfig.allowed_commands` in `__post_init__` (stripping whitespace, rejecting control characters and empty strings) and omitted default `allow_shell` values from `to_dict()` so existing v1 YAML round-trips stay 100% identical.
  - Derived per-socket `.token`/`.json` names when `socket_path.name != "sock"` and canonical `ipc.token`/`ipc.json` when `socket_path.name == "sock"`, isolating parallel `/tmp/km_*.sock` tests cleanly.
- **dead_ends:**
  - None encountered.
