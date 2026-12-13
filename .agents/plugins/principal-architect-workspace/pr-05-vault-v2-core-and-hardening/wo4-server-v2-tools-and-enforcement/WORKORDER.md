---
schema_version: 1
wo_id: WO-05.4
pr_id: PR-05
title: MCP Server v2 Policy/MAC Enforcement, Command Allowlisting & App Tools
complexity: architect
status: COMPLETED
allowed_files:
- key_manager/server.py
- key_manager/cli.py
- .gitignore
- pyproject.toml
- tests/test_server.py
forbidden_files:
- key_manager/platform_sec.py
- key_manager/slots.py
- key_manager/vault.py
- key_manager/providers/__init__.py
- key_manager/providers/base.py
- key_manager/manifest.py
- key_manager/store.py
- key_manager/ssh.py
required_skills:
- mcp-app-development
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 98ac041374ec073ec44965f64ff583057da2d87da141b40de0580b9b25678192
completion:
  status: COMPLETED
  attempt_num: 1
  receipt_id: rcpt_e57f161fd671
  commit_sha: a093e9ccc1fab116f400aae20e38f9b97ff89ded
  files_modified:
  - .gitignore
  - key_manager/cli.py
  - key_manager/server.py
  - pyproject.toml
  - tests/test_server.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 434 passed in 26.69s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-05.4 — MCP Server v2 Policy/MAC Enforcement, Command Allowlisting & App Tools

## 1. Role & Objective

Wire the complete PR-05 Vault v2 and security-hardening architecture into `key_manager/server.py` (plus minimal packaging/CLI compatibility in `pyproject.toml`, `.gitignore`, and `key_manager/cli.py`):
1. Enforce `PinnedPolicy` + `manifest_mac` integrity across `authenticated_request`, `run_with_credential`, and `ssh_command` (auto-locking and recording `policy_mismatch` on drift).
2. Enforce `allowed_commands` (`shlex.split`, `shell=False`, leading executable verification) and `confirm_each_use` presence tap verification.
3. Enforce manifest-registered service lookup, unlock state, and `PrivateSshAgent` isolation (`SSH_AUTH_SOCK` + `-o IdentityAgent=...`) on `ssh_command`.
4. Expose additive v2 `ServiceSummary` fields and `vault_security` (`VaultSecuritySummary`) in `km_app_state`, `open_vault`, and `request_unlock`.
5. Upgrade `km_app_unlock`, `km_app_add_service`, and `km_app_import_secret` (`auth_method="auto"`, `slot_id=None`, backward-compatible with PR-04 UI bundles) and add all 6 capability-gated `structured_output=False` v2 management tools: `km_app_vault_init`, `km_app_vault_migrate`, `km_app_vault_session`, `km_app_slot_enroll`, `km_app_slot_revoke`, and `km_app_change_master_password`.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/server.py`, `key_manager/cli.py`, `.gitignore`, `pyproject.toml`, `tests/test_server.py`.
- **Forbidden files:** `key_manager/platform_sec.py`, `key_manager/slots.py`, `key_manager/vault.py`, `key_manager/providers/__init__.py`, `key_manager/providers/base.py`, `key_manager/manifest.py`, `key_manager/store.py`, `key_manager/ssh.py`, and any file outside `allowed_files`.
- **Skill contract:** Read `mcp-app-development` `SKILL.md` injected on Turn 1. Every `km_app_*` tool MUST set `@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})`, have `output_schema is None`, hide `ctx` from `input_schema`, and execute `denied = _require_ui_client(ctx)` as its very first check before touching `Vault`, `Manifest`, `CredentialStore`, `PrivateSshAgent`, or `ProviderRegistry`.
- **System invariants (`PROGRAM.md` §1 Invariants 1–10):**
  - Never retain `VMK`, `Share_tap`, or decrypted temporary plaintext buffers beyond the active tool call (`try ... finally: zero_bytes(...)`).
  - Never include secrets, passwords, SSH keys, `VMK`, or split-key shares in `content`, `structured_content`, `AuditLog`, or error strings.
  - Keep existing PR-04 UI bundle tool calls (`km_app_unlock(service, password, ttl)`, `km_app_add_service(...)`, `km_app_import_secret(...)`, `km_app_remove_service(...)`) 100% backward-compatible.

## 3. Line-Item Instructions

1. **Module State, Startup/Shutdown & Sleep Handler (`key_manager/server.py`):**
   - Define `PRIVATE_SSH_SOCKET_PATH = KEY_MANAGER_DIR / "ssh-agent.sock"`.
   - Instantiate module-level singletons:
     - `vault = Vault(vault_dir=VAULT_DIR)`
     - `manifest = Manifest(path=MANIFEST_PATH)`
     - `store = CredentialStore()`
     - `private_ssh_agent = PrivateSshAgent(socket_path=PRIVATE_SSH_SOCKET_PATH)`
     - `provider_registry = ProviderRegistry()` and call `provider_registry.discover_default_providers()`
     - `vault_session_store = VaultSessionStore()`
     - `_verified_manifest_state: tuple[str, str] | None = None` (`(manifest_mac, canonical_sha256)`)
     - Helper `_resolve_policy_for_ipc(service_name: str) -> PinnedPolicy | None`: reloads `manifest.load()` and returns `manifest.get_service(service_name).policy_snapshot()` if present else `None`.
     - `socket_server = SocketServer(store, socket_path=SOCKET_PATH, policy_provider=_resolve_policy_for_ipc)`
   - In `_startup()`: call `disable_core_dumps()`, `secure_mkdir(KEY_MANAGER_DIR, 0o700)`, `manifest.load()`, `store.start_reaper()`, `socket_server.start()`.
   - In `_shutdown()`: call `socket_server.stop()`, `private_ssh_agent.stop()`, `vault_session_store.seal()`, `store.stop_reaper()`, `store.unload_all()`.
   - Add `handle_system_sleep() -> dict[str, Any]` (hook ready for PR-06 sleep observer):
     - Reload `manifest.load()`; call `unloaded = store.unload_sleep_sensitive()`.
     - For each `svc_name` in `unloaded`: if `svc_name in manifest` and `manifest.get_service(svc_name).type == ServiceType.SSH`, call `private_ssh_agent.unload_service(svc_name, manifest.get_service(svc_name).key_path)`.
     - If `vault.is_v2_initialized()` and `vault.load_metadata().auto_lock_on_system_sleep`: `sealed = vault_session_store.seal()`, else `sealed = False`.
     - Record `audit_log.record(service="vault", tool="system_sleep", target="sleep", ok=True, detail=f"unloaded={len(unloaded)} session_sealed={sealed}")` and return `{"unloaded": unloaded, "session_sealed": sealed}`.

2. **Additive v2 `ServiceSummary` & `VaultSecuritySummary` (`PROGRAM.md` §2.C.1–2):**
   - Update `_service_summary(svc: ServiceConfig) -> dict[str, Any]`:
     - Determine vault file status for both `ServiceType.SECRET` and `ServiceType.SSH` (when `svc.ssh_managed_in_vault` or `vault.exists(svc.name)`):
       - `ver = vault.detect_version(svc.name)` if `svc.type in (ServiceType.SECRET, ServiceType.SSH)` else `"missing"`.
       - `has_vault_file = (ver != "missing")` if `svc.type == ServiceType.SECRET` or `(svc.type == ServiceType.SSH and (svc.ssh_managed_in_vault or ver != "missing"))` else `False`.
       - `vault_format = ver if (has_vault_file and ver in ("v1", "v2")) else "none"`.
     - Keep all 17 existing keys and add the 6 additive keys from `PROGRAM.md` §2.C.1:
       - `"vault_format": vault_format`
       - `"allowed_commands": list(svc.allowed_commands)`
       - `"allow_shell": bool(svc.allow_shell)`
       - `"lock_on_sleep": bool(svc.lock_on_sleep)`
       - `"confirm_each_use": bool(svc.confirm_each_use)`
       - `"ssh_managed_in_vault": bool(svc.ssh_managed_in_vault)`
   - Also update `credential_status(service)` so `has_vault_file` reflects vault-backed SSH services as well as `SECRET` services, plus `"vault_format"`.
   - Implement `_vault_security_summary() -> dict[str, Any]` matching `PROGRAM.md` §2.C.2 exact keys:
     - `vault_version` (`"uninitialized" | "v1_legacy" | "v2"`), `vault_id`, `legacy_v1_services` (sorted list of v1 `.enc` service names), `session_mode`, `session_unsealed` (`True` when v2 `session_mode == "keychain_plus_tap"`, or `vault_session_store.is_unsealed` when `session_mode == "password_session_plus_tap"`, `False` when not v2), `session_expires_at`, `auto_lock_on_system_sleep`, `default_tap_slot_id`, `providers` (`[p.to_dict() for p in provider_registry.probe_all()]`), and `slots` (`[s.public_summary() for s in meta.slots]` when v2 else `[]`).
   - Add `"vault_security": _vault_security_summary()` to `_build_vault_state(...)` (populating both `km_app_state` and `open_vault.structured_content`) and to `request_unlock` `structured_content` (`"unknown"`, `"already_unlocked"`, `"locked"`).

3. **Shared Ephemeral VMK Acquisition & Manifest MAC Helpers (`key_manager/server.py`):**
   - Implement `async def _acquire_vmk(*, password: str = "", auth_method: str = "auto", slot_id: str | None = None, reason: str, rate_limit_key: str) -> tuple[bytearray | None, dict[str, Any] | None]`:
     - Validate `auth_method in ("auto", "tap", "password")`.
     - Check `retry_after = rate_limiter.check(rate_limit_key)` -> return `(None, {"ok": False, "error": ..., "retry_after_seconds": retry_after})` if `> 0`.
     - Require `vault.is_v2_initialized()`; load `meta = vault.load_metadata()`.
     - Resolve effective method: if `auth_method == "auto"`, choose `"password"` when `password` is non-empty, else `"tap"` when `meta.tap_slots()` is non-empty, else return `(None, {"ok": False, "error": "Password is required."})`.
     - If `"password"`: require non-empty `password`; call `await asyncio.to_thread(vault.unlock_vmk_with_password, password, slot_id)`; on `ValueError` call `cooldown = rate_limiter.record_failure(rate_limit_key)` and return `(None, {"ok": False, "error": ..., "retry_after_seconds": cooldown})`; on success call `rate_limiter.record_success(rate_limit_key)` and return `(vmk, None)`.
     - If `"tap"`: resolve `slot = meta.get_slot(slot_id)` if `slot_id` else `meta.default_tap_slot()` (error if `None` or `slot.slot_type not in TAP_SLOT_TYPES`). Resolve `provider = provider_registry.get_available(slot.slot_type)`. Load `share_session`: from `vault_session_store.get_share()` if `meta.session_mode == "password_session_plus_tap"` (returning `{"ok": False, "error": "Vault session is sealed. Unseal with Master Password first.", "session_sealed": True}` if `None`) else `bytearray(await asyncio.to_thread(provider.load_session_share, meta.vault_id, slot.slot_id, slot.provider_params))`. Request `share_tap = bytearray(await asyncio.to_thread(provider.request_tap_share, meta.vault_id, slot.slot_id, slot.provider_params, reason))`. Unwrap `vmk = await asyncio.to_thread(vault.unlock_vmk_with_split_slot, slot.slot_id, share_session, share_tap)`. Always `zero_bytes(share_session)` and `zero_bytes(share_tap)` in `finally:`. Catch `UserCancelledError` -> return `(None, {"ok": False, "error": str(exc) or "Authentication cancelled.", "cancelled": True})` **without** incrementing `rate_limiter`; catch `(ProviderError, ValueError, KeyError)` -> return clean JSON error dict.

4. **Policy Pinning, `manifest_mac`, Command Allowlisting & Isolated `ssh_command` Enforcement:**
   - Implement `_force_lock_service(svc: ServiceConfig | str) -> None`:
     - Resolve `svc_name` and optional `ServiceConfig`; if SSH, unload from `private_ssh_agent.unload_service(svc_name, key_path)` (and call `remove_ssh_key(key_path)` only if `private_ssh_agent` is not active and a legacy key_path exists); call `store.unload(svc_name)`.
   - Implement `_verify_active_policy(svc: ServiceConfig, tool_name: str) -> tuple[CredentialEntry | None, str | None]`:
     - Fetch `entry = store.get(svc.name)`; if `entry is None`, return `(None, None)`.
     - Check policy drift: `policy_drift = (entry.pinned_policy is not None and svc.policy_snapshot() != entry.pinned_policy)`.
     - Check `manifest_mac` drift when `vault.is_v2_initialized()`:
       - Load `meta = vault.load_metadata()`.
       - `mac_drift = False`
       - If `entry.pinned_manifest_mac is not None and meta.manifest_mac != entry.pinned_manifest_mac`: `mac_drift = True`.
       - If `meta.manifest_mac is not None`:
         - If `_verified_manifest_state is None` or `_verified_manifest_state != (meta.manifest_mac, manifest.canonical_sha256())`: `mac_drift = True`.
     - If `policy_drift or mac_drift`:
       - Call `_force_lock_service(svc)`.
       - Record `audit_log.record(service=svc.name, tool=tool_name, target="policy_mismatch", ok=False, detail="policy_mismatch: manifest or service policy modified since unlock")`.
       - Return `(None, json.dumps({"error": f"Security policy mismatch for '{svc.name}': manifest changed since unlock. Service has been locked; review manifest.yaml and unlock again."}))`.
     - Return `(entry, None)`.
   - Implement `async def _enforce_confirm_each_use(svc: ServiceConfig, entry: CredentialEntry, tool_name: str) -> str | None`:
     - Determine `confirm = entry.pinned_policy.confirm_each_use if entry.pinned_policy is not None else svc.confirm_each_use`.
     - If `not confirm`: return `None`.
     - Require `vault.is_v2_initialized()` and an enrolled tap slot; call `_acquire_vmk(auth_method="tap", reason=f"Confirm {tool_name} for '{svc.name}'", rate_limit_key=svc.name)` and immediately `zero_bytes(vmk)` in `finally:`. If acquisition fails, record `audit_log.record(service=svc.name, tool=tool_name, target="confirm_each_use", ok=False, detail="confirm_each_use denied")` and return `json.dumps({"error": err_dict["error"]})`.
   - **`authenticated_request`:**
     - Run `_verify_active_policy(svc, "authenticated_request")` and `_enforce_confirm_each_use(svc, entry, "authenticated_request")` before using `entry.value`.
   - **`run_with_credential` (`Audit Finding #3`):**
     - Run `_verify_active_policy(svc, "run_with_credential")` and `_enforce_confirm_each_use(svc, entry, "run_with_credential")`.
     - Resolve effective `allowed_cmds = list(entry.pinned_policy.allowed_commands) if entry.pinned_policy is not None else list(svc.allowed_commands)` and `allow_shell = entry.pinned_policy.allow_shell if entry.pinned_policy is not None else bool(svc.allow_shell)`.
     - When `allowed_cmds` is non-empty OR `not allow_shell`:
       - Parse `tokens = shlex.split(command)` (reject empty command or `ValueError` syntax error with JSON `{"error": ...}`).
       - Verify `exe = tokens[0]` against `allowed_cmds` when `allowed_cmds` is non-empty:
         - An entry `pattern` in `allowed_cmds` matches `exe` iff:
           1. `("/" in pattern or "\\" in pattern)` and `Path(exe).expanduser() == Path(pattern).expanduser()`; OR
           2. `("/" not in pattern and "\\" not in pattern)` and (`exe == pattern` or (`Path(exe).is_absolute()` and `Path(exe).name == pattern`)) — blocking relative path spoofing like `./curl` or `tmp/curl`!
         - If no pattern matches: record `audit_log.record(service=service, tool="run_with_credential", target=sanitize_command_target(command), ok=False, detail=f"command_not_allowed: {exe}")` and return `json.dumps({"error": f"Command '{exe}' is not in allowed_commands for service '{service}'."})`.
       - Execute `subprocess.run(tokens, shell=False, capture_output=True, text=True, timeout=timeout, env=env)`!
     - When `allowed_cmds` is empty AND `allow_shell` is `True`: preserve existing `subprocess.run(command, shell=True, ...)` behavior.
   - **`ssh_command` (`Audit Finding #2`):**
     - Signature: `async def ssh_command(host: str, command: str, timeout: int = 30, service: str | None = None) -> str:`.
     - Validate `_validate_ssh_host(host)`, `_validate_timeout(timeout)`, and `validate_service_name(service)` when `service is not None`.
     - Reload `manifest.load()` and resolve `svc = manifest.resolve_ssh_service(host, service=service)` (on `KeyError`/`ValueError`, record `audit_log` with `ok=False, detail="unregistered_ssh_host"` and return `json.dumps({"error": str(exc)})`).
     - Run `entry, policy_err = _verify_active_policy(svc, "ssh_command")`:
       - If `policy_err`: return `policy_err`.
       - If `entry is None`: return `json.dumps({"error": f"SSH service '{svc.name}' for host '{host}' is locked. Ask the user to unlock it first.", "service": svc.name, "command": f"key-manager unlock {svc.name}"})`.
       - If `entry.pinned_policy is not None and entry.pinned_policy.ssh_host != host`: call `_force_lock_service(svc)`, log `policy_mismatch`, and return JSON error.
     - Enforce `_enforce_confirm_each_use(svc, entry, "ssh_command")`.
     - Build isolated SSH environment via `ssh_env = await asyncio.to_thread(private_ssh_agent.build_ssh_env)` and `auth_sock = str(private_ssh_agent.auth_sock)`.
     - Execute `subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={min(timeout, 10)}", "-o", f"IdentityAgent={auth_sock}", "--", host, command], capture_output=True, text=True, timeout=timeout, env=ssh_env)`.
     - Scrub `stdout`, `stderr`, and exceptions via `scrub_secrets`, and record `audit_log` under `service=svc.name`.

5. **Upgraded & New Capability-Gated `km_app_*` Tools (`PROGRAM.md` §2.C.3):**
   - **`km_app_unlock(service: str, password: str = "", ttl: str = "4h", auth_method: str = "auto", slot_id: str | None = None, ctx: Context | None = None) -> str`:**
     - `_require_ui_client(ctx)` first. Validate `service` slug and `parse_duration(ttl)`.
     - When `vault.is_v2_initialized()` and (`vault.detect_version(service) == "v2"` or `(svc.type == ServiceType.SSH and not vault.exists(service) and password)`):
       - For v2 vault-stored secrets (`svc.type == ServiceType.SECRET` and `detect_version == "v2"`) or vault-stored SSH keys/passphrases (`svc.type == ServiceType.SSH` and `detect_version == "v2"`):
         - Acquire `vmk, err = await _acquire_vmk(password=password, auth_method=auth_method, slot_id=slot_id, reason=f"Unlock '{service}' for {ttl}", rate_limit_key=service)`; return `json.dumps(err)` if `err`.
         - Inside `try ... finally: zero_bytes(vmk)`:
           - Verify `manifest_mac`: load `meta = vault.load_metadata()`; if `meta.manifest_mac is not None` and not `vault.verify_manifest_bytes(manifest.canonical_bytes(), vmk)`: record `audit_log` (`detail="policy_mismatch: manifest_mac verification failed"`) and return `json.dumps({"ok": False, "error": "Manifest integrity check failed (manifest_mac mismatch)."})`. If `meta.manifest_mac is None`: set `mac = await asyncio.to_thread(vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk)` else `mac = meta.manifest_mac`. Update `_verified_manifest_state = (mac, manifest.canonical_sha256())`.
           - Decrypt `pt_buf = await asyncio.to_thread(vault.load_with_vmk, service, vmk)`.
           - Inside `try ... finally: zero_bytes(pt_buf)`:
             - If `svc.type == ServiceType.SECRET`: `store.load(service, pt_buf, ttl_seconds, pinned_policy=svc.policy_snapshot(), pinned_manifest_mac=mac)`.
             - If `svc.type == ServiceType.SSH`: if `svc.ssh_managed_in_vault` or not `svc.key_path`, support raw PEM/OpenSSH key bytes (or JSON `{"private_key": "...", "passphrase": "..."}` envelope) and load via `await asyncio.to_thread(private_ssh_agent.load_key_bytes, service, key_bytes, ttl_seconds, passphrase=...)`; else (`svc.key_path` with passphrase in vault) load via `await asyncio.to_thread(private_ssh_agent.load_key_file, service, svc.key_path, pt_buf.decode("utf-8"), ttl_seconds)`; on failure return JSON error; on success `store.load(service, b"__ssh_agent__", ttl_seconds, pinned_policy=svc.policy_snapshot(), pinned_manifest_mac=mac)`.
           - Record `audit_log.record(service=service, tool="km_app_unlock", target=auth_method, ok=True, detail=f"ttl={ttl}")` and return `json.dumps({"ok": True, "entry": _service_summary(svc)})`.
     - Legacy v1 `.enc` secrets & direct-passphrase linked SSH keys (`detect_version == "v1"` or uninitialized v1 vault or linked SSH key without vault file):
       - Require non-empty `password` (returning `{"ok": False, "error": "Password is required."}` before `rate_limiter` check, preserving existing v1 test semantics!).
       - Check `rate_limiter.check(service)`.
       - For `ServiceType.SECRET`: decrypt via `vault.load(service, password)`, record failure/success on `rate_limiter`, load into `store.load(service, plaintext, ttl_seconds, pinned_policy=svc.policy_snapshot())`.
       - For `ServiceType.SSH`: load into `private_ssh_agent.load_key_file(service, svc.key_path, password, ttl_seconds)` (redacting `password` from any error), record failure/success on `rate_limiter`, load `b"__ssh_agent__"` with `pinned_policy=svc.policy_snapshot()` into `store`.
   - **`km_app_lock` & `km_app_remove_service`:**
     - Unload SSH keys through `await asyncio.to_thread(private_ssh_agent.unload_service, svc.name, svc.key_path)` (and `private_ssh_agent.unload_all()` when `all=True`).
     - In `km_app_remove_service`: if `vault.is_v2_initialized()` and `vault.load_metadata().manifest_mac is not None`, reset `meta.manifest_mac = None`, `vault.save_metadata(meta)`, `_verified_manifest_state = None`, and `store.clear_pinned_manifest_mac()` so authorized UI service removal keeps remaining unlocked services' `pinned_policy` active while allowing the next unlock to re-sign `manifest_mac`.
   - **`km_app_add_service` & `km_app_import_secret`:**
     - Extend `km_app_add_service` with `auth_method: str = "auto"`, `slot_id: str | None = None`, `allowed_commands: list[str] | None = None`, `allow_shell: bool | None = None`, `lock_on_sleep: bool = False`, `confirm_each_use: bool = False`, `ssh_managed_in_vault: bool = False`.
     - Extend `km_app_import_secret` with `vault_password: str = ""`, `auth_method: str = "auto"`, `slot_id: str | None = None`.
     - Allow vault secret storage for `ServiceType.SECRET` AND for `ServiceType.SSH` when `ssh_managed_in_vault=True` (rejecting `ServiceType.OAUTH`, and rejecting `ServiceType.SSH` when `not svc.ssh_managed_in_vault` so `test_km_app_add_import_and_remove_service` continues passing!).
     - When `vault.is_v2_initialized()`: unwrap `vmk` via `_acquire_vmk(password=vault_password or "", auth_method=auth_method, slot_id=slot_id, ...)` (supporting passwordless tap encryption when a tap slot is enrolled!), store via `vault.store_with_vmk`, re-sign `manifest_mac` (`vault.sign_manifest_bytes(manifest.canonical_bytes(), vmk)`), update `_verified_manifest_state`, and zero `vmk` + `secret_buf` in `finally:`. When `vault` is v1/uninitialized, require non-empty `vault_password` and use `vault.store(...)`.
   - **6 New v2 Management Tools (`structured_output=False`, `meta={"ui": {"visibility": ["app"]}}`, `_require_ui_client(ctx)` first):**
     1. `km_app_vault_init(master_password: str, enroll_slot_type: str | None = None, slot_label: str = "", session_mode: str = "keychain_plus_tap", auto_lock_on_system_sleep: bool = True, ctx: Context | None = None) -> str`:
        - Initialize v2 vault via `vault.init_v2(...)`, unwrap `vmk` transiently to sign `manifest.canonical_bytes()` (`_verified_manifest_state = (mac, manifest.canonical_sha256())`), optionally enroll `enroll_slot_type` via `_enroll_slot_with_vmk(...)`, record `audit_log`, return `{"ok": True, "vault_security": _vault_security_summary()}`.
     2. `km_app_vault_migrate(master_password: str, default_v1_password: str = "", per_service_passwords: dict[str, str] | None = None, enroll_slot_type: str | None = None, slot_label: str = "", session_mode: str = "keychain_plus_tap", ctx: Context | None = None) -> str`:
        - Run `res = await asyncio.to_thread(vault.migrate_all_v1, master_password, default_v1_password=default_v1_password, per_service_passwords=per_service_passwords, session_mode=session_mode)`. If `not res["ok"]`, return `json.dumps({"ok": False, "error": "Failed to decrypt one or more legacy v1 services.", "failed": res["failed"]})`. Unwrap `vmk` transiently to sign `manifest_mac` and optionally enroll `enroll_slot_type`, record `audit_log`, return `json.dumps({"ok": True, "migrated": res["migrated"], "already_v2": res["already_v2"], "vault_security": _vault_security_summary()})`.
     3. `km_app_vault_session(action: str, master_password: str = "", ttl: str = "8h", session_mode: str | None = None, ctx: Context | None = None) -> str`:
        - `action == "seal"`: `vault_session_store.seal()`, log audit, return `{"ok": True, "vault_security": _vault_security_summary()}`.
        - `action == "unseal"`: require v2 initialized & non-empty `master_password`; parse `ttl_seconds = parse_duration(ttl)`; unwrap `vmk = await asyncio.to_thread(vault.unlock_vmk_with_password, master_password)`; in `try ... finally: zero_bytes(vmk)`: `share_sess = derive_ram_session_share(vmk, meta.vault_id)`, `try: vault_session_store.unseal(share_sess, ttl_seconds) finally: zero_bytes(share_sess)`; log audit, return `{"ok": True, "vault_security": _vault_security_summary()}`.
        - `action == "set_mode"`: require v2 initialized, `session_mode in SESSION_MODES`, and valid `master_password` (`unlock_vmk_with_password`); if `meta.tap_slots()` is non-empty and `session_mode != meta.session_mode`, return `{"ok": False, "error": "Revoke existing tap slots before switching session_mode, then re-enroll."}`; update `meta.session_mode = session_mode`, save metadata, seal `vault_session_store` if switching away from `"password_session_plus_tap"`, return `{"ok": True, "vault_security": _vault_security_summary()}`.
     4. `km_app_slot_enroll(slot_type: str, master_password: str, label: str = "", session_mode: str | None = None, ctx: Context | None = None) -> str`:
        - Validate `slot_type in TAP_SLOT_TYPES`, v2 initialized, non-empty `master_password`.
        - Unwrap `vmk = await asyncio.to_thread(vault.unlock_vmk_with_password, master_password)`.
        - Inside `try ... finally: zero_bytes(vmk)`:
          - Resolve `provider = provider_registry.get_available(slot_type)`.
          - `meta = vault.load_metadata()`; `effective_mode = session_mode or meta.session_mode` (if `effective_mode != meta.session_mode` and `[s for s in meta.tap_slots() if s.slot_type != slot_type]` is non-empty, reject mode mismatch).
          - `slot_id = slot_type.replace("_", "-")`, `effective_label = label or provider.probe().label`.
          - Call `raw_tap, params = await asyncio.to_thread(provider.enroll, meta.vault_id, slot_id, effective_label, f"Enroll {effective_label} for Key Manager")` -> `share_tap = bytearray(raw_tap)`.
          - If `effective_mode == "password_session_plus_tap"`: `share_sess = derive_ram_session_share(vmk, meta.vault_id)` and `vault_session_store.unseal(share_sess)`.
          - Else (`"keychain_plus_tap"`): `share_sess = bytearray(os.urandom(32))` and `await asyncio.to_thread(provider.store_session_share, meta.vault_id, slot_id, bytes(share_sess), params)`.
          - Always `zero_bytes(share_tap)` and `zero_bytes(share_sess)` in `finally:` after `slot = await asyncio.to_thread(vault.enroll_split_slot, master_password, slot_id=slot_id, slot_type=slot_type, label=effective_label, share_session=share_sess, share_tap=share_tap, provider_params=params, session_mode=effective_mode)`.
        - Record `audit_log` and return `{"ok": True, "slot": slot.public_summary(), "vault_security": _vault_security_summary()}`.
     5. `km_app_slot_revoke(slot_id: str, master_password: str, ctx: Context | None = None) -> str`:
        - Call `removed = await asyncio.to_thread(vault.revoke_slot, slot_id, master_password)` (catching `ValueError`/`KeyError` -> `{"ok": False, "error": str(exc)}`, which mechanically enforces the last-password-slot invariant!).
        - If `removed.slot_type in TAP_SLOT_TYPES`: best-effort call `provider_registry.get(removed.slot_type).revoke(meta.vault_id, removed.slot_id, removed.provider_params)`.
        - Record `audit_log` and return `{"ok": True, "revoked_slot_id": slot_id, "vault_security": _vault_security_summary()}`.
     6. `km_app_change_master_password(current_password: str, new_password: str, ctx: Context | None = None) -> str`:
        - Call `rotated = await asyncio.to_thread(vault.change_master_password, current_password, new_password)` (catching `ValueError` -> `{"ok": False, "error": str(exc)}`).
        - Record `audit_log` and return `{"ok": True, "slot": rotated.public_summary(), "vault_security": _vault_security_summary()}`.

6. **Packaging, Gitignore & Minimal CLI Compatibility (`pyproject.toml`, `.gitignore`, `key_manager/cli.py`):**
   - `pyproject.toml`: bump `"cryptography>=43.0"` to `"cryptography>=44.0"` (minimum version providing `Argon2id`; `.venv` already has `50.0.1`), preserving all `[build-system]`, `[project.scripts]`, `[tool.setuptools.packages.find]`, and `[tool.setuptools.package-data]` keys tested by `tests/test_packaging.py`.
   - `.gitignore`: preserve `ui/node_modules/` and `ui/dist-tmp/` entries tested by `tests/test_packaging.py`, and add `*.sock` and `ipc.token`.
   - `key_manager/cli.py`: confirm `_client()` (`SocketClient(socket_path=SOCKET_PATH)`) seamlessly uses the new `ipc.token` / `ipc.json` defaults from `store.py` without breaking any test in `tests/test_cli.py`.

7. **Update & Expand Unit Tests (`tests/test_server.py`):**
   - Update `isolated_server` fixture to use fast Argon2id params (`Vault(vault_dir=km_dir / "vault", argon2_memory_kib=8192, argon2_iterations=1, argon2_lanes=1)`), isolated `PrivateSshAgent(socket_path=km_dir / "ssh-agent.sock")`, fresh `ProviderRegistry()`, fresh `VaultSessionStore()`, and reset `server._verified_manifest_state = None` (calling `private_ssh_agent.stop()` in fixture teardown).
   - Update existing test expectations where PR-05 contracts intentionally extend them (`PROJECT.md` §2):
     - `EXPECTED_SERVICE_SUMMARY_KEYS` (line 22): add `"vault_format"`, `"allowed_commands"`, `"allow_shell"`, `"lock_on_sleep"`, `"confirm_each_use"`, `"ssh_managed_in_vault"`.
     - `test_tool_metadata_for_mcp_apps`, `test_km_app_tools_reject_non_ui_clients`, and `test_km_app_call_tool_rejects_non_ui_clients`: expand from the original 6 `km_app_*` tools to **all 12 `km_app_*` tools** (`output_schema is None`, `visibility == ["app"]`, non-UI rejection before touching state).
     - `test_km_app_unlock_ssh_and_oauth`, `test_km_app_lock_single_and_all_removes_ssh_keys`, and `test_km_app_add_import_and_remove_service` (lines 524–686): mock `isolated_server.private_ssh_agent` methods (`load_key_file`, `unload_service`, `unload_all`) so unit tests verify private agent routing cleanly without spawning live `ssh-agent`.
     - `test_ssh_command_passes_double_dash_scrubs_and_audits` (line 943): unlock `"prod-ssh"` in `isolated_server.store` (with `pinned_policy`), mock `private_ssh_agent.build_ssh_env` / `auth_sock`, and assert `-o IdentityAgent=<sock>`, `env["SSH_AUTH_SOCK"] == <sock>`, and `ev["service"] == "prod-ssh"`.
   - Add comprehensive new PR-05 server tests:
     - **Policy Pinning & `manifest_mac` Tamper Tests:** unlock a v2 service, mutate `base_url` / `env_var` / `allowed_commands` / `ssh_host` in `manifest.yaml` on disk (and test tampering with another field / `manifest_mac` in `vault.meta.json`), verify `authenticated_request`, `run_with_credential`, and `ssh_command` each reject execution, immediately lock/unload the service, and emit a `policy_mismatch` `AuditEvent`! Also test `manifest.yaml` tampering while locked is caught at `km_app_unlock` (`manifest_mac` verification failure).
     - **Command Allowlisting & `confirm_each_use`:** test `allowed_commands=["curl"]` runs with `shell=False` (passing `; echo pwned` as literal argv, not shell!), allows `/usr/bin/curl`, rejects `python` and relative `./curl`, and enforces `confirm_each_use=True` via mock `UnlockProvider` tap verification (rejecting on `UserCancelledError`).
     - **SSH Isolation & Vault-Managed SSH Keys:** test `ssh_command` rejects unregistered hosts and locked `ServiceType.SSH` services; test `ssh_managed_in_vault=True` add + import + tap unlock piping private key bytes into `private_ssh_agent.load_key_bytes`.
     - **Full v2 Lifecycle & Mock Tap Provider End-to-End:** inject a mock `UnlockProvider` (`slot_type="macos_touchid"`, `enforces_user_presence=True`) into `provider_registry`; test `km_app_vault_init`, `km_app_slot_enroll` (both `"keychain_plus_tap"` and `"password_session_plus_tap"` with `km_app_vault_session` `seal`/`unseal` + `handle_system_sleep`), passwordless 1-tap `km_app_import_secret` and `km_app_unlock`, `km_app_vault_migrate` from v1 `.enc` files, `km_app_change_master_password`, `km_app_slot_revoke` (verifying last `"password"` slot revocation is rejected), `VaultSecuritySummary` shape in `open_vault` / `request_unlock` / `km_app_state`, and zero secret leakage across all responses.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass.
- Run `pa wo verify WO-05.4` to stamp the verification receipt and commit `WO-05.4: MCP Server v2 Policy/MAC Enforcement, Command Allowlisting & App Tools`.
- If any blocker requires editing files outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-05.4 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **Server Lifecycle, Policy Pinning, `manifest_mac` Integrity & Sleep Hook (`key_manager/server.py`):**
   - Wired `PrivateSshAgent(socket_path=PRIVATE_SSH_SOCKET_PATH)`, `ProviderRegistry` (with `discover_default_providers()`), `VaultSessionStore`, `_verified_manifest_state`, and `_resolve_policy_for_ipc` into `SocketServer`.
   - Updated `_startup()` (`disable_core_dumps()`, `secure_mkdir`), `_shutdown()` (`private_ssh_agent.stop()`, `vault_session_store.seal()`, `store.unload_all()`), and added `handle_system_sleep()` to selectively unload `lock_on_sleep=True` services (including isolated SSH identities) and seal the RAM session share when `auto_lock_on_system_sleep=True`.
   - Implemented `_verify_active_policy` and `_force_lock_service` across `authenticated_request`, `run_with_credential`, and `ssh_command`, immediately unloading affected credentials/SSH identities and recording a `policy_mismatch` `AuditEvent` on any `PinnedPolicy` or `manifest_mac` drift.
2. **Command Allowlisting, `confirm_each_use` & Isolated `ssh_command` (`key_manager/server.py`):**
   - Enforced `allowed_commands` and `allow_shell=False` in `run_with_credential` using `shlex.split(..., shell=False)` with leading executable verification (blocking relative path spoofing such as `./curl` or `tmp/curl`).
   - Added `_enforce_confirm_each_use` presence-tap verification across all three execution proxies.
   - Updated `ssh_command` (`service: str | None = None`) to require a registered unlocked `ServiceType.SSH` manifest entry, verify `pinned_policy.ssh_host`, and execute `ssh` against `PrivateSshAgent` (`SSH_AUTH_SOCK` + `-o IdentityAgent=<sock>`).
3. **Extended App Summaries & 12 Capability-Gated `km_app_*` Tools (`key_manager/server.py`):**
   - Added the 6 additive v2 `ServiceSummary` keys, updated `credential_status` (`has_vault_file` for vault-backed SSH + `vault_format`), and exposed `vault_security` (`VaultSecuritySummary`) in `km_app_state`, `open_vault`, and `request_unlock`.
   - Upgraded `km_app_unlock`, `km_app_add_service`, and `km_app_import_secret` (`auth_method="auto"`, `slot_id=None`, `ssh_managed_in_vault`, ephemeral zeroed `VMK` + secret buffers) while preserving 100% PR-04 UI backward compatibility.
   - Added capability-gated (`structured_output=False`, `visibility: ["app"]`, `_require_ui_client(ctx)` first) v2 management tools: `km_app_vault_init`, `km_app_vault_migrate`, `km_app_vault_session`, `km_app_slot_enroll`, `km_app_slot_revoke`, and `km_app_change_master_password`.
4. **Packaging, Gitignore, CLI Hygiene & Expanded Server Tests (`pyproject.toml`, `.gitignore`, `key_manager/cli.py`, `tests/test_server.py`):**
   - Bumped `cryptography>=44.0` in `pyproject.toml`, added `*.sock`, `ipc.token`, and `ipc.json` to `.gitignore`, and zeroed temporary decrypted buffers in `key_manager/cli.py` `_unlock_secret`.
   - Expanded `tests/test_server.py` across all 12 `km_app_*` tools, policy/MAC tamper auto-locking, `allowed_commands` (`shell=False` + spoof blocking), `confirm_each_use`, isolated/vault-managed SSH keys, both split-key session modes, v1->v2 migration, Master Password rotation, slot revocation invariants, and `handle_system_sleep()`.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **434 passed** (`0` failures, `0` errors).

### Distillation Notes
- **decisions_made:**
  - Verified existing `manifest_mac` against pre-mutation `manifest.canonical_bytes()` inside `km_app_add_service` (when storing a secret) and `km_app_import_secret` before mutating and re-signing `manifest.yaml`, preventing unauthorized prior disk edits from being laundered into a newly signed MAC while keeping authorized UI mutations seamless via `_sync_active_entries_manifest_mac(mac)` and `_clear_v2_manifest_mac()`.
  - Kept `unlock_immediately` in its original positional parameter slot on `km_app_add_service` and `km_app_import_secret` while appending new optional v2 parameters so both positional Python callers and JSON keyword MCP App callers remain 100% backward-compatible.
  - Evaluated `allowed_commands` validation before `_enforce_confirm_each_use` in `run_with_credential` (and SSRF origin checks before `_enforce_confirm_each_use` in `authenticated_request`) so disallowed commands or SSRF attempts are rejected immediately without triggering spurious hardware/biometric prompts.
- **dead_ends:**
  - In `test_km_app_tools_reject_non_ui_clients` and `test_km_app_call_tool_rejects_non_ui_clients`, monkeypatching `vault_session_store.seal` and `store.unload_all` to raise `AssertionError` initially fired during `isolated_server` fixture teardown (which runs before `monkeypatch` undo); resolved by scoping `guard_active = True` strictly around the `asyncio.run(...)` tool invocation with `finally: guard_active = False`.
