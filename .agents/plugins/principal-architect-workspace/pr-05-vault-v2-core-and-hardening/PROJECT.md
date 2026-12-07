---
schema_version: 1
charter:
  pr_id: PR-05
  programme_id: prog-vault-v2-system-auth
  slug: pr-05-vault-v2-core-and-hardening
  title: Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform
    Base
  branch: feat/pr-05-vault-v2-core-and-hardening
  base_branch: feat/pr-04-fix-mcp-app-structured-output
  depends_on: []
  allowed_modules:
  - key_manager/**
  - tests/**
  - pyproject.toml
  - .gitignore
  required_skills:
  - mcp-app-development
  verification_floor:
  - /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
    -v
  charter_locked: true
  charter_hash: 8d531c6c3f3833131841aba6689ce5bcf73cddb75d9288e444ff22998dbb7732
status: GRADUATED
approved_at: '2026-12-07T13:22:26.766613Z'
github_pr: 5
work_orders:
- id: WO-05.1
  slug: wo1-platform-sec-and-envelope-vault
  title: Platform Security Helpers, Multi-Slot Key Wrapping & Vault v2 Envelope Core
  complexity: architect
  status: COMPLETED
  attempts: 3
  commit_sha: cae7d9c84248199e690aa4c114bb0ff1deb23ace
- id: WO-05.2
  slug: wo2-provider-protocol-and-policy-store
  title: UnlockProvider Protocol, Policy-Pinned Manifest & Zeroable Authenticated
    Store
  complexity: standard
  status: COMPLETED
  attempts: 3
  commit_sha: a33553860d9cc080f90ffd896ae0cc0ed69baa73
- id: WO-05.3
  slug: wo3-private-ssh-agent-and-isolation
  title: Isolated Private SSH Agent Lifecycle & In-Memory Vault Key Loading
  complexity: standard
  status: COMPLETED
  attempts: 2
  commit_sha: a093e9ccc1fab116f400aae20e38f9b97ff89ded
- id: WO-05.4
  slug: wo4-server-v2-tools-and-enforcement
  title: MCP Server v2 Policy/MAC Enforcement, Command Allowlisting & App Tools
  complexity: architect
  status: COMPLETED
  attempts: 1
  commit_sha: c882ea4e47c134bbaef073f9231ead1c7ff33225
---

# PR-05 — Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base

## 1. PR Charter: Scope, Goals, & Non-Goals

### Goals
1. **Vault v2 Envelope Cryptography & Multi-Slot Metadata (`key_manager/vault.py`, `key_manager/slots.py`):**
   - Implement two-tier envelope encryption around a 256-bit random **Vault Master Key (`VMK`)** held only in zeroable `bytearray(32)` buffers during active operations (`finally:` zero-fill).
   - Add atomic `vault.meta.json` (`schema_version: 2`, `vault_id` UUID4, `session_mode`, `auto_lock_on_system_sleep`, `vmk_check`, `manifest_mac`, and `slots: list[KeySlot]`) matching `PROGRAM.md` §2.A.
   - Implement **Slot 1 (`password`)** wrapping via **`Argon2id`** (`memory_kib=65536`, `iterations=3`, `lanes=4`, configurable lighter params in tests via constructor injection) + `AES-256-GCM` (`AAD = f"km:v2:slot:{vault_id}:{slot_id}"`), and enforce the mechanical invariant that the last `"password"` slot can never be revoked.
   - Implement split-key (`Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM`) slot unwrapping, enrollment, revocation, and Master Password rotation (`re-wrap VMK without re-encrypting .enc files`).
   - Implement v2 per-service secret storage (`b"KMV2\x02"` + 12B GCM nonce + `AES-256-GCM` under `HKDF-SHA256(VMK, salt=vault_id, info=f"km:v2:dek:{service}")` with `AAD = f"km:v2:secret:{vault_id}:{service}"`) while keeping v1 Fernet `.enc` files readable (`detect_version(service) -> "v2" | "v1" | "missing"`) and providing atomic `migrate_v1_service` / batch v1->v2 migration.
2. **Pluggable `UnlockProvider` Base & Registry (`key_manager/providers/base.py`, `key_manager/providers/__init__.py`):**
   - Define `ProviderStatus`, `UnlockProvider` protocol (`probe`, `enroll`, `request_tap_share`, `store_session_share`, `load_session_share`, `revoke`), `ProviderError` / `UserCancelledError`, and `ProviderRegistry` (with injectable mock providers for deterministic unit testing before PR-06 and PR-07 wire real macOS, FIDO2, and Windows providers).
   - Add an in-memory `VaultSessionStore` for `"password_session_plus_tap"` mode holding `Share_session` in a zeroable `bytearray(32)` with bounded TTL (`default 8h`) and instant `seal()`.
3. **Security Audit Hardening (`key_manager/manifest.py`, `key_manager/store.py`, `key_manager/ssh.py`, `key_manager/platform_sec.py`, `key_manager/server.py`):**
   - **Manifest Policy Pinning & Integrity (Audit Finding #1):** Extend `ServiceConfig` with `allowed_commands: list[str]`, `allow_shell: bool`, `lock_on_sleep: bool`, `confirm_each_use: bool`, and `ssh_managed_in_vault: bool`; freeze `PinnedPolicy` inside `CredentialEntry` at unlock time; compute/verify `manifest_mac` (`HMAC-SHA256` under `HKDF(VMK, "km:v2:manifest-mac")`); auto-unload and reject proxy execution on any policy drift.
   - **Isolated Private `ssh-agent` & Manifest-Enforced `ssh_command` (Audit Finding #2):** Add `PrivateSshAgent` (`~/.key-manager/ssh-agent.sock`, `0o600`, stopped in `_shutdown()`, plus Windows OpenSSH pipe awareness) supporting both vault-stored SSH private keys (`ssh-add -t <ttl> -`) and linked SSH key files (`key_path` + vault passphrase or `SSH_ASKPASS`). Update `ssh_command` to resolve `host` (or optional `service`) strictly against registered `ServiceType.SSH` entries in `manifest.yaml`, enforce `store.is_unlocked(svc.name)` and `pinned_policy.ssh_host`, and run `ssh` against `PrivateSshAgent` (never leaking into or reading from the user's global `SSH_AUTH_SOCK`).
   - **Command Allowlisting in `run_with_credential` (Audit Finding #3):** Enforce `allowed_commands` (`shlex.split`, `shell=False`, leading executable verification) when configured on a service while preserving default backward compatibility when `allowed_commands` is empty; support `confirm_each_use` tap hooks via `ProviderRegistry`.
   - **Zeroable Memory, Core-Dump Guard & Cross-Platform IPC (Audit Finding #5):** Create `key_manager/platform_sec.py` (`disable_core_dumps`, `secure_mkdir`, `secure_chmod_file` supporting POSIX `0o700`/`0o600` and Windows `icacls` user-only ACLs, `zero_bytes` helper). Store `CredentialEntry` secrets in zeroable `bytearray` buffers wiped on unload/expiry. Add bearer-token authentication (`~/.key-manager/ipc.token`) to mutating `SocketServer` actions (`load`, `unload`, `unload_all`) plus `127.0.0.1` loopback TCP fallback (`~/.key-manager/ipc.json`) when `AF_UNIX` is unavailable on Windows.
4. **MCP Server v2 Backend Tool Extensions (`key_manager/server.py`):**
   - Expose `vault_security` (`VaultSecuritySummary`) and additive v2 `ServiceSummary` fields in `km_app_state`, `open_vault`, and `request_unlock` (`structured_content`).
   - Extend `km_app_unlock`, `km_app_add_service`, and `km_app_import_secret` with `auth_method="auto"` and `slot_id=None` (backward-compatible with existing UI bundles!), and add capability-gated `structured_output=False` tools: `km_app_vault_init`, `km_app_vault_migrate`, `km_app_vault_session`, `km_app_slot_enroll`, `km_app_slot_revoke`, and `km_app_change_master_password`.

### Non-Goals
- Native macOS Swift Touch ID / Keychain binary and macOS sleep observer (`PR-06`).
- `python-fido2` Google Titan / YubiKey `hmac-secret` and Windows Hello providers (`PR-07`).
- Rebuilding the TypeScript/Vite frontend bundles (`ui/**`, `key_manager/ui_dist/**`) or full CLI v2 subcommands (`PR-08`). Existing PR-04 UI bundles MUST continue working cleanly against the PR-05 backend.

## 2. Architectural Requirements, Cross-PR Interfaces, & Required Skills/Tools

- **Cross-PR Contracts:** Strictly adhere to `PROGRAM.md` §1 Invariants 1–10 and §2.A–C schemas (`vault.meta.json`, `UnlockProvider`, `ServiceSummary`, `VaultSecuritySummary`, and `km_app_*` signatures with `structured_output=False` and `_require_ui_client(ctx)`).
- **Backward Compatibility:** All existing unit tests (`tests/test_*.py`, 294 tests) MUST continue passing or be cleanly updated only where `ssh_command` now enforces registered manifest services (preserving clear error JSON contracts). Existing v1 `.enc` files and PR-04 UI calls (`km_app_unlock(service, password, ttl)`) MUST continue functioning without breakage.
- **Verification Floor:** `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`.
- **Required Skills:** `mcp-app-development`.
- **Subagent Dispatch Workaround:** Dispatch Engineers and the Cold-Firewall Auditor using `TypeName: "self"` with canonical spawn headers (`PA_ROLE: engineer` / `PA_ROLE: auditor`, `WO_ID`, `PR_ID`, `PROGRAMME_ID`).

## 3. Implementation Plan & Work Order Breakdown

`PR-05` is decomposed into four sequential, non-overlapping single-writer Work Orders stacked on `feat/pr-05-vault-v2-core-and-hardening`:

| WO-ID | Slug | Title | Complexity | Allowed Files & Scope Summary |
|---|---|---|---|---|
| `WO-05.1` | `wo1-platform-sec-and-envelope-vault` | Platform Security Helpers, Multi-Slot Key Wrapping & Vault v2 Envelope Core | `architect` | `key_manager/platform_sec.py`, `key_manager/slots.py`, `key_manager/vault.py`, `tests/test_slots.py`, `tests/test_vault.py`: OS security primitives (`zero_bytes`, `disable_core_dumps`, POSIX `0o700`/`0o600` + Windows `icacls` `secure_mkdir`/`secure_chmod_file`/`atomic_write_bytes`), `vault.meta.json` v2 schema & slot crypto (`Argon2id` Slot 1 with last-password-slot invariant + `Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM` split slots + one-way `derive_ram_session_share`), 256-bit zeroable `VMK` envelope encryption (`b"KMV2\x02"` + 12B nonce + `AES-256-GCM` under HKDF DEK and service AAD), `manifest_mac` (`HMAC-SHA256`), seamless v1 Fernet backward compatibility, and all-or-nothing `migrate_v1_service` / `migrate_all_v1`. |
| `WO-05.2` | `wo2-provider-protocol-and-policy-store` | UnlockProvider Protocol, Policy-Pinned Manifest & Zeroable Authenticated Store | `standard` | `key_manager/providers/{__init__.py,base.py}`, `key_manager/manifest.py`, `key_manager/store.py`, `tests/test_providers_base.py`, `tests/test_manifest.py`, `tests/test_store.py`: `ProviderStatus`, `UnlockProvider` protocol, `ProviderError`/`UserCancelledError`, user-presence-enforcing `ProviderRegistry` with PR-06/07 conditional discovery, zeroable `VaultSessionStore` (`unseal`/`seal`/TTL), `ServiceConfig` v2 policy fields (`allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`) + frozen `PinnedPolicy` + deterministic `Manifest.canonical_bytes()` & `resolve_ssh_service()`, zeroable `bytearray` `CredentialEntry` with `unload_sleep_sensitive()`, and bearer-token authenticated IPC (`ipc.token`) + `127.0.0.1` loopback TCP fallback (`ipc.json`). |
| `WO-05.3` | `wo3-private-ssh-agent-and-isolation` | Isolated Private SSH Agent Lifecycle & In-Memory Vault Key Loading | `standard` | `key_manager/ssh.py`, `tests/test_ssh.py`: `PrivateSshAgent` (`~/.key-manager/ssh-agent.sock`, `0o600`, lazy `ensure_started()` + `stop()`, POSIX 104-byte `AF_UNIX` short-path fallback, Windows named-pipe isolation), `add_ssh_key_from_memory` (`ssh-add -t <ttl> -` via `stdin` pipe without temporary key files), cross-platform `SSH_ASKPASS` (`askpass.sh` / `askpass.bat`), and per-service public-key tracking (`ssh-add -d -`) isolated from the user's global `SSH_AUTH_SOCK`. |
| `WO-05.4` | `wo4-server-v2-tools-and-enforcement` | MCP Server v2 Policy/MAC Enforcement, Command Allowlisting & App Tools | `architect` | `key_manager/server.py`, `key_manager/cli.py`, `pyproject.toml`, `.gitignore`, `tests/test_server.py`: Enforce `PinnedPolicy` + `manifest_mac` across `authenticated_request`, `run_with_credential`, and `ssh_command` (`policy_mismatch` auto-lock); enforce `allowed_commands` (`shlex.split`, `shell=False`) and `confirm_each_use` tap checks; bind `ssh_command` to registered unlocked manifest SSH services and `PrivateSshAgent` (`SSH_AUTH_SOCK` + `-o IdentityAgent`); expose additive v2 `ServiceSummary` fields + `VaultSecuritySummary`; upgrade `km_app_unlock`/`km_app_add_service`/`km_app_import_secret` (`auth_method="auto"`, `slot_id=None`); add capability-gated `km_app_vault_init`, `km_app_vault_migrate`, `km_app_vault_session`, `km_app_slot_enroll`, `km_app_slot_revoke`, `km_app_change_master_password`, and `handle_system_sleep()`; bump `cryptography>=44.0`. |

### Execution Order & Interface Handoffs
1. **`WO-05.1` (`wo1-platform-sec-and-envelope-vault`)** establishes `platform_sec.py` (`zero_bytes`, `disable_core_dumps`, `secure_mkdir`, `secure_chmod_file`, `atomic_write_bytes`), `slots.py` (`VaultMetadata`, `KeySlot`, `TAP_SLOT_TYPES`, `SESSION_MODES`, `derive_ram_session_share`), and `Vault` v2 envelope cryptography (`init_v2`, `unlock_vmk_with_password`, `unlock_vmk_with_split_slot`, `store_with_vmk`, `load_with_vmk`, `compute_manifest_mac`/`sign_manifest_bytes`/`verify_manifest_bytes`, `migrate_all_v1`) while keeping 100% of existing v1 tests green.
2. **`WO-05.2` (`wo2-provider-protocol-and-policy-store`)** builds directly on `platform_sec.py` and `slots.py` to define `UnlockProvider`, `ProviderRegistry`, and `VaultSessionStore`, extends `Manifest`/`ServiceConfig` with `PinnedPolicy`, `canonical_bytes()`, and `resolve_ssh_service()`, and upgrades `CredentialStore` and `SocketServer`/`SocketClient` with zeroable `bytearray` buffers, `unload_sleep_sensitive()`, bearer-token IPC auth, and `127.0.0.1` loopback TCP fallback.
3. **`WO-05.3` (`wo3-private-ssh-agent-and-isolation`)** builds `PrivateSshAgent` and `add_ssh_key_from_memory` in `key_manager/ssh.py` using `platform_sec.py`, preserving legacy `remove_ssh_key`/`add_ssh_key_with_askpass` signatures so `cli.py` and `server.py` remain green prior to `WO-05.4`.
4. **`WO-05.4` (`wo4-server-v2-tools-and-enforcement`)** integrates `Vault` v2, `ProviderRegistry`, `VaultSessionStore`, `PinnedPolicy`/`manifest_mac`, `PrivateSshAgent`, `handle_system_sleep()`, `VaultSecuritySummary`, and all 12 capability-gated `km_app_*` tools into `key_manager/server.py`, updates `pyproject.toml`/`.gitignore`, and expands `tests/test_server.py` across every v2 and security-audit invariant.

## 4. Outcome & Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-07 | `pa` | Authored `PR-05` Implementation Plan & Work Orders (`WO-05.1`..`WO-05.4`) | Decomposed `PR-05` Charter into 4 sequential single-writer Work Orders (`WO-05.1` envelope crypto & slots, `WO-05.2` provider protocol & policy/IPC store, `WO-05.3` private SSH agent isolation, `WO-05.4` MCP server v2 enforcement & app tools). Left `PROJECT.md` `status: PLANNED` and all `WORKORDER.md` `status: PENDING` awaiting human review & plan sign-off. |

<!-- pa:graduation-summary start -->
### Graduation Summary (`PR-05` / `pr-05-vault-v2-core-and-hardening` — `GRADUATED`)

- **Completed Date:** 2026-12-07
- **Graduation Mode:** `builtin`
- **Latest Audit:** Round 1 — `APPROVED` (`52d63921d9da`)

| WO-ID | Status | Attempts | Commit SHA |
|---|---|---|---|
| WO-05.1 | COMPLETED | 3 | `cae7d9c84248` |
| WO-05.2 | COMPLETED | 3 | `a33553860d9c` |
| WO-05.3 | COMPLETED | 2 | `a093e9ccc1fa` |
| WO-05.4 | COMPLETED | 1 | `c882ea4e47c1` |
<!-- pa:graduation-summary end -->
