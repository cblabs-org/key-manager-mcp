---
schema_version: 1
programme_id: prog-vault-v2-system-auth
title: Vault v2 Envelope Encryption, System Biometric/FIDO2 2FA & Security Hardening
base_branch: feat/pr-04-fix-mcp-app-structured-output
status: COMPLETED
prs:
- id: PR-05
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
  status: GRADUATED
  github_pr: null
- id: PR-06
  slug: pr-06-macos-touchid-keychain
  title: macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider
  branch: feat/pr-06-macos-touchid-keychain
  base_branch: feat/pr-05-vault-v2-core-and-hardening
  depends_on:
  - PR-05
  allowed_modules:
  - key_manager/**
  - native/macos/**
  - scripts/**
  - tests/**
  - pyproject.toml
  - .gitignore
  required_skills:
  - mcp-app-development
  status: GRADUATED
  github_pr: null
- id: PR-07
  slug: pr-07-fido2-and-windows-hello
  title: FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock
    Providers
  branch: feat/pr-07-fido2-and-windows-hello
  base_branch: feat/pr-06-macos-touchid-keychain
  depends_on:
  - PR-06
  allowed_modules:
  - key_manager/**
  - tests/**
  - pyproject.toml
  - uv.lock
  required_skills:
  - mcp-app-development
  status: GRADUATED
  github_pr: null
- id: PR-08
  slug: pr-08-ui-and-cli-v2
  title: MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs
  branch: feat/pr-08-ui-and-cli-v2
  base_branch: feat/pr-07-fido2-and-windows-hello
  depends_on:
  - PR-07
  allowed_modules:
  - ui/**
  - key_manager/ui_dist/**
  - key_manager/cli.py
  - key_manager/server.py
  - plugin/**
  - scripts/**
  - README.md
  - tests/**
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  - plugin
  status: GRADUATED
  github_pr: null
- id: PR-09
  slug: pr-09-one-click-unlock-ux
  title: One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix)
  branch: feat/pr-09-one-click-unlock-ux
  base_branch: feat/pr-08-ui-and-cli-v2
  depends_on:
  - PR-08
  allowed_modules:
  - ui/**
  - key_manager/ui_dist/**
  - tests/test_ui_assets.py
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  status: GRADUATED
  github_pr: null
- id: PR-10
  slug: pr-10-compact-unlock-cards-and-ui-polish
  title: Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal
  branch: feat/pr-10-compact-unlock-cards-and-ui-polish
  base_branch: feat/pr-09-one-click-unlock-ux
  depends_on:
  - PR-09
  allowed_modules:
  - key_manager/server.py
  - ui/**
  - key_manager/ui_dist/**
  - tests/test_server.py
  - tests/test_ui_assets.py
  required_skills:
  - mcp-app-development
  - modern-web-guidance
  status: GRADUATED
  github_pr: null
- id: PR-11
  slug: pr-11-rename-activity-log
  title: Rename UI Audit Log Tab to Activity Log (Session-Scoped)
  branch: feat/pr-11-rename-activity-log
  base_branch: feat/pr-10-compact-unlock-cards-and-ui-polish
  depends_on:
  - PR-10
  allowed_modules:
  - ui/src/vault/main.ts
  - ui/src/vault/audit-table.ts
  - key_manager/ui_dist/vault.html
  required_skills: []
  status: GRADUATED
  github_pr: null
---

# Vault v2 Envelope Encryption, System Biometric/FIDO2 2FA & Security Hardening

## 1. Architectural Vision & System Invariants

Upgrade `key-manager-mcp` from independent per-file PBKDF2 passwords (`v1`) to a **Two-Tier Envelope Vault (`v2`)** backed by a 256-bit **Vault Master Key (VMK)**, **Multi-Slot Key Wrapping** (`Argon2id` Master Password universal fallback + **macOS Touch ID / Keychain**, **FIDO2 Hardware Security Keys** including Google Titan & YubiKey via CTAP2 `hmac-secret`, and **Windows Hello**), and **Split-Key 2FA (`Share_session XOR Share_tap`)** that preserves frictionless bounded-TTL service unlocks (e.g., 1 tap -> `4h` uninterrupted Raspberry Pi session) while closing all five architectural security audit gaps.

### System Invariants (Must Hold Across All PRs)

1. **One-way secret flow:** Plaintext secrets, SSH private keys/passphrases, Master Passwords, `VMK`, and split-key shares (`Share_session`, `Share_tap`) flow strictly inward and are **NEVER** returned in MCP tool `content`, `structuredContent`, `ui://` HTML, error strings, or audit logs.
2. **Ephemeral zeroed VMK & mutable secret buffers:**
   - The 32-byte `VMK` and `Share_tap` are reconstructed inside mutable `bytearray(32)` buffers strictly for the duration of an authorized vault operation (service unlock, secret import, manifest MAC signing, or slot enrollment/rotation) and zero-filled (`buf[:] = b"\x00" * len(buf)`) in `finally:` blocks—never retained at rest or in long-lived server memory.
   - `CredentialEntry` in `CredentialStore` holds decrypted service bytes inside a mutable `bytearray` that is explicitly zero-filled on `unload()`, `unload_all()`, TTL expiration, and `_shutdown()`.
   - Best-effort `RLIMIT_CORE = (0, 0)` is applied at server startup on POSIX to prevent core-dump secret leakage.
3. **Time-bounded per-service doors (anti-fatigue default):**
   - Unlocking a service (via 1-tap Touch ID / FIDO2 / Windows Hello or Master Password) opens **only that single service** in `CredentialStore` (or `PrivateSshAgent`) for its requested/default TTL (e.g., `4h`), requiring **zero** prompts during the active TTL window unless the service explicitly sets `confirm_each_use: true`.
   - Extending or refreshing an unlocked service's TTL always requires live re-authentication (either a presence-enforced hardware/OS tap or Master Password—never silent auto-extension).
4. **Universal Master Password fallback (`Slot 1` invariant):**
   - Every initialized v2 vault (`vault.meta.json`) MUST maintain at least one `"password"` slot (`Argon2id` -> `AES-256-GCM`). Revoking the last `"password"` slot is mechanically rejected so headless SSH, Linux/Windows fallback, and disaster recovery always work.
   - Silent keychain reads without user presence are never used as an automatic single-factor unlock; every hardware/OS slot enforces per-unlock User Presence (`enforces_user_presence: True` via Touch ID / `LAContext`, FIDO2 physical tap, or Windows Hello consent).
5. **Manifest policy pinning & integrity (`Audit Finding #1`):**
   - At unlock time, `CredentialEntry` records an immutable `PinnedPolicy` snapshot (`type`, `base_url`, `auth_header`, `auth_prefix`, `env_var`, `ssh_host`, `key_path`, `allowed_commands`, `allow_shell`, `confirm_each_use`).
   - Before every `authenticated_request`, `run_with_credential`, or `ssh_command`, the server compares the on-disk `ServiceConfig` policy snapshot against `entry.pinned_policy` (and verifies `manifest_mac` in `vault.meta.json` when present). Any policy drift immediately unloads/locks the service, logs a `policy_mismatch` audit event, and rejects execution until re-unlocked by the user.
6. **Isolated Private `ssh-agent` & manifest-bound `ssh_command` (`Audit Finding #2`):**
   - `key_manager.server` manages an isolated `PrivateSshAgent` subprocess (`~/.key-manager/ssh-agent.sock`, `0o600`, killed on `_shutdown()`; Windows OpenSSH agent fallback with explicit isolation checks on `win32`) rather than polluting or reading from the user's global `SSH_AUTH_SOCK`.
   - `ssh_command` MUST resolve `host` (or optional `service`) against a registered `ServiceType.SSH` entry in `manifest.yaml`, enforce `store.is_unlocked(svc.name)` + `pinned_policy.ssh_host`, and support both vault-encrypted SSH private keys (`vault/<service>.enc` piped via `ssh-add -t <ttl> -`) and linked SSH key files (`key_path` + vault-stored passphrase or `SSH_ASKPASS`).
7. **Command pinning for `run_with_credential` (`Audit Finding #3`):**
   - `ServiceConfig` supports optional `allowed_commands: list[str]` and `allow_shell: bool` (defaults to `False` when `allowed_commands` is non-empty, executing `shlex.split` with `shell=False` and verifying the leading executable basename/path against `allowed_commands`; defaults to `True` when `allowed_commands` is empty for backward compatibility).
8. **Authenticated AEAD with service AAD & v1 compatibility (`Audit Finding #4`):**
   - v2 secrets (`~/.key-manager/vault/<service>.enc`) use prefix `b"KMV2\x02"` + 12-byte GCM nonce + `AES-256-GCM` ciphertext under `HKDF-SHA256(VMK, salt=vault_id, info=f"km:v2:dek:{service}")` with `AAD = f"km:v2:secret:{vault_id}:{service}"`, preventing cross-service `.enc` file-swap attacks.
   - Legacy v1 Fernet `.enc` files remain readable via password unlock and can be upgraded atomically in-place via v1 -> v2 migration (`Vault.migrate_v1_service` / `km_app_vault_migrate` / `key-manager migrate`).
9. **System sleep vs. display-lock awareness & cross-platform IPC (`Audit Finding #5`):**
   - Display sleep / screen lock MUST NOT revoke active service TTLs by default so multi-hour background agent tasks (e.g., Raspberry Pi builds) continue uninterrupted. Full system suspend/sleep unloads only services opted into `lock_on_sleep: true` (and clears cached RAM `Share_session` when `auto_lock_on_system_sleep: true`).
   - IPC (`SocketServer` / `SocketClient`) authenticates mutating commands (`load`, `unload`, `unload_all`) using a local `0o600` / user-ACL bearer token (`~/.key-manager/ipc.token`) and falls back cleanly from `AF_UNIX` to authenticated `127.0.0.1` loopback TCP (`~/.key-manager/ipc.json`) on Windows builds lacking `AF_UNIX`.
10. **Preserved MCP Apps security invariants:** Runtime `io.modelcontextprotocol/ui` capability gating (`_require_ui_client`), `structured_output=False` on all `km_app_*` tools, zero-network single-file `ui://` CSP bundles, `UnlockRateLimiter` (5 failures -> 60 s cooldown), `authenticated_request` SSRF/origin-pinning/512 KiB cap, and `scrub_secrets` output redaction remain strictly enforced.

---

## 2. Cross-PR Contracts & Interfaces

### Stacked PR DAG
```text
feat/pr-04-fix-mcp-app-structured-output
 └── feat/pr-05-vault-v2-core-and-hardening (PR-05)
      └── feat/pr-06-macos-touchid-keychain (PR-06)
           └── feat/pr-07-fido2-and-windows-hello (PR-07)
                └── feat/pr-08-ui-and-cli-v2 (PR-08)
```

### A. Vault v2 Storage & Slot Schema (`~/.key-manager/vault/vault.meta.json`)

```json
{
  "schema_version": 2,
  "vault_id": "d290f1ee-6c54-4b01-90e6-d701748f0851",
  "created_at": "2026-12-07T12:00:00+00:00",
  "updated_at": "2026-12-07T12:00:00+00:00",
  "session_mode": "keychain_plus_tap",
  "auto_lock_on_system_sleep": true,
  "vmk_check": {
    "nonce_b64": "...",
    "ct_b64": "..."
  },
  "manifest_mac": "hex-hmac-sha256-or-null",
  "slots": [
    {
      "slot_id": "master-password",
      "slot_type": "password",
      "label": "Master Password",
      "created_at": "2026-12-07T12:00:00+00:00",
      "kdf": {
        "algorithm": "argon2id",
        "salt_b64": "...",
        "memory_kib": 65536,
        "iterations": 3,
        "lanes": 4
      },
      "wrapped_vmk": {
        "nonce_b64": "...",
        "ct_b64": "..."
      },
      "provider_params": {}
    },
    {
      "slot_id": "macos-touchid",
      "slot_type": "macos_touchid",
      "label": "Mac Touch ID",
      "created_at": "2026-12-07T12:05:00+00:00",
      "kdf": null,
      "wrapped_vmk": {
        "nonce_b64": "...",
        "ct_b64": "..."
      },
      "provider_params": {
        "mode": "keychain_plus_tap",
        "keychain_service": "com.antigravity.key-manager.<vault_id>",
        "helper_mode": "la_keychain | se_data_protection"
      }
    }
  ]
}
```
- For split-key slots (`macos_touchid`, `fido2_hmac`, `windows_hello`), `wrapping_key = HKDF-SHA256(ikm=bytes(a ^ b for a, b in zip(share_session, share_tap)), salt=vault_id.encode(), info=f"km:v2:slot-wrap:{slot_id}".encode(), length=32)`, and `wrapped_vmk` encrypts `VMK` under `AES-256-GCM(wrapping_key, aad=f"km:v2:slot:{vault_id}:{slot_id}")`.

### B. `UnlockProvider` Interface (`key_manager/providers/base.py`)

```python
@dataclass(frozen=True)
class ProviderStatus:
    slot_type: str               # "macos_touchid" | "fido2_hmac" | "windows_hello"
    available: bool
    label: str                   # e.g. "Touch ID", "FIDO2 Security Key", "Windows Hello"
    enforces_user_presence: bool # Must be True for all unlockable tap providers
    detail: str = ""

class UnlockProvider(Protocol):
    slot_type: str
    def probe(self) -> ProviderStatus: ...
    def enroll(self, vault_id: str, slot_id: str, label: str, reason: str) -> tuple[bytes, dict[str, Any]]: ...
    def request_tap_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any], reason: str) -> bytes: ...
    def store_session_share(self, vault_id: str, slot_id: str, share_session: bytes, provider_params: dict[str, Any]) -> None: ...
    def load_session_share(self, vault_id: str, slot_id: str, provider_params: dict[str, Any]) -> bytes: ...
    def revoke(self, vault_id: str, slot_id: str, provider_params: dict[str, Any]) -> None: ...
```
- `ProviderRegistry` in `key_manager/providers/__init__.py` discovers and registers platform providers cleanly (`MacOSTouchIDProvider` in PR-06; `Fido2HmacProvider` and `WindowsHelloProvider` in PR-07).

### C. Extended Non-Secret MCP App JSON Contracts (`PR-05`..`PR-08`)

1. **Extended `ServiceSummary` fields (additive, preserving all PR-01..04 fields):**
   - `"vault_format"`: `"v2" | "v1" | "none"`
   - `"allowed_commands"`: `list[str]` (empty list when unconstrained)
   - `"allow_shell"`: `bool`
   - `"lock_on_sleep"`: `bool`
   - `"confirm_each_use"`: `bool`
   - `"ssh_managed_in_vault"`: `bool`
2. **`VaultSecuritySummary` (`vault_security` key added to `km_app_state`, `open_vault`, and `request_unlock` `structured_content`):**
   ```json
   {
     "vault_version": "uninitialized | v1_legacy | v2",
     "vault_id": "uuid-or-null",
     "legacy_v1_services": ["old-svc"],
     "session_mode": "keychain_plus_tap | password_session_plus_tap",
     "session_unsealed": true,
     "session_expires_at": null,
     "auto_lock_on_system_sleep": true,
     "default_tap_slot_id": "macos-touchid",
     "providers": [
       {
         "slot_type": "macos_touchid",
         "available": true,
         "label": "Touch ID",
         "enforces_user_presence": true,
         "detail": "Touch ID ready"
       }
     ],
     "slots": [
       {
         "slot_id": "master-password",
         "slot_type": "password",
         "label": "Master Password",
         "created_at": "..."
       }
     ]
   }
   ```
3. **App-Only Capability-Gated Tools (`structured_output=False`, `visibility: ["app"]`, `_require_ui_client(ctx)`):**
   - `km_app_unlock(service: str, password: str = "", ttl: str = "4h", auth_method: str = "auto", slot_id: str | None = None, ctx=...)`
     - `auth_method`: `"auto" | "tap" | "password"`. When `"tap"` (or `"auto"` with empty `password` on a `v2` service with an enrolled presence slot), prompts the selected/default tap provider with `reason=f"Unlock '{service}' for {ttl}"`, unwraps `VMK` ephemerally, decrypts `<service>.enc` (or loads SSH key/passphrase into `PrivateSshAgent`), pins `ServiceConfig` policy, and loads `CredentialStore` for `ttl`.
   - `km_app_add_service(..., secret_value=None, vault_password=None, auth_method="auto", slot_id=None, allowed_commands=None, lock_on_sleep=False, confirm_each_use=False, unlock_immediately=False, ctx=...)`
   - `km_app_import_secret(service, secret_value, vault_password="", auth_method="auto", slot_id=None, unlock_immediately=False, ttl="4h", ctx=...)` (on `v2` vaults, can encrypt using an active tap slot OR `vault_password` Master Password!).
   - `km_app_vault_init(master_password: str, enroll_slot_type: str | None = None, slot_label: str = "", session_mode: str = "keychain_plus_tap", ctx=...)`
   - `km_app_vault_migrate(master_password: str, default_v1_password: str = "", per_service_passwords: dict[str, str] | None = None, enroll_slot_type: str | None = None, ctx=...)`
   - `km_app_vault_session(action: str, master_password: str = "", ttl: str = "8h", session_mode: str | None = None, ctx=...)` (`action`: `"unseal" | "seal" | "set_mode"`)
   - `km_app_slot_enroll(slot_type: str, master_password: str, label: str = "", session_mode: str | None = None, ctx=...)`
   - `km_app_slot_revoke(slot_id: str, master_password: str, ctx=...)`
   - `km_app_change_master_password(current_password: str, new_password: str, ctx=...)`

---

## 3. Programme Session Log

| Date | Role | Action | Notes |
|---|---|---|---|
| 2026-12-07 | `chief` | Authored `prog-vault-v2-system-auth` Programme Spec | Defined 4-PR stacked architecture (`PR-05` Core Envelope & Security Hardening -> `PR-06` macOS Touch ID + Keychain -> `PR-07` Google Titan/YubiKey FIDO2 `hmac-secret` & Windows Hello -> `PR-08` MCP App UI v2 & CLI v2) stacked on `feat/pr-04-fix-mcp-app-structured-output`. |
