---
name: key-manager
description: >-
  Manage and use encrypted credentials safely through the Key Manager MCP server
  (`key-manager_vault`). Use when an agent needs API tokens, environment secrets,
  or SSH access, needs to check lock status, or needs the user to unlock,
  register, or import credentials without ever exposing plaintext secrets.
---

# Key Manager Workflow (`key-manager_vault`)

Key Manager stores credentials in `~/.key-manager/vault/` using **Vault v2 Envelope Encryption** (`AES-256-GCM` per-service DEKs derived via `HKDF-SHA256` from a 256-bit random Vault Master Key `VMK`, wrapped under an `Argon2id` Master Password slot plus optional **Split-Key 2FA** hardware/biometric tap slots: `Share_session XOR Share_tap`). Plaintext secrets, Master Passwords, and SSH passphrases never enter the model context or conversation transcript.

## 1. Discover Services & Status

Always check what is configured and unlocked before requesting an unlock or running credentialed actions:

- `list_credentials()` — Lists all configured services from `~/.key-manager/manifest.yaml`, their credential type (`secret`, `ssh`, `oauth`), lock state (`locked` or `unlocked`), remaining TTL, and non-secret policy metadata (`env_var`, `base_url`, `ssh_host`, `allowed_commands`, `lock_on_sleep`, `confirm_each_use`, `description`).
- `credential_status(service)` — Checks a single service's status, `ttl_remaining`, `expires_at`, `type`, `has_vault_file`, and `vault_format` (`v2`, `v1`, or `none`).

## 2. Interactive Unlock & Vault Management (MCP App UI v2)

When a required service is `locked` or unregistered (`unknown`), prompt the user through an interactive MCP App tool rather than asking in chat:

- **`request_unlock(service, ttl="4h", suggested_env_var?, suggested_description?)`**
  - Renders the inline unlock/registration card (`ui://key-manager/unlock-card.html`) in MCP Apps UI clients and returns a non-secret CLI fallback for text-only clients.
  - On Vault v2 with an enrolled, available tap slot (**macOS Touch ID**, **FIDO2 Security Key** such as Google Titan / YubiKey `hmac-secret`, or **Windows Hello**), presents a 1-click **Tap-to-Unlock** primary CTA with a TTL picker (`30m`, `1h`, `4h`, `8h`, Custom) and an inline **Use Master Password** fallback toggle.
  - Supports unlocking `secret` and `ssh` credentials, importing missing secrets under `VMK` (without inventing per-service passwords), displaying external OAuth commands, and registering + unlocking an `unknown` service inline.
  - Wait for the user to confirm completion (e.g., via **Continue in chat**) or re-check `credential_status(service)` before retrying execution.
- **`open_vault(filter?, focus_service?)`**
  - Opens the full **Key Manager Vault Console** (`ui://key-manager/vault.html`), also available from the Antigravity `aux_pane` (`+` menu) and `global` sidebar entrypoints under **"Key Manager"**.
  - Provides Vault v2 **Setup & Legacy v1 Migration** wizards, **Security & Key Slots** management (enrolling/revoking Touch ID, multiple FIDO2 keys, or Windows Hello, rotating the Master Password, toggling `keychain_plus_tap` vs. `password_session_plus_tap`, sealing/unsealing workday sessions), 1-click Tap-to-Unlock service cards, policy configuration (`lock_on_sleep`, `confirm_each_use`, `allowed_commands`), and the live sanitized `AuditLog` view.

## 3. Execute Safely Without Secret Leakage

Once the service is `unlocked`, run operations through the server-side proxy tools using the service name only:

- **`authenticated_request(service, method, path, body?, headers?, timeout=60)`**
  - Injects the credential into the configured auth header against the service's pinned `base_url` (with normalized path prefix containment and streaming 512 KiB response cap) and scrubs active secret variants from returned headers/body.
- **`run_with_credential(service, command, timeout=30)`**
  - Injects the unlocked secret into the service's configured `env_var` for a single subprocess, executes directly (`shell=False`) by default unless `allow_shell=True` was explicitly opted into (or enforces `allowed_commands` resolved-executable allowlisting and blocks untrusted writable directories), and scrubs `stdout`/`stderr`.
- **`ssh_command(host, command, timeout=30)`**
  - Executes a non-interactive SSH command (`ssh -o BatchMode=yes -o ForwardAgent=no -o ClearAllForwardings=yes`, plus ephemeral `0o600` `-o IdentitiesOnly=yes` key pinning) backed by Key Manager's isolated `PrivateSshAgent` (`~/.key-manager/ssh-agent.sock`) so unlocked SSH keys are not exposed to unrelated host processes.

## 4. Security Policies, Sleep Behavior & Capability Boundaries

- **Policy & Manifest Pinning:** Every unlocked entry pins an immutable `PinnedPolicy` snapshot and Vault v2 `manifest_mac` (`HMAC-SHA256`). Vault v2 fails closed whenever `manifest_mac` is missing or mismatched; users can inspect and re-sign via `open_vault` (**Re-sign manifest.yaml**) or `key-manager resign-manifest`.
- **PreToolUse Security Gate (`hooks.json`):** Blocks agent file/shell access to `~/.key-manager/vault/*`, `ipc.token`, `ipc.json`, `sock`, `ssh-agent.sock`, `bin/*`, direct `manifest.yaml` writes, interactive `key-manager` CLI invocations, and `run_with_credential` environment-dumping attempts.
- **System Sleep vs. Display Lock (`lock_on_sleep`):** Services marked `lock_on_sleep: true` (and the RAM workday session share in `password_session_plus_tap` mode when `auto_lock_on_system_sleep` is enabled) automatically lock after full system sleep/wake, while normal display locks keep active TTLs running.
- **Per-Invocation Presence (`confirm_each_use`):** Services with `confirm_each_use: true` require a live Touch ID / FIDO2 / Windows Hello tap before every proxy call.
- **Live User-Presence / Master Password TTL Extension:** Unlock TTLs are capped at **7 days (`604800s`)**. Extending or refreshing an unlocked credential's TTL always requires a live biometric/FIDO2 tap or Master Password in the MCP App UI or terminal CLI — never unattended agent extension.
- **App-Only `km_app_*` Tools:** All `km_app_*` tools (`km_app_state`, `km_app_unlock`, `km_app_lock`, `km_app_add_service`, `km_app_import_secret`, `km_app_remove_service`, `km_app_vault_init`, `km_app_vault_migrate`, `km_app_vault_session`, `km_app_slot_enroll`, `km_app_slot_revoke`, `km_app_change_master_password`, `km_app_resign_manifest`) declare `visibility: ["app"]` and enforce the `io.modelcontextprotocol/ui` capability; never call them directly.

## 5. CLI Fallback (Non-UI / `agy` CLI Clients)

When the client does not support MCP Apps UI, instruct the user to run `key-manager` in their own interactive terminal (never run interactive commands via `run_command`):

- `key-manager init [--session-mode keychain_plus_tap|password_session_plus_tap] [--enroll macos_touchid|fido2_hmac|windows_hello] [--slot-label "<label>"]` — Initialize Vault v2 and optionally enroll a tap slot.
- `key-manager migrate [--enroll macos_touchid|fido2_hmac|windows_hello] [--slot-label "<label>"]` — Atomically migrate legacy v1 `.enc` files into Vault v2.
- `key-manager slot list` / `key-manager slot add <macos_touchid|fido2_hmac|windows_hello> [--label "<label>"]` / `key-manager slot remove <slot_id>` — Inspect, enroll, or revoke unlock key slots (the last Master Password slot cannot be removed).
- `key-manager passwd` — Rotate the Vault v2 Master Password without re-encrypting service `.enc` files.
- `key-manager status` — Show Vault v2 posture, MCP server state, and all services.
- `key-manager unlock <service> [ttl] [--password | --slot <slot_id>]` — 1-tap biometric/FIDO2 unlock over authenticated local IPC (max TTL `7d`) with automatic `getpass` Master Password fallback on headless SSH terminals.
- `key-manager lock <service>` / `key-manager lock --all` — Clear in-memory credentials and unload isolated SSH keys.
- `key-manager add <service> --type <secret|ssh|oauth> [--lock-on-sleep] [--confirm-each-use] [--allow-cmd <exe>] [--allow-shell] [--force] ...` — Register a service in `manifest.yaml` (signed under Vault v2).
- `key-manager import <service> [--password | --slot <slot_id>]` — Encrypt and store a secret under Vault v2 `VMK` (or legacy v1 password).
- `key-manager generate <service>` / `key-manager encrypt <ssh-service>` / `key-manager remove <service>` / `key-manager resign-manifest` — Manage SSH keys, service definitions, and Vault v2 manifest signatures.
