# Key Manager MCP (`key-manager-mcp`)

Vault v2 envelope-encrypted credential vault, biometric & FIDO2 hardware-key tap unlock, policy-pinned zero-leakage execution proxy, interactive MCP App UI (`open_vault`, `request_unlock`), and Antigravity plugin (`key-manager_vault`) for AI agents.

Agents discover configured services, request time-bounded unlocks through an isolated UI or terminal CLI, and execute HTTP requests, environment-injected commands, or SSH commands without ever receiving raw secrets, Master Passwords, or SSH passphrases.

---

## Security Architecture (Vault v2 & Split-Key 2FA)

- **Vault v2 Envelope Encryption (`~/.key-manager/vault/vault.meta.json` + `KMV2\x02` blobs):**
  - A 256-bit random **Vault Master Key (`VMK`)** is generated at initialization and reconstructed only ephemerally inside zeroable `bytearray(32)` buffers during active unlock/import operations.
  - Each service `.enc` file is encrypted with **AES-256-GCM** under a per-service DEK derived via `HKDF-SHA256(VMK, salt=vault_id, info="km:v2:dek:<service>")` with `AAD = "km:v2:secret:<vault_id>:<service>"`, preventing cross-service ciphertext swapping.
  - **Slot 1 (`Argon2id` Master Password Universal Fallback):** Always present and mechanically protected from revocation so you can always recover on headless SSH terminals or without hardware tokens. Rotating the Master Password (`key-manager passwd`) re-wraps only the `VMK` slot without re-encrypting service `.enc` files.
  - **Split-Key 2FA Tap Slots (`Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM`):** Hardware and biometric slots split wrapping key entropy across two factors:
    - **`keychain_plus_tap` (default):** `Share_session` is stored in the OS credential store (macOS Keychain, Windows DPAPI, or Linux Secret Service) while `Share_tap` requires a live physical gesture.
    - **`password_session_plus_tap` (workday session mode):** `Share_session` is derived into process RAM (`VaultSessionStore`) when you unseal once with your Master Password; subsequent unlocks need only a 1-tap gesture until the session expires, is sealed, or the machine sleeps.
- **Hardware & OS User-Presence Providers:**
  - **macOS Touch ID + Keychain (`macos_touchid`):** Native Swift helper (`km-darwin-auth`, compiled with `swiftc` and SHA-256 verified) using `LocalAuthentication` (`LAContext`) and Secure Enclave / Keychain access control.
  - **FIDO2 CTAP2 `hmac-secret` (`fido2_hmac`):** Cross-platform support for **Google Titan** and **YubiKey** security keys (multiple primary + backup keys supported with automatic `allowList` matching). Uses native `webauthn.dll` (`WindowsClient`) on non-Admin Windows and USB/NFC HID on macOS/Linux without reading `sys.stdin`.
  - **Windows Hello + DPAPI (`windows_hello`):** Native Windows user verification paired with `CryptProtectData` / DPAPI-protected session shares.
- **Legacy v1 Backward Compatibility & Atomic Migration:**
  - Unmigrated v1 Fernet (`salt (16B) || fernet_token`, 480,000-iteration PBKDF2-HMAC-SHA256) `.enc` files continue to work seamlessly.
  - `key-manager migrate` (and the Vault Console migration wizard) verifies all legacy passwords first and upgrades every v1 file atomically to `KMV2\x02`.
- **Isolated `PrivateSshAgent` (`~/.key-manager/ssh-agent.sock`):**
  - SSH keys unlocked through Key Manager (including vault-managed SSH keys with `ssh_managed_in_vault: true`) are loaded into a dedicated private `ssh-agent` process with `0o600` socket permissions rather than the user's ambient login `SSH_AUTH_SOCK`.
  - `ssh_command` disables agent forwarding (`ForwardAgent=no`, `ClearAllForwardings=yes`) and pins ephemeral `0o600` public keys with `IdentitiesOnly=yes`.
  - Locking a service or shutting down the server immediately removes the key and cleans up the private agent.
- **Policy Pinning, Fail-Closed Manifest MAC & Direct-Exec Default:**
  - Every unlocked `CredentialEntry` pins an immutable `PinnedPolicy` snapshot and Vault v2 `manifest_mac` (`HMAC-SHA256` over canonical `manifest.yaml`). Vault v2 fails closed whenever `manifest_mac` is missing or modified (`key-manager resign-manifest` or `km_app_resign_manifest` restores the signature after review).
  - `run_with_credential` executes directly without a shell (`allow_shell=False`, `shell=False`) by default; shell execution requires explicit opt-in (`--allow-shell` / `allow_shell=True`, only when `allowed_commands` is empty). When `allowed_commands` (`--allow-cmd`) is configured, commands resolve to real executables outside world-writable/temp directories.
  - `confirm_each_use: true` (`--confirm-each-use`) requires a live Touch ID / FIDO2 / Windows Hello tap before every proxy invocation.
- **System Sleep vs. Display Lock (`lock_on_sleep`):**
  - `SleepMonitor` distinguishes genuine full system sleep/wake from normal display lock / screensaver events.
  - On full system wake, only services with `lock_on_sleep: true` (and the RAM workday session share when `auto_lock_on_system_sleep` is enabled) are auto-locked; other services stay unlocked for their remaining TTL.
- **Authenticated Local IPC, SSRF Pinning, Rate Limiting, Output Redaction & Persisted Audit Log:**
  - `SocketServer` enforces a per-session `0o600` bearer token (`~/.key-manager/ipc.token`) across `load`, `unload`, `unload_all`, `status`, and `is_unlocked` over `AF_UNIX` (`~/.key-manager/sock`) or loopback `127.0.0.1` TCP (`~/.key-manager/ipc.json`). All unlock TTLs are bounded to **7 days (`604800s`)**.
  - `UnlockRateLimiter` enforces a **60-second cooldown** after **5 consecutive failed password attempts** (cancelled taps are not penalized).
  - `authenticated_request` pins scheme, `netloc`, and normalized path prefix to `auth.base_url`, blocks redirects and auth-header overrides, and enforces streaming **512 KiB** response limits.
  - `scrub_secrets` redacts raw UTF-8, URL-encoded, form-encoded, Base64, and URL-safe Base64 secret variants from HTTP responses, `stdout`, `stderr`, and errors.
  - `AuditLog` retains recent sanitized invocations in memory and appends them to rotated `~/.key-manager/audit.jsonl` (`0o600`, 1 MiB rotation), stripping host/query/userinfo and command arguments.

---

## MCP App Features & Tools

### Interactive `ui://` MCP Apps (`text/html;profile=mcp-app`)

- **`open_vault(filter=None, focus_service=None)` -> `ui://key-manager/vault.html`**
  Registered with Antigravity `com.google.antigravity/ui` entrypoints (`aux_pane` and `global`, titled `"Key Manager"`). Provides the full Vault Console v2:
  - Vault v2 security banner with guided **Initialize Vault v2** and **Migrate Legacy v1 Secrets** wizards (shared password + per-service override + immediate Touch ID / FIDO2 enrollment).
  - **Security & Key Slots** dialog to inspect/enroll/revoke Touch ID, multiple FIDO2 keys, and Windows Hello slots, rotate the Master Password, switch `session_mode`, and seal/unseal workday sessions.
  - 1-click **Tap-to-Unlock** with TTL picker (`30m`, `1h`, `4h`, `8h`, Custom) and seamless inline Master Password fallback.
  - Search/filter pills, live per-second TTL countdown bars, **+ Add Service** wizard (with `lock_on_sleep`, `confirm_each_use`, `allowed_commands`, and vault-managed SSH key support), passwordless v2 **Import / Rotate Secret**, and live **Audit Log** tab.
- **`request_unlock(service, ttl="4h", suggested_env_var=None, suggested_description=None)` -> `ui://key-manager/unlock-card.html`**
  Compact inline chat unlock card supporting:
  - **1-Click Tap-to-Unlock:** Primary Touch ID / FIDO2 / Windows Hello button + TTL picker (plus slot selector when 2+ tap slots are enrolled) with a **Use Master Password** fallback toggle that preserves the chosen TTL.
  - `locked`, `unknown` (inline registration + import + unlock), and `already_unlocked` (live TTL + tap/password **Extend TTL** + **Continue in chat**).
  - Always includes non-secret terminal CLI instructions in `content` for non-UI clients.

### Model-Facing Discovery & Execution Proxy Tools

| Tool | Signature / Parameters | Purpose |
|---|---|---|
| `list_credentials` | `()` | Lists configured services, types (`secret`, `ssh`, `oauth`), lock state, remaining TTL, and non-secret metadata (`base_url`, `ssh_host`, `env_var`, `allowed_commands`, `lock_on_sleep`, `confirm_each_use`). |
| `credential_status` | `(service)` | Checks a single service's lock state, `ttl_remaining`, `expires_at`, `type`, `has_vault_file`, and `vault_format`. |
| `authenticated_request` | `(service, method, path, body=None, headers=None, timeout=60)` | Executes an HTTP request against the service's pinned `base_url` with injected auth header and scrubbed response (`timeout` `1..300`). |
| `run_with_credential` | `(service, command, timeout=30)` | Runs a command with the unlocked secret injected into `env_var`, enforcing `allowed_commands` and scrubbing `stdout`/`stderr` (`timeout` `1..300`). |
| `ssh_command` | `(host, command, timeout=30)` | Executes a non-interactive SSH command via `PrivateSshAgent` (`BatchMode=yes`, `--` separator, `timeout` `1..300`). |

### App-Only Capability-Gated Tools (`io.modelcontextprotocol/ui`)

All `km_app_*` tools declare `meta={"ui": {"visibility": ["app"]}}` and verify the `io.modelcontextprotocol/ui` client capability on the server:

- `km_app_state()` — Full non-secret vault state, `vault_security` summary, and recent `AuditLog` events.
- `km_app_unlock(service, password="", ttl="4h", auth_method="auto", slot_id=None)` — Tap or password unlock / TTL extension.
- `km_app_lock(service=None, all=False)` — Clear one or all credentials from memory and `PrivateSshAgent`.
- `km_app_add_service(...)` / `km_app_import_secret(...)` / `km_app_remove_service(...)` — Service registration, v2/v1 secret import, and removal.
- `km_app_vault_init(...)` / `km_app_vault_migrate(...)` / `km_app_vault_session(...)` — Vault v2 initialization, v1 migration, and workday session management.
- `km_app_slot_enroll(...)` / `km_app_slot_revoke(...)` / `km_app_change_master_password(...)` / `km_app_resign_manifest(...)` — Key slot enrollment/revocation, Master Password rotation, and Vault v2 manifest re-signing.

---

## Antigravity Plugin Installation & Standalone Migration

The `plugin/` directory packages Key Manager as a cross-platform Antigravity plugin (`key-manager_vault`):

```text
plugin/
├── plugin.json                  # Plugin metadata (v0.2.0), logo path, and 3 suggestedPrompts
├── mcp_config.json              # Defines mcpServers.vault -> python3 ${PLUGIN_ROOT}/scripts/launch_vault.py
├── hooks.json                   # PreToolUse security gate matching file, shell, and MCP calls
├── scripts/pre_tool_gate.py     # Stdlib PreToolUse gate blocking vault/IPC access & env dumps
├── scripts/launch_vault.py      # Stdlib-only cross-platform stdio launcher (macOS, Linux, Windows)
├── scripts/launch-vault.sh      # POSIX wrapper delegating to launch_vault.py
├── assets/logo.svg              # 128x128 dual-theme vault/key emblem
├── rules/AGENTS.md              # Plain-markdown security rules (< 8192 bytes, no frontmatter)
└── skills/key-manager/SKILL.md  # Agent workflow skill for key-manager_vault
```

### Preview & Install

First ensure the Python environment is synced (`uv sync`), then preview and run the installer:

```bash
.venv/bin/python scripts/install_plugin.py --dry-run
.venv/bin/python scripts/install_plugin.py
```

### What `scripts/install_plugin.py` Does

1. **Validates `plugin/`:** Checks `plugin.json` allowlisted fields and `suggestedPrompts` (`1..3`), verifies `mcp_config.json` defines `vault` (without a colliding `key-manager` key), validates `rules/AGENTS.md` (`< 8192` bytes, UTF-8, no YAML frontmatter) and `skills/key-manager/SKILL.md`, and runs `agy plugin validate plugin --strict` when `agy` is on `PATH` (skip with `--skip-agy`).
2. **Installs Plugin Bundle:** Symlinks (or copies with `--copy`) `plugin/` into `~/.gemini/config/plugins/key-manager`. Existing non-symlink targets are never overwritten without `--force`.
3. **Installs CLI Symlink:** Detects `.venv/bin/key-manager` (POSIX) or `.venv/Scripts/key-manager.exe` (Windows) and links `~/.local/bin/key-manager` without clobbering existing regular files unless `--force` is passed.
4. **Optional macOS Touch ID Helper Pre-Build:** On macOS (`darwin`), invokes `scripts/build_macos_helper.py` when `native/macos/km-darwin-auth.swift` and `swiftc` are present (skippable via `--skip-macos-helper`; dry-run logs only and writes nothing).
5. **Migrates Standalone `mcp_config.json` Safely:** Removes any standalone `"key-manager"` entry from `~/.gemini/config/mcp_config.json` after creating a timestamped `.bak.<YYYYMMDDTHHMMSS>` backup, preserving sibling servers and permissions. Never touches `~/.key-manager/` or `~/.gemini/config/config.json`.

Useful flags: `--dry-run`, `--copy`, `--force`, `--skip-agy`, `--skip-macos-helper`, `--skip-migrate`, `--plugin-dir`, `--target-dir`, `--mcp-config`, `--bin-dir`.

---

## Installation & Direct Server Usage

```bash
uv sync
.venv/bin/python -m key_manager.server
```

---

## CLI Reference (Vault v2)

The `key-manager` CLI communicates with the running MCP server over authenticated local IPC (`~/.key-manager/sock` + `~/.key-manager/ipc.token`, or loopback TCP on Windows) and reads secrets/passwords interactively via `getpass`:

```bash
# Vault v2 setup, migration, key slots & Master Password
key-manager init [--session-mode keychain_plus_tap|password_session_plus_tap] \
                 [--enroll macos_touchid|fido2_hmac|windows_hello] [--slot-label "<label>"]
key-manager migrate [--enroll macos_touchid|fido2_hmac|windows_hello] [--slot-label "<label>"]
key-manager slot list
key-manager slot add <macos_touchid|fido2_hmac|windows_hello> [--label "<label>"]
key-manager slot remove <slot_id>
key-manager passwd

# Daily service workflows
key-manager status
key-manager add <service> --type <secret|ssh|oauth> [options]
key-manager import <service> [--password | --slot <slot_id>]
key-manager unlock <service> [ttl] [--password | --slot <slot_id>]   # default ttl: 4h
key-manager lock [<service> | --all]
key-manager encrypt <service>             # add passphrase to an unprotected SSH key
key-manager generate <service> [options]  # generate ed25519 or rsa SSH key pair + register
key-manager remove <service>
key-manager resign-manifest               # inspect and re-sign manifest.yaml with Master Password
```

Common `add` / `generate` options:
- `add --type secret`: `--env-var <VAR>`, `--base-url <URL>`, `--auth-header <HEADER>` (default `Authorization`), `--auth-prefix <PREFIX>` (default `'Bearer '`), `--description <TEXT>`, `--ttl <TTL>`, `--lock-on-sleep`, `--confirm-each-use`, `--allow-cmd <EXECUTABLE>` (repeatable), `--allow-shell`, `--force`
- `add --type ssh`: `--link <KEY_PATH>`, `--ssh-host <HOST>`, `--description <TEXT>`, `--ttl <TTL>`, `--lock-on-sleep`, `--confirm-each-use`
- `add --type oauth`: `--unlock-command <CMD>`, `--description <TEXT>`, `--ttl <TTL>`
- `generate`: `--algorithm <ed25519|rsa>` (default `ed25519`), `--path <PATH>` (default `~/.ssh/<service>_ed25519`), `--ssh-host <HOST>`, `--description <TEXT>`, `--ttl <TTL>`

---

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `KEY_MANAGER_DIR` | `~/.key-manager` | Base directory containing `manifest.yaml`, `vault/`, `sock`, `ipc.token`, `ipc.json`, and `ssh-agent.sock`. |
| `KEY_MANAGER_UI_DIR` | unset (uses `key_manager/ui_dist/`) | Directory checked first by `load_ui_html` for `vault.html` and `unlock-card.html`. |
| `KEY_MANAGER_REPO_ROOT` | auto-detected from plugin/CLI path | Explicit repository root used by `plugin/scripts/launch_vault.py` and `launch-vault.sh` to locate `.venv`. |

---

## Local UI Development & Testing

Frontend sources live in `ui/` (TypeScript + `@modelcontextprotocol/ext-apps` + Vite + `vite-plugin-singlefile`) and compile into self-contained zero-network single-file HTML bundles under `key_manager/ui_dist/`:

```bash
cd ui
npm install
npm run build
```

For fast UI iteration without restarting the MCP server, point `KEY_MANAGER_UI_DIR` at your output directory (`key_manager/ui_dist`):

```bash
export KEY_MANAGER_UI_DIR=/path/to/key-manager-mcp/key_manager/ui_dist
```

### Running Tests & Validation

```bash
cd ui && npm run typecheck && npm test
.venv/bin/python -m pytest -v
agy plugin validate plugin --strict
```
