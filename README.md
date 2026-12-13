<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="Key Manager — Let AI agents use your APIs, CLIs, and SSH hosts without ever exposing your secrets." width="100%" />
</p>

<p align="center">
  <a href="https://github.com/cblabs-org/key-manager-mcp/actions/workflows/ci.yml"><img src="https://github.com/cblabs-org/key-manager-mcp/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-34D399.svg" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-6366F1.svg" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Platforms-macOS%20%7C%20Linux%20%7C%20Windows-0EA5E9.svg" alt="macOS | Linux | Windows" />
</p>

**Key Manager** is a local credential vault and zero-leakage execution proxy for AI agents (**Google Antigravity**, **Claude Desktop**, **Cursor**, and any MCP client). Instead of pasting API tokens into `.env` files, `mcp_config.json`, or chat prompts, you keep secrets sealed on disk, unlock them on demand with **Touch ID**, a **FIDO2 security key** (Google Titan / YubiKey), or **Windows Hello**, and let the agent work through a host-side proxy — **so the model never sees your raw credentials.**

---

## See It in Action

### 1. Inline 1-Click Unlock Cards Right in Chat
When an agent needs a locked credential, it calls `request_unlock` to drop a compact interactive card straight into the conversation — showing the exact execution policy (`URL`, `Allowed Commands`, `Confirm each use`, `Lock on sleep`) before you tap to approve:

<p align="center">
  <img src="docs/assets/inline-unlock-cards.png" alt="Inline 1-click Touch ID unlock prompt in chat and active TTL countdown card" width="100%" />
</p>

### 2. Full Vault Console in the Side Pane
Open the **Key Manager Vault Console** (`open_vault`) at any time to register services, enroll Touch ID / FIDO2 / Windows Hello slots, monitor live TTL countdowns, inspect the sanitized **Activity Log**, or lock everything in a single click:

<p align="center">
  <img src="docs/assets/vault-console.png" alt="Key Manager Vault Console showing unlocked countdowns, 1-click unlock cards, and Vault v2 status" width="100%" />
</p>

---

## Why Key Manager?

Giving coding and ops agents real-world access usually forces an uncomfortable choice between **friction** and **credential exposure**:

| Typical Agent Setup | With Key Manager |
|---|---|
| Plaintext API keys sitting in `.env` files, shell profiles, or `mcp_config.json` where agents (or prompt injections) can read them | Secrets stay **AES-256-GCM encrypted at rest** and unlock into process memory only for a bounded TTL (`30m` to `7d`) |
| One stray `env`, `printenv`, HTTP redirect, or verbose error leaks the raw token into the LLM context window | **Host-side execution proxy** injects headers/env vars outside the LLM and scrubs raw, Base64, and URL-encoded secrets from all outputs |
| Ambient `SSH_AUTH_SOCK` leaves production SSH keys exposed to every local process all day | **Isolated private `ssh-agent`** loads keys only while unlocked, disables forwarding, and pins ephemeral public keys per host |
| Typing passwords into terminals or pasting secrets into chat | **1-click physical presence** via Touch ID, YubiKey / Google Titan, or Windows Hello inside an isolated MCP App UI (with full terminal CLI support) |

---

## How It Works

```mermaid
flowchart LR
    Agent["AI Agent (LLM)"]
    UI["1-Click Unlock UI / CLI (Touch ID · FIDO2 · Hello)"]
    Proxy["Key Manager Vault & Proxy (RAM Store + Scrubber)"]
    Targets["External APIs · CLIs · SSH Hosts"]

    Agent -->|"1. list_credentials / request_unlock"| Proxy
    UI -->|"2. Physical tap unlocks for TTL"| Proxy
    Agent -->|"3. authenticated_request / run_with_credential / ssh_command"| Proxy
    Proxy -->|"4. Injects secret on host"| Targets
    Targets -->|"Raw response"| Proxy
    Proxy -->|"5. Scrubbed output (zero raw secrets)"| Agent
```

1. **Discover without secrets:** The agent calls `list_credentials` and sees service names (`stripe-live`, `prod-bastion`), lock status, and allowed targets — never secret values.
2. **Unlock with physical presence:** If locked, the agent calls `request_unlock("stripe-live", ttl="1h")`. You tap **Touch ID**, your **YubiKey / Titan key**, or **Windows Hello** (or run `key-manager unlock` in any terminal).
3. **Execute across a strict boundary:**
   - **HTTP APIs (`authenticated_request`):** Auth headers are injected only for requests matching the service's pinned `base_url` origin and path prefix (redirects disabled).
   - **CLI tools (`run_with_credential`):** Secrets are injected into `env_var` via direct execution (`shell=False` by default) and optional `allowed_commands` binary pinning (e.g. only `gh` or `aws`).
   - **Remote servers (`ssh_command`):** Commands run through Key Manager's dedicated `ssh-agent` with `ForwardAgent=no` and `IdentitiesOnly=yes`.
4. **Auto-expire & sleep-lock:** Credentials vanish from memory automatically when their TTL expires, when you click **Lock All**, or when your laptop enters system sleep (`lock_on_sleep: true`).

### Capabilities at a Glance

- **Hardware & Biometric 2FA (`Vault v2`):** Split-key slots for **macOS Touch ID**, **FIDO2 `hmac-secret` security keys** (multiple primary + backup keys), and **Windows Hello**, backed by a universal **Argon2id Master Password** recovery slot.
- **High-Risk Per-Call Presence (`confirm_each_use`):** Require a live biometric or security-key tap on *every single* HTTP, CLI, or SSH call for production services.
- **Tamper-Evident Policy (`manifest_mac`):** `manifest.yaml` is `HMAC-SHA256` signed under your vault key so unauthorized edits to `base_url`, `env_var`, or `allowed_commands` fail closed immediately.
- **Antigravity Mechanical Guardrails:** Ships as a ready-to-install Antigravity plugin (`key-manager_vault`) with a `PreToolUse` security hook that mechanically blocks agents from reading `~/.key-manager/*` or running environment-dumping commands.

---

## Quick Start (2 Minutes)

### 1. Prerequisites

| Requirement | Platforms | Purpose |
|---|---|---|
| Python `>= 3.11`, [`uv`](https://docs.astral.sh/uv/), `git` | All | Core MCP server, Vault v2 crypto, CLI, and plugin launcher |
| Xcode Command Line Tools (`swiftc`) | macOS | Compiles native Touch ID / Keychain helper (`km-darwin-auth`) on demand (`xcode-select --install`) |
| `libsecret` keyring service + FIDO2 HID `udev` rules | Linux | OS Keychain session share storage & USB security key access |
| OpenSSH client/agent (`ssh`, `ssh-add`, `ssh-agent`) | Windows / POSIX | Isolated SSH key loading and `ssh_command` proxy |
| Node.js `>= 20` | Maintainers / UI dev | Rebuilding `ui/` TypeScript sources into `key_manager/ui_dist/` (not needed for runtime) |

### 2. Install & Connect

```bash
git clone https://github.com/cblabs-org/key-manager-mcp.git
cd key-manager-mcp
uv sync
```

#### Option A: Antigravity Plugin (Recommended)

Preview and install the `key-manager` plugin bundle, CLI symlink (`~/.local/bin/key-manager`), and optional macOS Touch ID helper:

```bash
.venv/bin/python scripts/install_plugin.py --dry-run
.venv/bin/python scripts/install_plugin.py
```

Enable **Key Manager** in Antigravity's Plugins manager (or restart Antigravity).

#### Option B: Generic MCP Client (`mcpServers` JSON)

For standalone stdio MCP clients (Claude Desktop, Cursor, etc.), point `mcpServers` at your synced virtual environment:

```json
{
  "mcpServers": {
    "key-manager": {
      "command": "/path/to/key-manager-mcp/.venv/bin/python",
      "args": ["-m", "key_manager.server"]
    }
  }
}
```

### 3. Initialize Vault v2 & Unlock Your First Credential

- **Via UI:** Ask your agent to run `open_vault` (or open **Key Manager** in Antigravity), click **Set Up Vault v2**, set a Master Password, and optionally enroll Touch ID, a FIDO2 security key, or Windows Hello.
- **Via Terminal CLI:**

```bash
key-manager init --enroll macos_touchid   # or fido2_hmac / windows_hello
key-manager add openai --type secret --env-var OPENAI_API_KEY --base-url https://api.openai.com
key-manager import openai
key-manager unlock openai 4h
```

---

## Technical Reference

### Security Architecture (Vault v2 & Split-Key 2FA)

- **Vault v2 Envelope Encryption (`~/.key-manager/vault/vault.meta.json` + `KMV2\x02` blobs):**
  - A 256-bit random **Vault Master Key (`VMK`)** is generated at initialization and reconstructed only ephemerally inside zeroable `bytearray(32)` buffers during active unlock/import operations.
  - Each service `.enc` file is encrypted with **AES-256-GCM** under a per-service DEK derived via `HKDF-SHA256(VMK, salt=vault_id, info="km:v2:dek:<service>")` with `AAD = "km:v2:secret:<vault_id>:<service>"`, preventing cross-service ciphertext swapping.
  - **Slot 1 (`Argon2id` Master Password Universal Fallback):** Always present and mechanically protected from revocation so you can always recover on headless SSH terminals or without hardware tokens. Rotating the Master Password (`key-manager passwd`) re-wraps only the `VMK` slot without re-encrypting service `.enc` files.
  - **Split-Key 2FA Tap Slots (`Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM`):** Hardware and biometric slots split wrapping key entropy across two factors:
    - **`keychain_plus_tap` (default on macOS/FIDO2):** `Share_session` is stored in the OS credential store (macOS Keychain, Windows DPAPI, or Linux Secret Service) while `Share_tap` requires a live physical gesture.
    - **`password_session_plus_tap` (workday session mode; default on Windows Hello-only setups):** `Share_session` is derived into process RAM (`VaultSessionStore`) when you unseal once with your Master Password; subsequent unlocks need only a 1-tap gesture until the session expires, is sealed, or the machine sleeps.
- **Hardware & OS User-Presence Providers:**
  - **macOS Touch ID + Keychain (`macos_touchid`):** Native Swift helper (`km-darwin-auth`, compiled with `swiftc`, signed with `codesign --options runtime`, and SHA-256 verified) using separated Keychain namespaces (`.tap` vs. `.session`).
  - **FIDO2 CTAP2 `hmac-secret` (`fido2_hmac`):** Cross-platform support for **Google Titan** and **YubiKey** security keys (multiple primary + backup keys supported with automatic `allowList` matching). Uses native `webauthn.dll` (`WindowsClient`) on non-Admin Windows and USB/NFC HID on macOS/Linux without reading `sys.stdin`.
  - **Windows Hello + DPAPI (`windows_hello`):** Native Windows user verification paired with `CryptProtectData` / DPAPI-protected session shares and SID-pinned `icacls` ACLs.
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
  - `SleepMonitor` distinguishes genuine full system sleep/wake from normal display lock / screensaver events (and runs a synchronous wake check prior to proxy execution).
  - On full system wake, only services with `lock_on_sleep: true` (and the RAM workday session share when `auto_lock_on_system_sleep` is enabled) are auto-locked; other services stay unlocked for their remaining TTL.
- **Authenticated Local IPC, SSRF Pinning, Rate Limiting, Output Redaction & Persisted Audit Log:**
  - `SocketServer` enforces a per-session `0o600` bearer token (`~/.key-manager/ipc.token`) across `load`, `unload`, `unload_all`, `status`, and `is_unlocked` over `AF_UNIX` (`~/.key-manager/sock`) or loopback `127.0.0.1` TCP (`~/.key-manager/ipc.json`). All unlock TTLs are bounded to **7 days (`604800s`)**.
  - `UnlockRateLimiter` enforces a **60-second cooldown** after **5 consecutive failed password attempts** across services (cancelled taps are not penalized).
  - `authenticated_request` pins scheme, `netloc`, and normalized path prefix to `auth.base_url`, blocks redirects and auth-header overrides, and enforces streaming **512 KiB** response limits.
  - `scrub_secrets` redacts raw UTF-8, URL-encoded, form-encoded, Base64, and URL-safe Base64 secret variants from HTTP responses, `stdout`, `stderr`, and errors.
  - `AuditLog` retains recent sanitized invocations in memory and appends them to rotated `~/.key-manager/audit.jsonl` (`0o600`, 1 MiB rotation), stripping host/query/userinfo and command arguments.

---

### MCP App Features & Tools

#### Interactive `ui://` MCP Apps (`text/html;profile=mcp-app`)

- **`open_vault(filter=None, focus_service=None)` -> `ui://key-manager/vault.html`**
  Registered with Antigravity `com.google.antigravity/ui` entrypoints (`aux_pane` and `global`, titled `"Key Manager"`). Provides the full Vault Console:
  - Vault v2 security banner with guided **Initialize Vault v2**, **Migrate Legacy v1 Secrets**, and **Re-sign Manifest** recovery flows.
  - **Security & Key Slots** dialog to inspect/enroll/revoke Touch ID, multiple FIDO2 keys, and Windows Hello slots, rotate the Master Password, switch `session_mode`, and seal/unseal workday sessions.
  - 1-click **Tap-to-Unlock** with TTL picker (`30m`, `1h`, `4h`, `8h`, Custom up to `7d`) and seamless inline Master Password fallback.
  - Search/filter pills, live per-second TTL countdown bars, **+ Add Service** wizard (with `lock_on_sleep`, `confirm_each_use`, `allowed_commands`, opt-in `allow_shell`, interpreter warnings, and vault-managed SSH key support), passwordless v2 **Import / Rotate Secret**, **Manifest Viewer + Re-sign**, and live **Activity Log** tab.
- **`request_unlock(service, ttl="4h", suggested_env_var=None, suggested_description=None)` -> `ui://key-manager/unlock-card.html`**
  Compact inline chat unlock card supporting:
  - **1-Click Tap-to-Unlock:** Primary Touch ID / FIDO2 / Windows Hello button + TTL picker, execution policy badges, and an unusually long requested-TTL warning banner when agents request extended durations.
  - `locked`, `unknown` (inline registration + execution policy disclosure + import + unlock), and `already_unlocked` (live TTL + tap/password **Extend TTL** + **Continue in chat**).
  - Always includes non-secret terminal CLI instructions in `content` for non-UI clients.

#### Model-Facing Discovery & Execution Proxy Tools

| Tool | Signature / Parameters | Purpose |
|---|---|---|
| `list_credentials` | `()` | Lists configured services, types (`secret`, `ssh`, `oauth`), lock state, remaining TTL, and non-secret metadata (`base_url`, `ssh_host`, `env_var`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`). |
| `credential_status` | `(service)` | Checks a single service's lock state, `ttl_remaining`, `expires_at`, `type`, `has_vault_file`, and `vault_format`. |
| `authenticated_request` | `(service, method, path, body=None, headers=None, timeout=60)` | Executes an HTTP request against the service's pinned `base_url` with injected auth header and scrubbed response (`timeout` `1..300`). |
| `run_with_credential` | `(service, command, timeout=30)` | Runs a command with the unlocked secret injected into `env_var`, executing directly (`shell=False`) by default or enforcing `allowed_commands` (`timeout` `1..300`). |
| `ssh_command` | `(host, command, timeout=30, service=None)` | Executes a non-interactive SSH command via `PrivateSshAgent` (`BatchMode=yes`, `ForwardAgent=no`, `IdentitiesOnly=yes`, `--` separator, `timeout` `1..300`). |

#### App-Only Capability-Gated Tools (`io.modelcontextprotocol/ui`)

All `km_app_*` tools declare `meta={"ui": {"visibility": ["app"]}}` and verify the `io.modelcontextprotocol/ui` client capability on the server:

- `km_app_state()` — Full non-secret vault state, `vault_security` summary, and recent `AuditLog` events.
- `km_app_unlock(service, password="", ttl="4h", auth_method="auto", slot_id=None)` — Tap or password unlock / TTL extension.
- `km_app_lock(service=None, all=False)` — Clear one or all credentials from memory and `PrivateSshAgent`.
- `km_app_add_service(...)` / `km_app_import_secret(...)` / `km_app_remove_service(...)` — Service registration, v2/v1 secret import, and removal (with `overwrite=False` safety check and Vault v2 signing).
- `km_app_vault_init(...)` / `km_app_vault_migrate(...)` / `km_app_vault_session(...)` — Vault v2 initialization, v1 migration, and workday session management.
- `km_app_slot_enroll(...)` / `km_app_slot_revoke(...)` / `km_app_change_master_password(...)` / `km_app_resign_manifest(...)` — Key slot enrollment/revocation, Master Password rotation, and Vault v2 manifest re-signing.

---

### Antigravity Plugin Bundle Details

```text
plugin/
├── plugin.json                  # Plugin metadata (v1.0.0), logo path, and 3 suggestedPrompts
├── mcp_config.json              # Defines mcpServers.vault -> python3 ${PLUGIN_ROOT}/scripts/launch_vault.py
├── hooks.json                   # PreToolUse security gate matching file, shell, and MCP calls
├── scripts/pre_tool_gate.py     # Stdlib PreToolUse gate blocking vault/IPC access & env dumps
├── scripts/launch_vault.py      # Stdlib-only cross-platform stdio launcher (macOS, Linux, Windows)
├── scripts/launch-vault.sh      # POSIX wrapper delegating to launch_vault.py
├── assets/logo.svg              # 128x128 dual-theme vault/key emblem
├── rules/AGENTS.md              # Plain-markdown security rules (< 8192 bytes, no frontmatter)
└── skills/key-manager/SKILL.md  # Agent workflow skill for key-manager_vault
```

Installer flags for `scripts/install_plugin.py`: `--dry-run`, `--copy`, `--force`, `--skip-agy`, `--skip-macos-helper`, `--skip-migrate`, `--plugin-dir`, `--target-dir`, `--mcp-config`, `--bin-dir`.

---

### CLI Reference (Vault v2)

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
key-manager unlock <service> [ttl] [--password | --slot <slot_id>]   # default ttl: 4h (max: 7d)
key-manager lock [<service> | --all]
key-manager encrypt <service>             # add passphrase to an unprotected SSH key
key-manager generate <service> [options]  # generate ed25519 or rsa SSH key pair + register
key-manager remove <service>
key-manager resign-manifest               # inspect and re-sign manifest.yaml with Master Password
```

Common `add` / `generate` options:
- `add --type secret`: `--env-var <VAR>`, `--base-url <URL>`, `--auth-header <HEADER>` (default `Authorization`), `--auth-prefix <PREFIX>` (default `'Bearer '`), `--description <TEXT>`, `--ttl <TTL>`, `--lock-on-sleep`, `--confirm-each-use`, `--allow-cmd <EXECUTABLE>` (repeatable), `--allow-shell`, `--force`
- `add --type ssh`: `--link <KEY_PATH>`, `--ssh-host <HOST>`, `--description <TEXT>`, `--ttl <TTL>`, `--lock-on-sleep`, `--confirm-each-use`, `--force`
- `add --type oauth`: `--unlock-command <CMD>`, `--description <TEXT>`, `--ttl <TTL>`, `--force`
- `generate`: `--algorithm <ed25519|rsa>` (default `ed25519`), `--path <PATH>` (default `~/.ssh/<service>_ed25519`), `--ssh-host <HOST>`, `--description <TEXT>`, `--ttl <TTL>`

---

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `KEY_MANAGER_DIR` | `~/.key-manager` | Base directory containing `manifest.yaml`, `vault/`, `sock`, `ipc.token`, `ipc.json`, `audit.jsonl`, and `ssh-agent.sock`. |
| `KEY_MANAGER_UI_DIR` | unset (uses `key_manager/ui_dist/`) | Directory checked first by `load_ui_html` for `vault.html` and `unlock-card.html`. |
| `KEY_MANAGER_REPO_ROOT` | auto-detected from plugin/CLI path | Explicit repository root used by `plugin/scripts/launch_vault.py` and `launch-vault.sh` to locate `.venv`. |

---

### Troubleshooting

- **macOS Keychain password prompt for `km-darwin-auth` after upgrading:**
  Because ad-hoc-signed binaries are ACL-pinned to their CDHash in macOS's login Keychain, upgrading `km-darwin-auth` changes the binary hash and causes macOS Keychain to prompt for your Mac login password. Click **Deny** and re-enroll Touch ID once (`open_vault` -> **Security & Key Slots** -> Revoke & Enroll, or `key-manager slot remove macos-touchid && key-manager slot add macos_touchid`) so fresh `.tap` / `.session` items are created under the new signature.
- **`manifest_mac` verification failure (`Manifest Unverified`):**
  Vault v2 intentionally fails closed if `manifest.yaml` was modified outside an authorized flow or if `manifest_mac` is missing. Inspect `manifest.yaml` in **Manifest Viewer** (in `open_vault`) or terminal, then re-sign with your Master Password via **Re-sign manifest.yaml** or `key-manager resign-manifest`.
- **`run_with_credential` rejects pipes, redirects, or `;` / `&&` chaining:**
  Direct execution (`allow_shell=False`, `shell=False`) is the default so shell metacharacters are passed as literal arguments rather than interpreted by `/bin/sh`. For commands that legitimately require shell syntax, either pass explicit shell arguments safely or opt in per service via `--allow-shell` / **Allow unrestricted shell (`shell=True`)** (only available when `allowed_commands` is empty).
- **Linux FIDO2 USB security key not detected:**
  Install standard `libfido2` / Yubico `udev` rules so non-root users have HID access (`/dev/hidraw*`), then replug the key and re-run `key-manager slot add fido2_hmac`.

---

### Local UI Development & Testing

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

#### Running Tests & Validation

```bash
cd ui && npm run typecheck && npm test && npm run build
.venv/bin/python -m pytest -v
.venv/bin/python scripts/install_plugin.py --dry-run
agy plugin validate plugin --strict
```

---

## Security & License

- See [SECURITY.md](SECURITY.md) for the security model and private vulnerability reporting instructions.
- Licensed under the **Apache License, Version 2.0** — Copyright 2026 **CB Labs**. See [LICENSE](LICENSE).
