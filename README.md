# Key Manager MCP (`key-manager-mcp`)

Encrypted credential vault, zero-leakage execution proxy, interactive MCP App UI (`open_vault`, `request_unlock`), and Antigravity plugin (`key-manager_vault`) for AI agents.

Agents discover configured services, request time-bounded unlocks through an isolated UI or terminal CLI, and execute HTTP requests, environment-injected commands, or SSH commands without ever receiving raw secrets, passwords, or passphrases.

---

## Security Architecture

- **Encrypted Vault Storage (`~/.key-manager/vault/*.enc`):**
  Secrets for `secret`-type services are encrypted individually with Fernet (`AES-128-CBC + HMAC-SHA256`) using keys derived via **480,000-iteration PBKDF2-HMAC-SHA256** and a random 16-byte salt (`salt (16 bytes) || fernet_token`). Vault writes use temporary files (`0o600`) followed by atomic `os.replace`.
- **Filesystem & Socket Permissions:**
  `~/.key-manager/` and `~/.key-manager/vault/` enforce `0o700` directory permissions; `manifest.yaml`, `*.enc` vault blobs, and the IPC Unix domain socket (`~/.key-manager/sock`) enforce `0o600`. On startup, `SocketServer` refuses to overwrite non-socket paths or sockets already served by a live process.
- **Strict Service Slug Validation:**
  Every service name is validated against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` (1–64 characters) across the vault, manifest, CLI, MCP tools, and UI forms to prevent path traversal and injection.
- **One-Way Secret Flow:**
  Decrypted secrets live exclusively in process memory (`CredentialStore`) with bounded TTLs and a 30-second background reaper thread. Raw secrets, vault passwords, and SSH passphrases never appear in MCP tool responses, `ui://` HTML resources, `manifest.yaml`, error messages, or audit logs.
- **Brute-Force Rate Limiting (`UnlockRateLimiter`):**
  Per-service rate limiting enforces a **60-second cooldown** after **5 consecutive failed UI unlock attempts**.
- **In-Memory `AuditLog` Ring Buffer:**
  Retains the last **100** proxied invocations (`authenticated_request`, `run_with_credential`, `ssh_command`) in memory using sanitized targets only — HTTP targets are reduced to `<METHOD> <path>` (stripping host, userinfo, query strings, and fragments), and command targets record only the executable token (stripping leading `ENV=val` assignments and arguments).
- **SSRF / Origin-Pinning & Output Redaction (`scrub_secrets`):**
  - `authenticated_request` pins requests strictly to the service's configured `auth.base_url` scheme and `netloc`, blocks userinfo (`@`), control characters, protocol-relative URLs, and cross-origin URLs, disables redirects (`follow_redirects=False`), prevents overriding the service auth header, and caps responses at **512 KiB**.
  - Both `authenticated_request` and `run_with_credential` scrub active unlocked secret variants (raw UTF-8, URL-encoded, form-URL-encoded, standard Base64, and URL-safe Base64 for secrets >= 4 bytes) from returned bodies, `stdout`, `stderr`, and error strings via `scrub_secrets`.
- **SSH `--` Option-Injection Guard & Ephemeral `SSH_ASKPASS`:**
  - `ssh_command` validates the target host (rejecting empty hosts, leading `-`, whitespace, and control characters) and executes `ssh -o BatchMode=yes -o ConnectTimeout=<min(timeout, 10)> -- <host> <command>`, scrubbing `stdout`/`stderr`.
  - Unlocking an `ssh` service in the UI loads the private key into `ssh-agent` via an ephemeral `0o700` `SSH_ASKPASS` helper script (`KM_SSH_PASSPHRASE` env var, `SSH_ASKPASS_REQUIRE=force`, `stdin=DEVNULL`) without writing passphrases to disk; locking removes keys with `ssh-add -d`.

---

## MCP App Features & Tools

### Interactive `ui://` MCP Apps (`text/html;profile=mcp-app`)

- **`open_vault(filter=None, focus_service=None)` -> `ui://key-manager/vault.html`**
  Registered with Antigravity `com.google.antigravity/ui` entrypoints (`aux_pane` and `global`, titled `"Key Manager"`). Provides the full Vault Console:
  - Search bar and status/type filter pills (`All`, `Unlocked`, `Locked`, `Secret`, `SSH`, `OAuth`).
  - Live per-second TTL countdown bars and remaining time badges.
  - Lock, Unlock, and **Lock All** controls (with `ssh-agent` loading / `ssh-add -d` unloading for SSH keys).
  - Password-required **Extend TTL** drawer.
  - Unified **+ Add Service** wizard, **Import / Rotate Secret** dialog, and **Delete Service** confirmation.
  - **Audit Log** tab displaying the live sanitized `AuditLog` ring buffer with service and text filters.
- **`request_unlock(service, ttl="4h", suggested_env_var=None, suggested_description=None)` -> `ui://key-manager/unlock-card.html`**
  Compact inline chat unlock card supporting:
  - `locked`: password unlock (`secret`), passphrase unlock (`ssh`), missing vault-file import & unlock, or copyable external `unlock_command` (`oauth`).
  - `unknown`: inline service registration + secret import + unlock pre-filled from `suggested_env_var` and `suggested_description`.
  - `already_unlocked`: live TTL progress, password-required **Extend TTL**, and **Continue in chat**.
  - Always returns non-secret terminal CLI instructions in `content` as a fallback for non-UI MCP clients.

### Model-Facing Discovery & Execution Proxy Tools

| Tool | Signature / Parameters | Purpose |
|---|---|---|
| `list_credentials` | `()` | Lists configured services, types (`secret`, `ssh`, `oauth`), lock state, remaining TTL, and non-secret metadata (`base_url`, `ssh_host`, `env_var`, `metadata`). |
| `credential_status` | `(service)` | Checks a single service's lock state, `ttl_remaining`, `expires_at`, `type`, and `has_vault_file`. |
| `authenticated_request` | `(service, method, path, body=None, headers=None, timeout=60)` | Executes an HTTP request (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`) against the service's pinned `base_url` with injected auth header and scrubbed response (`timeout` `1..300`). |
| `run_with_credential` | `(service, command, timeout=30)` | Runs a shell command with the unlocked secret injected into the service's `env_var` and scrubs `stdout`/`stderr` (`timeout` `1..300`). |
| `ssh_command` | `(host, command, timeout=30)` | Executes a non-interactive SSH command via `ssh-agent` (`BatchMode=yes`, `--` separator, `timeout` `1..300`). |

### App-Only Capability-Gated Tools (`io.modelcontextprotocol/ui`)

All `km_app_*` tools declare `meta={"ui": {"visibility": ["app"]}}` and verify the `io.modelcontextprotocol/ui` client capability on the server; direct calls from non-UI clients are rejected:

- `km_app_state()` — Fetch full non-secret vault state and recent `AuditLog` events.
- `km_app_unlock(service, password, ttl="4h")` — Unlock a `secret` or `ssh` service or refresh its TTL with password/passphrase verification.
- `km_app_lock(service=None, all=False)` — Clear one or all credentials from memory (and run `ssh-add -d` for SSH keys).
- `km_app_add_service(...)` — Register a new service in `manifest.yaml` and optionally encrypt and unlock its secret.
- `km_app_import_secret(service, secret_value, vault_password, unlock_immediately=False, ttl="4h")` — Encrypt or rotate a secret in `vault/<service>.enc`.
- `km_app_remove_service(service, delete_vault_file=False)` — Unload, remove from `manifest.yaml`, and optionally delete `vault/<service>.enc`.

### Password-Required TTL Extension Policy

Extending or refreshing an unlocked credential's TTL **always requires re-entering the vault password or SSH passphrase** (via `km_app_unlock` in the UI or `key-manager unlock <service> [ttl]` in the terminal). There is intentionally no passwordless `extend_ttl` tool or action.

---

## Antigravity Plugin Installation & Standalone Migration

The `plugin/` directory packages Key Manager as an Antigravity plugin whose MCP server is defined as `"vault"` (namespaced by Antigravity as `key-manager_vault`):

```text
plugin/
├── plugin.json                # Plugin metadata, logo path, and 3 suggestedPrompts
├── mcp_config.json            # Defines mcpServers.vault -> ${PLUGIN_ROOT}/scripts/launch-vault.sh
├── scripts/launch-vault.sh    # Stdio launcher resolving Python / .venv cleanly
├── assets/logo.svg            # 128x128 dual-theme vault/key emblem
├── rules/AGENTS.md            # Plain-markdown security rules (< 8192 bytes, no frontmatter)
└── skills/key-manager/SKILL.md# Agent workflow skill for key-manager_vault
```

### Preview & Install

First ensure the Python environment is synced (`uv sync`), then preview and run the installer:

```bash
.venv/bin/python scripts/install_plugin.py --dry-run
.venv/bin/python scripts/install_plugin.py
```

### What `scripts/install_plugin.py` Does

1. **Validates `plugin/`:** Checks `plugin.json` allowlisted fields and `suggestedPrompts` (`1..3`), verifies `mcp_config.json` defines `vault` (without a colliding `key-manager` key), validates `rules/AGENTS.md` (`< 8192` bytes, UTF-8, no YAML frontmatter) and `skills/key-manager/SKILL.md`, and runs `agy plugin validate plugin --strict` when `agy` is on `PATH` (skip with `--skip-agy`).
2. **Installs Plugin Bundle:** Symlinks (or copies with `--copy`) `plugin/` into `~/.gemini/config/plugins/key-manager`. Existing non-symlink targets are never overwritten without `--force` (which backs them up first).
3. **Installs CLI Symlink:** Ensures `~/.local/bin/key-manager` points to `<repo>/.venv/bin/key-manager` without clobbering existing regular files unless `--force` is passed.
4. **Migrates Standalone `mcp_config.json` Safely:** Removes any standalone `"key-manager"` entry from `~/.gemini/config/mcp_config.json` so two MCP server processes never compete for `~/.key-manager/sock` (enforcing single-instance socket ownership). Before modifying `mcp_config.json`, it writes a timestamped `.bak.<YYYYMMDDTHHMMSS>` backup preserving exact original bytes and file permissions, preserves all sibling MCP servers and top-level keys, and updates via atomic replace. Your `~/.key-manager/` vault, `manifest.yaml`, and `~/.gemini/config/config.json` remain untouched.

Useful flags: `--dry-run`, `--copy`, `--force`, `--skip-agy`, `--skip-migrate`, `--plugin-dir`, `--target-dir`, `--mcp-config`, `--bin-dir`.

---

## Installation & Direct Server Usage

```bash
uv sync
```

Run the MCP server directly over stdio:

```bash
.venv/bin/python -m key_manager.server
```

---

## CLI Reference

The `key-manager` CLI communicates with the running MCP server over `~/.key-manager/sock` and reads passwords interactively via `getpass` in your terminal:

```bash
key-manager status
key-manager add <service> --type <secret|ssh|oauth> [options]
key-manager import <service>
key-manager unlock <service> [ttl]        # default ttl: 4h (e.g. 30m, 2h30m, 90s)
key-manager lock [<service> | --all]
key-manager encrypt <service>             # add passphrase to an unprotected SSH key
key-manager generate <service> [options]  # generate ed25519 or rsa SSH key pair + register
key-manager remove <service>
```

Common `add` / `generate` options:
- `add --type secret`: `--env-var <VAR>`, `--base-url <URL>`, `--auth-header <HEADER>` (default `Authorization`), `--auth-prefix <PREFIX>` (default `'Bearer '`), `--description <TEXT>`, `--ttl <TTL>`
- `add --type ssh`: `--link <KEY_PATH>`, `--ssh-host <HOST>`, `--description <TEXT>`, `--ttl <TTL>`
- `add --type oauth`: `--unlock-command <CMD>`, `--description <TEXT>`, `--ttl <TTL>`
- `generate`: `--algorithm <ed25519|rsa>` (default `ed25519`), `--path <PATH>` (default `~/.ssh/<service>_ed25519`), `--ssh-host <HOST>`, `--description <TEXT>`, `--ttl <TTL>`

---

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `KEY_MANAGER_DIR` | `~/.key-manager` | Base directory containing `manifest.yaml`, `vault/*.enc`, and `sock`. |
| `KEY_MANAGER_UI_DIR` | unset (uses `key_manager/ui_dist/`) | Directory checked first by `load_ui_html` for `vault.html` and `unlock-card.html`. |
| `KEY_MANAGER_REPO_ROOT` | auto-detected from plugin/CLI path | Explicit repository root used by `plugin/scripts/launch-vault.sh` to locate `.venv/bin/python`. |

---

## Local UI Development & Testing

Frontend sources live in `ui/` (TypeScript + `@modelcontextprotocol/ext-apps` + Vite + `vite-plugin-singlefile`) and compile into self-contained single-file HTML bundles under `key_manager/ui_dist/`:

```bash
cd ui
npm install
npm run build
```

For fast UI iteration without restarting the MCP server, rebuild and point `KEY_MANAGER_UI_DIR` at your output directory (`key_manager/ui_dist` or any custom build directory containing `vault.html` and `unlock-card.html`); `load_ui_html` reads from `KEY_MANAGER_UI_DIR` on every MCP `resources/read` request:

```bash
export KEY_MANAGER_UI_DIR=/path/to/key-manager-mcp/key_manager/ui_dist
```

### Running Tests & Validation

```bash
.venv/bin/python -m pytest -v
cd ui && npm run typecheck && npm test
agy plugin validate plugin --strict
```
