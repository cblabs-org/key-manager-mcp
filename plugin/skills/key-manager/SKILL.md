---
name: key-manager
description: >-
  Manage and use encrypted credentials safely through the Key Manager MCP server
  (`key-manager_vault`). Use when an agent needs API tokens, environment secrets,
  or SSH access, needs to check lock status, or needs the user to unlock,
  register, or import credentials without ever exposing plaintext secrets.
---

# Key Manager Workflow (`key-manager_vault`)

Key Manager keeps encrypted secrets in `~/.key-manager/vault/` and unlocks them in
memory for a bounded TTL. Plaintext secrets, passwords, and SSH passphrases never
enter the model context or conversation transcript.

## 1. Discover Services & Status

Always check what is configured and unlocked before requesting an unlock or
running credentialed actions:

- `list_credentials()` — Lists all configured services from
  `~/.key-manager/manifest.yaml`, their credential type (`secret`, `ssh`,
  `oauth`), lock state (`locked` or `unlocked`), remaining TTL, and non-secret
  metadata (`env_var`, `base_url`, `ssh_host`, `description`).
- `credential_status(service)` — Checks a single service's status,
  `ttl_remaining`, `expires_at`, `type`, and `has_vault_file`.

## 2. Interactive Unlock & Vault Management (MCP App UI)

When a required service is `locked` or unregistered (`unknown`), prompt the user
through an interactive MCP App tool rather than asking in chat:

- **`request_unlock(service, ttl="4h", suggested_env_var?, suggested_description?)`**
  - Renders the inline unlock/registration card (`ui://key-manager/unlock-card.html`)
    in MCP Apps UI clients and returns a non-secret CLI fallback for text-only
    clients.
  - Supports unlocking `secret` and `ssh` credentials, importing a missing
    encrypted secret, displaying external OAuth unlock commands, and registering
    plus unlocking an `unknown` service inline (pre-filled from
    `suggested_env_var` and `suggested_description`).
  - Wait for the user to confirm completion (e.g., via **Continue in chat**) or
    re-check `credential_status(service)` before retrying execution.
- **`open_vault(filter?, focus_service?)`**
  - Opens the full **Key Manager Vault Console** (`ui://key-manager/vault.html`),
    also available from the Antigravity `aux_pane` (`+` menu) and `global`
    sidebar entrypoints under **"Key Manager"**.
  - Lets the user search/filter services, register new services, import or
    rotate encrypted secrets, unlock/lock `secret` and `ssh` services, and
    inspect the live `AuditLog` view of recent proxy operations.

## 3. Execute Safely Without Secret Leakage

Once the service is `unlocked`, run operations through the server-side proxy
tools using the service name only:

- **`authenticated_request(service, method, path, body?, headers?, timeout=60)`**
  - Injects the credential into the configured auth header against the
    service's pinned `base_url` and scrubs any active secret values from the
    returned headers/body.
- **`run_with_credential(service, command, timeout=30)`**
  - Injects the unlocked secret into the service's configured `env_var` for a
    single subprocess and scrubs active secrets from `stdout` and `stderr`.
- **`ssh_command(host, command, timeout=30)`**
  - Executes a non-interactive SSH command (`ssh -o BatchMode=yes`) using
    `ssh-agent` after the corresponding `ssh` service has been unlocked.

## 4. Security Policies & Capability Boundaries

- **Password-Required TTL Extension:** Extending or refreshing an unlocked
  credential's TTL always requires re-entering the vault password (or SSH
  passphrase) in the MCP App UI or terminal CLI. There is no passwordless
  `extend_ttl` operation.
- **App-Only `km_app_*` Tools:** `km_app_state`, `km_app_unlock`,
  `km_app_lock`, `km_app_add_service`, `km_app_import_secret`, and
  `km_app_remove_service` declare `visibility: ["app"]` and enforce the
  `io.modelcontextprotocol/ui` extension capability on the server; non-UI
  callers are rejected. Never attempt to call `km_app_*` tools directly.

## 5. CLI Fallback (Non-UI / `agy` CLI Clients)

When the client does not support MCP Apps UI, instruct the user to run the
appropriate `key-manager` command in their own interactive terminal (never run
interactive `getpass` commands via `run_command`):

- `key-manager status` — Show all services and lock status.
- `key-manager unlock <service> [ttl]` — Unlock a service (default TTL `4h`;
  prompts interactively for password or SSH passphrase).
- `key-manager lock <service>` / `key-manager lock --all` — Immediately clear
  in-memory credentials (and unload SSH keys from `ssh-agent`).
- `key-manager add <service> --type <secret|ssh|oauth> ...` — Register a new
  service in `~/.key-manager/manifest.yaml`.
- `key-manager import <service>` — Encrypt and store a secret for a `secret`
  service (`~/.key-manager/vault/<service>.enc`).
- `key-manager generate <service>` / `key-manager encrypt <ssh-service>` /
  `key-manager remove <service>` — Manage SSH keys and service definitions.
