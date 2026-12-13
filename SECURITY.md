# Security Policy

## Supported Versions

Security fixes are maintained for the current `1.0.x` release line:

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
| `< 1.0.0` | No (upgrade to `1.0.0`) |

## Security Model & Boundaries

`key-manager-mcp` is designed so AI coding agents can use credentials without ever receiving raw secrets, Master Passwords, or SSH passphrases:

- **Vault v2 Envelope Encryption:** Service files (`~/.key-manager/vault/*.enc`) use `KMV2\x02` (`AES-256-GCM`) keyed per service via `HKDF-SHA256` from a 256-bit random Vault Master Key (`VMK`) reconstructed only ephemerally inside zeroable `bytearray` buffers.
- **Presence & Split-Key Unlock:** Touch ID (`macos_touchid`), FIDO2 CTAP2 `hmac-secret` (`fido2_hmac`), and Windows Hello (`windows_hello`) split key entropy across `Share_session XOR Share_tap`, paired with a universal `Argon2id` Master Password slot.
- **Manifest Integrity (`manifest_mac`):** Vault v2 maintains an `HMAC-SHA256` integrity tag over canonical `manifest.yaml` and fails closed when the MAC is missing or modified (`key-manager resign-manifest` / `km_app_resign_manifest`).
- **Execution Isolation:**
  - `run_with_credential` executes directly with `allow_shell=False` (`shell=False`) by default (`allow_shell=True` requires explicit opt-in) and resolves `allowed_commands` away from temporary/cwd/world-writable paths.
  - `authenticated_request` pins scheme, `netloc`, and normalized `base_url` path prefix, disables redirects, blocks auth-header overrides, and enforces streaming 512 KiB response caps.
  - `ssh_command` uses a dedicated `PrivateSshAgent` (`0o600`), sets `ForwardAgent=no` and `ClearAllForwardings=yes`, and pins ephemeral `0o600` public keys with `IdentitiesOnly=yes`.
- **Antigravity Plugin Security Gate (`PreToolUse`):** `plugin/hooks.json` + `plugin/scripts/pre_tool_gate.py` blocks agent tool calls targeting `~/.key-manager/vault/*`, `ipc.token`, `ipc.json`, `sock`, `ssh-agent.sock`, `bin/*`, direct `manifest.yaml` writes, interactive `key-manager` CLI prompts, and obvious `run_with_credential` env-dumping commands.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report security issues privately via GitHub Security Advisories at:
<https://github.com/matthewmcneill/key-manager-mcp/security/advisories/new>

Include a clear description, affected components/versions, reproduction steps or proof-of-concept, and impact assessment. You can expect an initial acknowledgement within 72 hours.
