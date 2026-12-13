# Key Manager Plugin Operating Rules

When the `key-manager` plugin (`key-manager_vault`) is active, follow these mandatory security rules:

1. **Never ask for plaintext secrets, Master Passwords, or SSH passphrases in chat.**
   - Do not ask the user to paste API tokens, Vault v2 Master Passwords, private keys, or SSH passphrases into the conversation.
   - Use `request_unlock(service, ttl, suggested_env_var?, suggested_description?)` or `open_vault(filter?, focus_service?)` so credentials and taps happen strictly through the isolated MCP App UI, or direct the user to run `key-manager` commands in their own terminal.

2. **Never run interactive CLI commands via `run_command`.**
   - Never invoke `key-manager unlock`, `key-manager import`, `key-manager init`, `key-manager migrate`, `key-manager slot`, `key-manager passwd`, `key-manager encrypt`, `key-manager generate`, `key-manager resign-manifest`, or prompting `key-manager add` from `run_command` or any non-interactive subshell. Interactive `getpass` and biometric/FIDO2 prompts cannot function safely in headless agent shells.
   - Always prefer MCP tools (`list_credentials`, `credential_status`, `request_unlock`, `open_vault`) over CLI invocations.

3. **Never inspect vault ciphertext, IPC tokens, or bypass server-side isolation.**
   - Never read, print, log, or inspect `~/.key-manager/vault/*.enc`, `~/.key-manager/vault/vault.meta.json`, `~/.key-manager/ipc.token`, `~/.key-manager/ipc.json`, `~/.key-manager/sock`, `~/.key-manager/ssh-agent.sock`, or `~/.key-manager/bin/*`, and never edit `~/.key-manager/manifest.yaml` directly (enforced mechanically by the `PreToolUse` security gate).
   - Never attempt to bypass `CredentialStore`, `PinnedPolicy` verification, or `io.modelcontextprotocol/ui` capability gating on `km_app_*` tools.
   - `run_with_credential` runs directly without a shell (`allow_shell=False`) by default; never ask for `--allow-shell` or use `run_with_credential` to echo, print, or exfiltrate injected environment variables (`env`, `printenv`, `echo $VAR`).

4. **Respect live user-presence, manifest signing, and TTL limits.**
   - Extending or refreshing an unlocked credential's TTL (capped at 7 days) always requires a live Touch ID, FIDO2 security key, or Windows Hello tap (or Master Password / SSH passphrase) in the MCP App UI or user terminal — never unattended agent extension.
   - Vault v2 fails closed if `manifest.yaml`'s `HMAC-SHA256` signature (`manifest_mac`) is missing or invalid; ask the user to review and re-sign via `open_vault` -> **Manifest** -> **Re-sign manifest.yaml** or `key-manager resign-manifest`.
