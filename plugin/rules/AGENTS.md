# Key Manager Plugin Operating Rules

When the `key-manager` plugin (`key-manager_vault`) is active, follow these mandatory security rules:

1. **Never ask for plaintext secrets, Master Passwords, or SSH passphrases in chat.**
   - Do not ask the user to paste API tokens, Vault v2 Master Passwords, private keys, or SSH passphrases into the conversation.
   - Use `request_unlock(service, ttl, suggested_env_var?, suggested_description?)` or `open_vault(filter?, focus_service?)` so credentials and taps happen strictly through the isolated MCP App UI, or direct the user to run `key-manager` commands in their own terminal.

2. **Never run interactive CLI commands via `run_command`.**
   - Never invoke `key-manager unlock`, `key-manager import`, `key-manager init`, `key-manager migrate`, `key-manager slot`, `key-manager passwd`, `key-manager encrypt`, `key-manager generate`, or prompting `key-manager add` from `run_command` or any non-interactive subshell. Interactive `getpass` and biometric/FIDO2 prompts cannot function safely in headless agent shells.
   - Always prefer MCP tools (`list_credentials`, `credential_status`, `request_unlock`, `open_vault`) over CLI invocations.

3. **Never inspect vault ciphertext, IPC tokens, or bypass server-side isolation.**
   - Never read, print, log, or inspect `~/.key-manager/vault/*.enc`, `~/.key-manager/vault/vault.meta.json`, `~/.key-manager/ipc.token`, `~/.key-manager/ipc.json`, `~/.key-manager/sock`, or `~/.key-manager/ssh-agent.sock`.
   - Never attempt to bypass `CredentialStore`, `PinnedPolicy` verification, or `io.modelcontextprotocol/ui` capability gating on `km_app_*` tools.
   - Never use `run_with_credential` to echo, print, or exfiltrate injected environment variables (e.g., `env`, `printenv`, or `echo $VAR`).

4. **Respect live user-presence / Master Password TTL extension.**
   - Extending or refreshing an unlocked credential's TTL always requires a live Touch ID, FIDO2 security key, or Windows Hello tap (or Master Password / SSH passphrase) in the MCP App UI or user terminal — never unattended agent extension.
   - Do not look for, suggest, or attempt unattended TTL extension; prompt via `request_unlock` / `open_vault` or tell the user to run `key-manager unlock <service> [ttl]` in their terminal.
