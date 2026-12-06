# Key Manager Plugin Operating Rules

When the `key-manager` plugin (`key-manager_vault`) is active, follow these mandatory security rules:

1. **Never ask for plaintext secrets or passwords in chat.**
   - Do not ask the user to paste API tokens, passwords, private keys, or SSH passphrases into the conversation.
   - Use `request_unlock(service, ttl, suggested_env_var?, suggested_description?)` or `open_vault(filter?, focus_service?)` so credentials enter strictly through the isolated MCP App `<input type="password">` UI, or direct the user to run `key-manager` commands in their own terminal.

2. **Never run interactive `getpass` CLI commands via `run_command`.**
   - Never invoke `key-manager unlock`, `key-manager import`, `key-manager add` (when prompting), `key-manager encrypt`, or `key-manager generate` from `run_command` or any non-interactive subshell. Interactive password prompts cannot function safely in headless agent shells.
   - Always prefer MCP tools (`list_credentials`, `credential_status`, `request_unlock`, `open_vault`) over CLI invocations.

3. **Never inspect vault ciphertext or bypass server-side isolation.**
   - Never read, print, log, or inspect `~/.key-manager/vault/*.enc` or `~/.key-manager/sock`.
   - Never attempt to bypass `CredentialStore` or `io.modelcontextprotocol/ui` capability gating on `km_app_*` tools.
   - Never use `run_with_credential` to echo, print, or exfiltrate injected environment variables (e.g., `env`, `printenv`, or `echo $VAR`).

4. **Respect password-required TTL extension.**
   - Extending or refreshing an unlocked credential's TTL always requires re-entering the vault password or SSH passphrase.
   - Do not look for, suggest, or attempt passwordless TTL extension; prompt via `request_unlock` / `open_vault` or tell the user to run `key-manager unlock <service> [ttl]` in their terminal.
