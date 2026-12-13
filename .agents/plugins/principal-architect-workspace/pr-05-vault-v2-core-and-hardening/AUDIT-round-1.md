---
schema_version: 1
pr_id: PR-05
github_pr: 5
audit_round: 1
head_sha: 52d63921d9dadc2204a849d15da3209a2abf0029
auditor_harness: antigravity
verdict: APPROVED
findings: []
---

<!-- pa:audit pr_id=PR-05 round=1 head_sha=52d63921d9dadc2204a849d15da3209a2abf0029 verdict=APPROVED blocking=0 major=0 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-05 (Round 1)

**PR:** `PR-05` (`pr-05-vault-v2-core-and-hardening`, GitHub PR #5)
**Branch:** `feat/pr-05-vault-v2-core-and-hardening` (base: `feat/pr-04-fix-mcp-app-structured-output`)
**Audited HEAD SHA:** `52d63921d9dadc2204a849d15da3209a2abf0029`
**Verdict:** `APPROVED`


## 1. Verification Floor & Runtime Checks

- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **434 passed in 24.42s** (`0` failures, `0` skipped; up from `294` tests in `PR-04`).
- Product working tree hygiene: running the full `pytest` verification floor created zero untracked or modified product files.


## 2. Five-Axis Evaluation

1. **Spec Alignment (`spec_alignment`):**
   - `key_manager/slots.py` and `key_manager/vault.py`: implement two-tier Vault v2 envelope encryption (`vault.meta.json` `schema_version: 2`, UUID4 `vault_id`, `session_mode`, `auto_lock_on_system_sleep`, `vmk_check`, `manifest_mac`, `slots`), `Argon2id` Slot 1 (`memory_kib=65536`, `iterations=3`, `lanes=4`) + `AES-256-GCM` (`aad = f"km:v2:slot:{vault_id}:{slot_id}"`), split-key (`Share_session XOR Share_tap` -> `HKDF-SHA256(salt=vault_id, info=f"km:v2:slot-wrap:{slot_id}")` -> `AES-256-GCM`) wrapping, per-service `b"KMV2\x02"` + 12B nonce + `AES-256-GCM` under `HKDF-SHA256(VMK, salt=vault_id, info=f"km:v2:dek:{service}")` with `aad = f"km:v2:secret:{vault_id}:{service}"`, seamless v1 Fernet read compatibility, and all-or-nothing `migrate_all_v1`, matching `PROGRAM.md` §1–2.A and `PROJECT.md` §1 Goal 1 verbatim.
   - `key_manager/providers/base.py` and `key_manager/providers/__init__.py`: implement frozen `ProviderStatus`, `@runtime_checkable` `UnlockProvider` protocol, `ProviderError` / `ProviderUnavailableError` / `UserCancelledError`, presence-enforcing `ProviderRegistry` with conditional PR-06/PR-07 discovery, and zeroable `VaultSessionStore` (`default_ttl = 28800`), matching `PROGRAM.md` §2.B.
   - `key_manager/server.py`: exposes additive v2 `ServiceSummary` fields (`vault_format`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`) and `VaultSecuritySummary` (`vault_security`) across `km_app_state`, `open_vault`, and `request_unlock`, extends `km_app_unlock` / `km_app_add_service` / `km_app_import_secret` backward-compatibly (`auth_method="auto"`, `slot_id=None`), and adds all 6 capability-gated `structured_output=False` v2 management tools (`km_app_vault_init`, `km_app_vault_migrate`, `km_app_vault_session`, `km_app_slot_enroll`, `km_app_slot_revoke`, `km_app_change_master_password`), matching `PROGRAM.md` §2.C.
2. **System Invariants (`invariants`):**
   - **One-way secret flow & zeroable buffers (Invariants 1–2):** `VMK`, `Share_session`, `Share_tap`, HKDF keys, `CredentialEntry._secret`, `VaultSessionStore._share`, IPC `raw_buf`, and CLI `pt_buf` use mutable `bytearray` buffers wiped via `zero_bytes` on completion, unload, overwrite, expiry, and `_shutdown()`. `_startup()` applies best-effort `disable_core_dumps()`. `KeySlot.public_summary()`, `_sanitize_error`, and `scrub_secrets` ensure zero secret leakage.
   - **Time-bounded doors, Slot 1 fallback & User Presence (Invariants 3–4):** `VaultMetadata` and `Vault.revoke_slot` mechanically reject removing the last `"password"` slot; `ProviderRegistry` rejects available providers with `enforces_user_presence=False`.
   - **Policy pinning, `manifest_mac`, isolated SSH, command pinning, sleep selectivity & authenticated IPC (Invariants 5–10):** `_verify_active_policy` verifies `PinnedPolicy` and `manifest_mac` prior to `authenticated_request`, `run_with_credential`, and `ssh_command` (auto-locking and recording `policy_mismatch` on drift); `PrivateSshAgent` isolates SSH identities (`SSH_AUTH_SOCK` + `-o IdentityAgent=<sock>`, `SSH_AGENT_PID` stripped) and `ssh_command` requires an unlocked registered `ServiceType.SSH` manifest entry; `run_with_credential` enforces `allowed_commands` via `shlex.split` with `shell=False` and blocks relative path spoofing; `handle_system_sleep()` unloads only `lock_on_sleep=True` services; `SocketServer`/`SocketClient` enforce `0o600` bearer-token auth (`ipc.token`) on mutating actions with `127.0.0.1` loopback TCP fallback (`ipc.json`); all 12 `km_app_*` tools enforce `structured_output=False`, `visibility: ["app"]`, and `_require_ui_client(ctx)` before state access.
3. **Edge Cases (`edge_cases`):**
   - Explicitly guards `isinstance(..., bool)` on integer TTLs, ports, timeouts, and KDF parameters.
   - `PrivateSshAgent` handles the 104-byte macOS/BSD `AF_UNIX` path limit via a `0o700` `/tmp/km-ssh-*` fallback directory, refuses to overwrite non-socket files (`stat.S_ISSOCK`), pipes in-memory SSH keys over `stdin` (`ssh-add -t <ttl> -`) without temporary key files, and isolates Windows OpenSSH named pipes (`\\.\pipe\km-ssh-agent-<pid>-<rand>`).
   - `UserCancelledError` during presence taps returns `cancelled=True` without triggering `UnlockRateLimiter` lockouts.
   - Pre-mutation `manifest_mac` verification in `km_app_add_service` (when storing secrets) and `km_app_import_secret` prevents unauthorized prior disk edits to `manifest.yaml` from being laundered into a newly signed MAC.
4. **Test Quality (`test_quality`):**
   - Adds 140 deterministic unit and integration tests (`434` total passing) covering Argon2id/split-key slot crypto and AAD binding, cross-service `.enc` swap rejection, all-or-nothing v1->v2 migration, `ProviderRegistry` presence gating, `VaultSessionStore` zeroing, `PinnedPolicy`/`manifest_mac` tamper auto-locking, `allowed_commands` `shell=False` spoof blocking, `confirm_each_use`, live `PrivateSshAgent` in-memory key loading and selective per-service unload, authenticated `AF_UNIX`/TCP IPC, and all 12 `km_app_*` tools via `server.mcp.call_tool`.
5. **Scope Hygiene (`scope_hygiene`):**
   - Cumulative product diff (`git diff --name-only feat/pr-04-fix-mcp-app-structured-output..HEAD`) modifies only `.gitignore`, `pyproject.toml`, `key_manager/{cli.py,manifest.py,platform_sec.py,server.py,slots.py,ssh.py,store.py,vault.py}`, `key_manager/providers/{__init__.py,base.py}`, and `tests/test_{manifest,providers_base,server,slots,ssh,store,vault}.py` — all strictly inside `PR-05` `charter.allowed_modules` — alongside PA governance artifacts under `.agents/plugins/principal-architect-workspace/`.
