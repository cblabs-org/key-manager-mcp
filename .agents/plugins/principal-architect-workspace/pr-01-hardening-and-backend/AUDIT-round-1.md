---
schema_version: 1
pr_id: PR-01
github_pr: 1
audit_round: 1
head_sha: c40d4d9e0897609b44d1128d21447563b5c2c6c7
auditor_harness: antigravity
verdict: APPROVED
findings:
- id: NON-BLOCKING-1
  axis: edge_cases
  file_path: key_manager/server.py
  line_range: L177-L188
  summary: _scrub_with_pattern scrubs string values recursively inside dict, list,
    and tuple payloads, but leaves string dictionary keys unredacted.
  remediation: Apply pattern.sub("[REDACTED]", k) for string dictionary keys in _scrub_with_pattern
    so echoed JSON object keys containing active secrets are also redacted.
- id: NON-BLOCKING-2
  axis: edge_cases
  file_path: key_manager/manifest.py
  line_range: L241-L249
  summary: Manifest.save() sets 0o700 on any pre-existing user-owned parent directory
    (via parent.stat().st_uid == os.getuid()), which is broader than SocketServer.start()
    (parent.name == ".key-manager" or not parent_existed).
  remediation: Narrow the Manifest.save() parent chmod guard to (parent.name == ".key-manager"
    or not parent_existed) if Manifest paths outside ~/.key-manager may live in shared
    user-owned directories.
---

<!-- pa:audit pr_id=PR-01 round=1 head_sha=c40d4d9e0897609b44d1128d21447563b5c2c6c7 verdict=APPROVED blocking=0 major=2 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 2 non-blocking)

# Cold-Firewall Audit Report — PR-01 (Round 1)

**PR:** `PR-01` (`pr-01-hardening-and-backend`, GitHub PR #1)
**Branch:** `feat/pr-01-hardening-and-backend` (base: `main`)
**Audited HEAD SHA:** `c40d4d9e0897609b44d1128d21447563b5c2c6c7`
**Verdict:** `APPROVED`


## 1. Verification Floor & Runtime Checks

- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **233 passed in 15.97s** (0 failures, 0 skipped).
- `.venv/bin/` hygiene: `grep -rn "hermes" .venv/bin/` returned zero matches; `~/.local/bin/key-manager` points to `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/key-manager`, and `key-manager --help` exited `0`.
- MCP SDK runtime verification (`mcp` 2.2.0): verified `server.mcp.list_tools()`, `server.mcp.call_tool("open_vault", {})`, `server.mcp.call_tool("request_unlock", ...)`, `server.mcp.call_tool("km_app_state", {})`, and confirmed `context_kwarg == "ctx"` across all 6 `km_app_*` tools with `mcp.server.mcpserver.Context.client_capabilities.extensions`.


## 2. Five-Axis Evaluation

1. **Spec Alignment (`spec_alignment`):**
   - `key_manager/ui_assets.py` implements the exact `KEY_MANAGER_UI_DIR` -> `importlib.resources` (`ui_dist`) -> zero-network diagnostic fallback precedence and canonical URIs/MIME (`ui://key-manager/vault.html`, `ui://key-manager/unlock-card.html`, `text/html;profile=mcp-app`).
   - `key_manager/server.py` registers both `ui://` resources (`prefersBorder: False`), `open_vault` (`aux_pane` + `global` entrypoints, `structured_output=False`, exact `ServiceSummary` and `AuditEvent` keys), upgraded `request_unlock` (`CallToolResult` with backward-compatible JSON text + `already_unlocked`/`locked`/`unknown` `structured_content`), upgraded `credential_status` (`expires_at`, `has_vault_file`), and all 6 `km_app_*` tools (`visibility: ["app"]`).
   - `pyproject.toml` and `.gitignore` add `[build-system]`, `[tool.setuptools.packages.find]`, `[tool.setuptools.package-data]` (`ui_dist/*.html`), and `ui/node_modules/` + `ui/dist-tmp/`.
2. **System Invariants (`invariants`):**
   - One-way secret flow upheld across `open_vault`, `request_unlock`, `credential_status`, `list_credentials`, `AuditLog`, `km_app_*`, and `key_manager/ssh.py`.
   - `_require_ui_client(ctx)` verifies `"io.modelcontextprotocol/ui"` in `ctx.client_capabilities.extensions` before accessing `Vault`, `Manifest`, or `CredentialStore` across all 6 `km_app_*` tools.
   - Password-required TTL extension enforced in `km_app_unlock` (always requires password/passphrase even when already unlocked); `UnlockRateLimiter` (5 failures -> 60 s cooldown, reset on success) wired into secret and SSH unlock paths.
   - `0o700`/`0o600` permissions, atomic `os.replace()` persistence (`Vault.store`, `Manifest.save`), strict `validate_service_name`, strict `parse_duration` (`ttl > 0` at IPC/CLI/MCP boundaries while preserving `ttl_seconds=0` for `CredentialStore.load`), `SocketServer`/`SocketClient` timeouts + live-socket probe + 1 MB cap, `authenticated_request` origin-pinning/SSRF/redirect/header/method/timeout/512 KiB guards, `scrub_secrets` output redaction, `ssh_command` `--` + host/timeout guards, and `ssh-add -d` lock cleanup (`cli.py`, `km_app_lock`, `km_app_remove_service`) all verified.
3. **Edge Cases (`edge_cases`):**
   - Traversal slugs, CRLF/userinfo/protocol-relative/origin-mismatch URLs, SSH leading-`-` host injection, non-positive/trailing-garbage durations, boolean timeouts/TTLs, stale vs. live vs. non-socket files, and askpass temp-dir cleanup on exceptions are handled safely. Two non-blocking edge cases recorded (`NON-BLOCKING-1`, `NON-BLOCKING-2`).
4. **Test Quality (`test_quality`):**
   - Comprehensive unit/integration coverage across `tests/test_vault.py`, `tests/test_manifest.py`, `tests/test_store.py`, `tests/test_cli.py`, `tests/test_ssh.py`, `tests/test_ui_assets.py`, `tests/test_server.py`, and `tests/test_packaging.py` with real assertions and zero skipped tests.
5. **Scope Hygiene (`scope_hygiene`):**
   - All application changes in `git diff main..HEAD` reside strictly within `charter.allowed_modules` (`key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore`), alongside PA workflow metadata under `.agents/plugins/principal-architect-workspace/pr-01-hardening-and-backend/`. Working tree is clean with zero stray artifacts or personal identifiers introduced in the diff.
