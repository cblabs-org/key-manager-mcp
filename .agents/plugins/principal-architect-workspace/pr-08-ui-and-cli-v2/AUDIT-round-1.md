---
schema_version: 1
pr_id: PR-08
github_pr: 8
audit_round: 1
head_sha: 59926fa5002ae7c552a8112540945c507d4cce51
auditor_harness: antigravity
verdict: CHANGES_REQUESTED
findings:
- id: BLOCKING-1
  axis: edge_cases
  file_path: key_manager/cli.py
  line_range: L881-L1116
  summary: 'CLI manifest mutations (`cmd_add` L881-L883, `cmd_generate` L1095-L1096,
    and `cmd_remove` L1115-L1116) write updated `manifest.yaml` via `manifest.save()`
    without clearing `meta.manifest_mac` in `vault.meta.json`. Because `cmd_init`
    (L260) and `cmd_migrate` (L338) sign `manifest.yaml` and persist `manifest_mac`,
    running `key-manager add` (e.g. for an SSH or OAuth service, or a secret service
    prior to `import`), `key-manager generate`, or `key-manager remove` on an initialized
    Vault v2 leaves a stale `manifest_mac` on disk. Every subsequent Vault v2 unlock
    (`key-manager unlock` or `km_app_unlock`) then hits `key_manager/server.py` L1871
    (`vault.verify_manifest_bytes`) and fails with `"Manifest integrity check failed
    (manifest_mac mismatch)."` until a secret is imported or `vault.meta.json` is
    edited manually.

    '
  remediation: 'Add a helper `_clear_manifest_mac_if_v2(vault)` in `key_manager/cli.py`
    (mirroring `_clear_v2_manifest_mac()` in `key_manager/server.py` L469-L478) that
    clears `meta.manifest_mac = None` and saves metadata when `vault.is_v2_initialized()`
    and `meta.manifest_mac is not None`, and call it after `manifest.save()` in `cmd_add`,
    `cmd_generate`, and `cmd_remove`. Add a regression test in `tests/test_cli.py`
    verifying that `key-manager init` followed by `key-manager add` (non-secret or
    before import) or `key-manager remove` clears `manifest_mac` so a subsequent Vault
    v2 unlock succeeds and re-signs `manifest_mac`.

    '
---

<!-- pa:audit pr_id=PR-08 round=1 head_sha=59926fa5002ae7c552a8112540945c507d4cce51 verdict=CHANGES_REQUESTED blocking=1 major=0 minor=0 -->

**Audit Verdict:** CHANGES_REQUESTED (1 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-08 (Round 1)

- **PR:** `PR-08` (`pr-08-ui-and-cli-v2`)
- **Programme:** `prog-vault-v2-system-auth`
- **Audited Commit (`HEAD`):** `59926fa5002ae7c552a8112540945c507d4cce51`
- **Base Branch:** `feat/pr-07-fido2-and-windows-hello`
- **Verdict:** `CHANGES_REQUESTED`


## Axis Summary

| Axis | Status | Notes |
|---|---|---|
| `spec_alignment` | **PASS** | All four PR-08 Charter goals (shared v2 Zod schemas & `KeyManagerAppClient`, Unlock Card v2 tap-to-unlock + TTL picker + fallback, Vault Console v2 setup/migration wizard + Security & Key Slots dialog + rebuilt bundles, and CLI v2 + cross-platform launcher + plugin rules/skill/docs) match `PROGRAM.md` and `PROJECT.md`. |
| `invariants` | **PASS** | One-way secret flow, zeroed mutable `bytearray` buffers, Slot 1 last-password-slot protection (both UI and CLI), zero-network single-file CSP bundles (no `innerHTML`, no browser storage APIs), authenticated IPC bearer token verification (`hmac.compare_digest`), `_require_ui_client` + `structured_output=False` on `km_app_unlock`, `plugin/rules/AGENTS.md` is 2289 bytes (< 8192) valid UTF-8 with no YAML frontmatter, and `agy plugin validate plugin --strict` passes. |
| `edge_cases` | **FAIL** | `BLOCKING-1`: `cmd_add`, `cmd_generate`, and `cmd_remove` in `key_manager/cli.py` mutate `manifest.yaml` without clearing `vault.meta.json`'s `manifest_mac`, bricking subsequent Vault v2 unlocks with `manifest_mac mismatch`. |
| `test_quality` | **PASS** | Full verification floor passes cleanly (Vitest 53/53 across 4 files, `tsc --noEmit` 0 errors, `npm run build` clean, pytest 649/649, `agy plugin validate plugin --strict` passed, `git status --porcelain` clean post-build). Follow-up remediation should include a CLI regression test for `BLOCKING-1`. |
| `scope_hygiene` | **PASS** | All 38 changed files fall strictly inside `charter.allowed_modules` (`ui/**`, `key_manager/ui_dist/**`, `key_manager/cli.py`, `key_manager/server.py`, `plugin/**`, `scripts/**`, `README.md`, `tests/**`) plus PA workspace artifacts. No core PR-05–PR-07 crypto modules were modified, and working tree stays clean after build/tests. |


## Verification Floor Results

- `cd ui && npm run typecheck`: **PASS** (`tsc --noEmit`, exit 0)
- `cd ui && npm test`: **PASS** (4 test files, 53 tests passed)
- `cd ui && npm run build`: **PASS** (`vault.html` 457.66 kB, `unlock-card.html` 406.29 kB)
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **PASS** (649 passed in 35.26s)
- `agy plugin validate plugin --strict`: **PASS** (`skills 1 · agents 0 · rules 1 · hooks 0 · mcpServers 1 · sidecars 0`)
- `plugin/rules/AGENTS.md` check: **PASS** (2289 bytes < 8192, valid UTF-8, no YAML frontmatter)
- `git status --porcelain` after build & tests: **PASS** (empty / clean)


## Findings Detail

### `BLOCKING-1` (`edge_cases`) — Stale `manifest_mac` after CLI `add`, `generate`, or `remove`
- **File:** `key_manager/cli.py` (`L881-L1116`)
- **Problem:** `cmd_init` and `cmd_migrate` sign `manifest.yaml` and write `manifest_mac` to `vault.meta.json`. When a user subsequently runs `key-manager add` (e.g., for an SSH or OAuth service, or before `import`), `key-manager generate`, or `key-manager remove`, `manifest.yaml` is saved to disk while `vault.meta.json` retains the old `manifest_mac`. Unlike `key_manager/server.py` (which calls `_clear_v2_manifest_mac()` in `km_app_add_service` and `km_app_remove_service`), the CLI leaves `manifest_mac` stale, causing every subsequent Vault v2 unlock (`key-manager unlock` or `km_app_unlock`) to fail at `key_manager/server.py:1871` with `"Manifest integrity check failed (manifest_mac mismatch)."`.
- **Remediation:** Clear `meta.manifest_mac = None` via a `_clear_manifest_mac_if_v2(vault)` helper after `manifest.save()` in `cmd_add`, `cmd_generate`, and `cmd_remove` so the next authorized unlock cleanly re-signs `manifest_mac`, and add a regression test in `tests/test_cli.py`.
