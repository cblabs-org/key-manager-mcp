---
schema_version: 1
pr_id: PR-10
github_pr: 9
audit_round: 1
head_sha: ceed4e8bf6840958ce1a16050238ee64b0d0f577
auditor_harness: antigravity
verdict: APPROVED
findings: []
---

<!-- pa:audit pr_id=PR-10 round=1 head_sha=ceed4e8bf6840958ce1a16050238ee64b0d0f577 verdict=APPROVED blocking=0 major=0 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-10 (Round 1)

- **PR:** `PR-10` (`pr-10-compact-unlock-cards-and-ui-polish`)
- **Programme:** `prog-vault-v2-system-auth`
- **GitHub PR:** `#9`
- **Audited Commit (`HEAD`):** `ceed4e8bf6840958ce1a16050238ee64b0d0f577`
- **Base Branch:** `feat/pr-09-one-click-unlock-ux`
- **Verdict:** `APPROVED`


## Axis Summary

| Axis | Status | Notes |
|---|---|---|
| `spec_alignment` | **PASS** | Satisfies all five PR-10 Charter goals and both non-goals: adds `[hidden] { display: none !important; }` in `ui/src/styles/tokens.css`; replaces the duplicate header buttons in `ui/src/vault/main.ts` with a dedicated `Security & Slots` button (visible for `v2`) and a single contextual `Set Up Vault v2` / `Migrate to v2` / `Unseal` button; adds non-secret `manifest_yaml` in `key_manager/server.py` (`_build_vault_state`), `KmAppStatePayloadSchema` (`ui/src/shared/types.ts`), and `VaultState` (`ui/src/vault/state.ts`) paired with a read-only `View manifest.yaml` `<dialog>` modal (`ui/src/vault/dialogs.ts`) supporting `Copy Path`, `Copy YAML`, `<pre><code>` YAML preview, and capability-gated `Open in Editor`; redesigns Vault Console cards (`ui/src/vault/cards.ts`, `ui/src/vault/state.ts`, `ui/src/vault/ttl-picker.ts`, `ui/src/styles/vault.css`) with concise `Unlock` / `Extend` primary CTAs beside a compact inline TTL `<select>`, 1-click `Details ▾` disclosure, `Other Unlock Methods`, `Utilities & Danger` row with right-aligned `Delete`, and automatic tap-failure expansion; simplifies the Inline Unlock Card (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`) to `Unlock` / `Extend` beside `.uc-tap-inline-row` and quiet `Try another way` / switch-back controls. Zero changes to Vault v2 cryptography, key slots, provider backends, or external SSH storage semantics. |
| `invariants` | **PASS** | One-way secret flow preserved: `manifest_yaml` exposes strictly non-secret `manifest.yaml` metadata (verified via `test_vault_state_manifest_yaml_handles_missing_file_without_leaking_secrets` with decrypted secret absent from both `open_vault` and `km_app_state`), and password inputs clear immediately on submit, cancel, tap trigger, mode switch, and `Details ▾` collapse/unmount. Both rebuilt bundles (`key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`) pass `tests/test_ui_assets.py` zero-network single-file CSP and zero-browser-storage assertions. Accessibility invariants hold: `Details ▾` maintains `aria-expanded` and `aria-controls="details-<id>"`; inline TTL pickers use `.visually-hidden` `<label>` elements; `focusDrawerPasswordIfNewlyOpened` focuses the password field only on `drawerOpen` `"false" -> "true"` transitions (skipping when `dialog[open]` is present and never stealing focus on 30s background resyncs) while restoring focus to `.vault-details-toggle` on `Details ▾` toggles; `@media (pointer: coarse)`, `@media (forced-colors: active)`, and `@media (prefers-reduced-motion: reduce)` are maintained. |
| `edge_cases` | **PASS** | Missing `manifest.yaml` returns `""` cleanly on the backend and shows an empty-file hint with `Copy YAML` disabled in the modal; `mergeVaultPayload` preserves `detailsOpen` and `openDrawer` across 30s background resyncs, resets both when unlock/extend status flips, and updates empty `manifestYaml` cleanly (`typeof payload.manifest_yaml === "string"`); invalid inline custom TTL values display validation errors and focus the invalid control before tap or password submission while `getEffectiveCardTtl` falls back to `svc.default_ttl || "4h"` for `Copy CLI`; tap failure/cancellation/timeout/`session_sealed` expands `detailsOpen: true`, `openDrawer: mode`, `authMode: "password"` while preserving TTL and cooldown state. |
| `test_quality` | **PASS** | `tests/test_server.py` verifies `manifest_yaml` parity across `open_vault` and `km_app_state`, missing-file `""` behavior, and secret non-leakage; `tests/test_ui_assets.py` verifies compiled `[hidden]{display:none!important}` in both HTML bundles, `View manifest.yaml` and `Details` in `vault.html`, and `Try another way` in `unlock-card.html`; Vitest (`ui/src/shared/app-client.test.ts`, `ui/src/vault/state.test.ts`, `ui/src/unlock-card/state.test.ts`) covers `manifest_yaml` Zod defaults/parsing, `detailsOpen` resync preservation/clearing, tap-failure expansion, and concise `Unlock` / `Extend` `resolveCardActionPlan` outputs. |
| `scope_hygiene` | **PASS** | All 18 non-PA modified files fall strictly inside `charter.allowed_modules` (`key_manager/server.py`, `ui/**`, `key_manager/ui_dist/**`, `tests/test_server.py`, `tests/test_ui_assets.py`); the remaining 3 modified files are PA workspace artifacts (`PROGRAM.md`, `PROJECT.md`, `WORKORDER.md`). `git status --porcelain` remained completely clean after running the full verification floor including `npm run build`. |


## Verification Floor Results

- `cd ui && npm run typecheck`: **PASS** (`tsc --noEmit`, exit 0)
- `cd ui && npm test`: **PASS** (4 test files, 57 tests passed)
- `cd ui && npm run build`: **PASS** (`key_manager/ui_dist/vault.html` 469.20 kB, `key_manager/ui_dist/unlock-card.html` 407.45 kB)
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **PASS** (651 passed in 35.16s)
- `git status --porcelain` after build & tests: **PASS** (empty / clean — deterministic bundles)


## Non-Blocking Observations

- DOM-level UI interactions (`Details ▾` toggle, `<dialog>` modal open/copy handlers) are verified via TypeScript compilation, compiled bundle assertions in `tests/test_ui_assets.py`, and pure state/schema Vitest unit tests rather than a browser/JSDOM suite, matching the existing repository test architecture.
