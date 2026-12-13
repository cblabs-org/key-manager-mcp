---
schema_version: 1
pr_id: PR-09
github_pr: null
audit_round: 1
head_sha: d5af44cc099043f7076699e0a83e0f5a5e7d00e5
auditor_harness: antigravity
verdict: APPROVED
findings: []
---

<!-- pa:audit pr_id=PR-09 round=1 head_sha=d5af44cc099043f7076699e0a83e0f5a5e7d00e5 verdict=APPROVED blocking=0 major=0 minor=0 -->

**Audit Verdict:** APPROVED (0 blocking, 0 non-blocking)

# Cold-Firewall Audit Report — PR-09 (Round 1)

- **PR:** `PR-09` (`pr-09-one-click-unlock-ux`)
- **Programme:** `prog-vault-v2-system-auth`
- **Audited Commit (`HEAD`):** `d5af44cc099043f7076699e0a83e0f5a5e7d00e5`
- **Base Branch:** `feat/pr-08-ui-and-cli-v2`
- **Verdict:** `APPROVED`


## Axis Summary

| Axis | Status | Notes |
|---|---|---|
| `spec_alignment` | **PASS** | Satisfies all four PR-09 Charter goals and both non-goals: removes `state.vaultSecurity` pre-overwrites in all 6 security dialog handlers (`ui/src/vault/main.ts`) and replaces the fragile `vaultUpgradedOrHydrated` edge trigger with unconditional closed-card tap normalization in `mergeVaultPayload` (`ui/src/vault/state.ts`); implements true 1-click `Unlock with Touch ID` / `Tap <Key>` / `Unlock with Windows Hello` and `Extend with <Slot>` primary CTAs paired with quiet `Try another way` / `Options` fallback drawers and automatic failure fallback (`ui/src/vault/cards.ts`, `ui/src/styles/vault.css`); streamlines the Inline Unlock Card to the Google-auth visual hierarchy with prominent primary tap CTA, quiet `Try another way`, and slot-specific `Use <Slot> instead` across Locked, Unlocked Extend, Import & Unlock, and Unknown views (`ui/src/unlock-card/views.ts`, `ui/src/styles/unlock-card.css`); adds Vitest regression tests and deterministically rebuilds both single-file bundles. Zero backend Python crypto, provider, `vault.meta.json`, `server.py`, or external SSH storage changes. |
| `invariants` | **PASS** | One-way secret flow preserved: password inputs clear immediately on submit (`pwField.clear()` / `readAndClear()`), cancel, drawer tap triggers (`runTapWithPickerTtl`), and mode toggles (`useTapBtn` / `authToggleBtn`); no secrets enter state, DOM attributes, logs, or messages. Both compiled bundles (`key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html`) pass `tests/test_ui_assets.py` zero-network single-file CSP and zero-browser-storage checks. Accessibility invariants hold: `aria-expanded` + `aria-controls` match `<form id="drawer-${safeId}">`, `focusDrawerPasswordIfNewlyOpened` focuses the password field only on closed→open transitions (and skips when `dialog[open]` exists or on background resyncs/re-mounts), and `@media (pointer: coarse)`, `@media (forced-colors: active)`, and `@media (prefers-reduced-motion: reduce)` are handled in both CSS files. |
| `edge_cases` | **PASS** | Verified post-init/migrate/enroll/revoke/session-change/password-change resyncs; closed tap-eligible cards normalize to `authMode: "tap"` and rebind revoked `selectedSlotId` to `defaultTapSlotId` while open fallback drawers preserve `openDrawer`, `authMode: "password"`, `ttlPreset`/`customTtl`, `inlineError`, and `cooldownUntilMs` across 30s background resyncs; 1-click tap failure/cancel/timeout auto-opens `"unlock"` or `"extend"` drawer preserving TTL and cooldowns (`tickServiceCards` also re-enables `[data-card-tap-submit]` buttons when cooldown expires); `session_sealed` flips `session_unsealed: false` immediately so stale `Retry <Slot>` buttons vanish and triggers silent refresh; `getLiveCardTtl` safely propagates valid drawer TTL selections and falls back to `svc.default_ttl || "4h"` on invalid custom input; distinct `busyAction` (`"tap"` / `"password"` / `"lock"`) prevents misleading cross-button busy labels; external SSH (`copperdock`), legacy v1 (+ `Migrate to v2`), OAuth, unimported secret, and sealed cards route cleanly via `resolveCardActionPlan`. |
| `test_quality` | **PASS** | Meaningful, isolated regression tests added across `ui/src/shared/app-client.test.ts` (shared short/waiting/retry/use-instead label formatters), `ui/src/unlock-card/state.test.ts` (slot-specific switch-back & retry labels), `ui/src/vault/state.test.ts` (post-enrollment/migration normalization + open-drawer 30s resync preservation, 1-click unlock/extend auto-fallback with preserved preset/custom TTLs & cooldowns, and full 9-archetype `resolveCardActionPlan` matrix), and `tests/test_ui_assets.py` (compiled `"Try another way"` verification in both HTML bundles). |
| `scope_hygiene` | **PASS** | All 14 non-PA modified files fall strictly inside `charter.allowed_modules` (`ui/**`, `key_manager/ui_dist/**`, `tests/test_ui_assets.py`); the remaining 3 modified files are PA workspace artifacts (`PROJECT.md`, `WORKORDER.md`, `PROGRAM.md`). Working tree (`git status --porcelain`) remained completely clean after running the full verification floor including `npm run build`. |


## Verification Floor Results

- `cd ui && npm run typecheck`: **PASS** (`tsc --noEmit`, exit 0)
- `cd ui && npm test`: **PASS** (4 test files, 57 tests passed)
- `cd ui && npm run build`: **PASS** (`key_manager/ui_dist/vault.html` 463.20 kB, `key_manager/ui_dist/unlock-card.html` 407.42 kB)
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **PASS** (650 passed in 36.28s)
- `git status --porcelain` after build & tests: **PASS** (empty / clean — deterministic bundles)


## Non-Blocking Observations

- **Multi-slot alternative tap button busy text (`ui/src/vault/cards.ts`, `ui/src/vault/state.ts`):** When 2+ tap slots are enrolled (e.g., Touch ID primary + FIDO2 Security Key alternative) and the user clicks an alternative slot button inside the drawer (`Other verification methods`), `ServiceCardUiState` tracks `busyAction: "tap"` without recording the specific `busySlotId`. While the FIDO2 tap is in flight, the primary card/drawer tap buttons display the primary slot's waiting label (`Waiting for Touch ID...`) while the clicked alternative button stays disabled with its static CTA label. Behavior, slot dispatch, and error fallback are unaffected; tracking an optional `busySlotId?: string | null` would be a nice future polish if desired.
