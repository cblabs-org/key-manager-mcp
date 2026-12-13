---
schema_version: 1
wo_id: WO-08.1
pr_id: PR-08
title: Extend MCP App Shared Zod Schemas, Vault v2 Types, and App Client Methods
complexity: standard
status: COMPLETED
allowed_files:
- ui/src/shared/types.ts
- ui/src/shared/app-client.ts
- ui/src/shared/app-client.test.ts
- key_manager/ui_dist/vault.html
- key_manager/ui_dist/unlock-card.html
forbidden_files:
- ui/src/unlock-card/**
- ui/src/vault/**
- ui/src/styles/**
- key_manager/cli.py
- key_manager/server.py
- plugin/**
- scripts/**
- README.md
- tests/**
required_skills:
- mcp-app-development
verification_command: cd ui && npm run typecheck && npm test && npm run build && cd
  .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest
  -v
max_attempts: 5
max_structural_failures: 2
spec_hash: b362ed76f389dfe6c9b634b0ca1e7728cb30b7a01477fab67054964152c62078
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_392d5ae65478
  commit_sha: 2ce1afdb6ccaebd7473376afa31a4e517048b621
  files_modified:
  - key_manager/ui_dist/unlock-card.html
  - key_manager/ui_dist/vault.html
  - ui/src/shared/app-client.test.ts
  - ui/src/shared/app-client.ts
  - ui/src/shared/types.ts
  verification_summary: 'cd ui && npm run typecheck && npm test && npm run build &&
    cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m
    pytest -v: ============================= 637 passed in 30.90s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-08.1 — Extend MCP App Shared Zod Schemas, Vault v2 Types, and App Client Methods

## 1. Role & Objective

Upgrade the shared MCP App TypeScript schema and client layer (`ui/src/shared/types.ts`, `ui/src/shared/app-client.ts`, and `ui/src/shared/app-client.test.ts`) to support **Vault v2 Envelope Encryption & Multi-Slot System Auth** (`PROGRAM.md` §2.C) while maintaining 100% backward compatibility with existing `ui/src/unlock-card/**` and `ui/src/vault/**` callers so strict typechecking, Vitest suites, single-file Vite bundles, and Python `pytest` remain green prior to `WO-08.2` and `WO-08.3`.

## 2. Strict Boundary Box & Constraints

- **Allowed files only:** `ui/src/shared/types.ts`, `ui/src/shared/app-client.ts`, `ui/src/shared/app-client.test.ts`, `key_manager/ui_dist/vault.html`, `key_manager/ui_dist/unlock-card.html`.
- **Forbidden:** Do NOT modify `ui/src/unlock-card/**`, `ui/src/vault/**`, `ui/src/styles/**`, any Python files, `plugin/**`, `scripts/**`, `README.md`, or `tests/**`.
- **Mandatory skill:** Read `mcp-app-development` before editing `app-client.ts` or `types.ts`.
- **One-way secret & zero-storage invariants:** Never store, cache, or log `password`, `master_password`, `current_password`, `new_password`, `default_v1_password`, `per_service_passwords`, or `secret_value` inside `KeyManagerAppClient` properties, closures, or browser storage (`localStorage`, `sessionStorage`, `indexedDB`, `document.cookie` are strictly forbidden).
- **Cross-WO TypeScript compatibility invariant:** Existing object literals typed as `ServiceSummary`, `KmAppStatePayload`, `OpenVaultPayload`, `RequestUnlockPayload`, `AddServiceInput`, and `ImportSecretInput` in `ui/src/unlock-card/**` and `ui/src/vault/**` (plus existing positional calls `client.unlockService(service, password, ttl)`) MUST continue to compile under `tsc --noEmit` and pass `vitest` without modification.

## 3. Line-Item Instructions

1. **Extend `ui/src/shared/types.ts` with additive Vault v2 Zod schemas, types, and slot helpers (`PROGRAM.md` §2.C):**
   - Add core v2 enums and inferred types:
     - `VaultFormatSchema = z.enum(["v2", "v1", "none"])` (`VaultFormat`).
     - `VaultVersionSchema = z.enum(["uninitialized", "v1_legacy", "v2"])` (`VaultVersion`).
     - `SessionModeSchema = z.enum(["keychain_plus_tap", "password_session_plus_tap"])` (`SessionMode`).
     - `TapSlotTypeSchema = z.enum(["macos_touchid", "fido2_hmac", "windows_hello"])` (`TapSlotType`).
     - `SlotTypeSchema = z.enum(["password", "macos_touchid", "fido2_hmac", "windows_hello"])` (`SlotType`).
     - `AuthMethodSchema = z.enum(["auto", "tap", "password"])` (`AuthMethod`).
   - Add `ProviderStatusSchema` (`ProviderStatus`):
     - `slot_type: z.string()`, `available: z.boolean()`, `label: z.string()`, `enforces_user_presence: z.boolean()`, `detail: z.string().nullish().transform((v) => v ?? "")`.
   - Add `KeySlotSummarySchema` (`KeySlotSummary`):
     - `slot_id: z.string()`, `slot_type: SlotTypeSchema`, `label: z.string()`, `created_at: z.string().nullish().transform((v) => v ?? "")`.
   - Add `VaultSecuritySummarySchema` (`VaultSecuritySummary`):
     - `vault_version: VaultVersionSchema`
     - `vault_id: z.string().nullable().default(null)`
     - `legacy_v1_services: z.array(z.string()).default([])`
     - `session_mode: SessionModeSchema.default("keychain_plus_tap")`
     - `session_unsealed: z.boolean().default(true)`
     - `session_expires_at: z.string().nullable().default(null)`
     - `auto_lock_on_system_sleep: z.boolean().default(true)`
     - `default_tap_slot_id: z.string().nullable().default(null)`
     - `providers: z.array(ProviderStatusSchema).default([])`
     - `slots: z.array(KeySlotSummarySchema).default([])`
   - Extend `ServiceSummarySchema` with additive v2 fields keeping output properties optional when omitted (e.g., via `z.preprocess((v) => (v === null ? undefined : v), ...optional())` so existing v1 payloads and `makeService()` test fixtures remain valid TypeScript and preserve exact `.toEqual()` behavior when omitted):
     - `vault_format?: VaultFormat`
     - `allowed_commands?: string[]`
     - `allow_shell?: boolean`
     - `lock_on_sleep?: boolean`
     - `confirm_each_use?: boolean`
     - `ssh_managed_in_vault?: boolean`
   - Extend `KmAppStatePayloadSchema` (inherited by `OpenVaultPayloadSchema`) and the `"already_unlocked"`, `"locked"`, and `"unknown"` branches of `RequestUnlockPayloadSchema` with optional `vault_security?: VaultSecuritySummary` (preprocessing `null` to `undefined`). Export `RequestUnlockStructuredSchema = RequestUnlockPayloadSchema` and `type RequestUnlockStructured = RequestUnlockPayload` as convenient aliases.
   - Add v2 mutation response schemas (`z.discriminatedUnion("ok", [...])`, using `.passthrough()` on `ok: true` branches so additive backend keys never fail parsing):
     - `KmAppVaultInitPayloadSchema` (`KmAppVaultInitPayload`): `ok: true` (`vault_security?: VaultSecuritySummary`) | `ok: false` (`error: string`).
     - `KmAppVaultMigratePayloadSchema` (`KmAppVaultMigratePayload`): `ok: true` (`migrated_services: z.array(z.string()).default([])`, `vault_security?: VaultSecuritySummary`) | `ok: false` (`error: string`, `failed_services?: Record<string, string>`).
     - `KmAppVaultSessionPayloadSchema` (`KmAppVaultSessionPayload`): `ok: true` (`vault_security?: VaultSecuritySummary`) | `ok: false` (`error: string`, `retry_after_seconds?: number`).
     - `KmAppSlotMutatePayloadSchema` (`KmAppSlotMutatePayload`): `ok: true` (`slot?: KeySlotSummary`, `removed_slot_id?: string`, `vault_security?: VaultSecuritySummary`) | `ok: false` (`error: string`, `retry_after_seconds?: number`).
     - `KmAppPasswordChangePayloadSchema` (`KmAppPasswordChangePayload`): `ok: true` (`vault_security?: VaultSecuritySummary`) | `ok: false` (`error: string`, `retry_after_seconds?: number`).
   - Add/extend client input interfaces in `ui/src/shared/types.ts`:
     - `UnlockServiceOptions`: `{ password?: string; ttl?: string; authMethod?: AuthMethod; slotId?: string | null }`.
     - Extend `AddServiceInput` with optional `auth_method?: AuthMethod`, `slot_id?: string | null`, `allowed_commands?: string[]`, `allow_shell?: boolean`, `lock_on_sleep?: boolean`, `confirm_each_use?: boolean`, `ssh_managed_in_vault?: boolean`.
     - Update `ImportSecretInput` so `vault_password?: string` is optional (supporting passwordless v2 tap secret imports!) and add optional `auth_method?: AuthMethod`, `slot_id?: string | null`.
     - Add `VaultInitInput`, `VaultMigrateInput`, `VaultSessionInput`, `SlotEnrollInput`, `SlotRevokeInput`, and `ChangeMasterPasswordInput` matching `PROGRAM.md` §2.C item 3.
   - Add pure shared presence-slot selector helpers in `ui/src/shared/types.ts`:
     - `getEnrolledAvailableTapSlots(security?: VaultSecuritySummary | null): KeySlotSummary[]` — returns enrolled non-`"password"` slots whose matching `providers` entry has `available === true && enforces_user_presence === true`.
     - `resolvePrimaryTapSlot(security?: VaultSecuritySummary | null, preferredSlotId?: string | null): KeySlotSummary | null` — resolves `preferredSlotId` if in available tap slots, else `security.default_tap_slot_id` if available, else the first available tap slot, else `null`.
     - `formatTapUnlockCta(slot: KeySlotSummary, action?: "unlock" | "extend" | "encrypt"): string` — formats clear user-facing button labels (e.g., `"Unlock with Touch ID"` / `"Extend with Touch ID"` / `"Encrypt with Touch ID"` for `macos_touchid`; `"Tap Security Key"` or `"Tap <slot.label>"` when multiple FIDO2 slots exist for `fido2_hmac`; `"Unlock with Windows Hello"` for `windows_hello`).

2. **Upgrade `KeyManagerAppClient` in `ui/src/shared/app-client.ts`:**
   - Overload `unlockService` so both existing positional calls and v2 options calls work seamlessly:
     - `async unlockService(service: string, options?: UnlockServiceOptions): Promise<KmAppUnlockPayload>;`
     - `async unlockService(service: string, password: string, ttl?: string): Promise<KmAppUnlockPayload>;`
     - When `typeof passwordOrOptions === "string"`, invoke `"km_app_unlock"` with `{ service, password: passwordOrOptions, ttl: ttl ?? "4h" }` (preserving exact v1 wire payload).
     - When `passwordOrOptions` is an options object or omitted, invoke `"km_app_unlock"` with `{ service, password: opts.password ?? "", ttl: opts.ttl ?? "4h", auth_method: opts.authMethod ?? "auto", ...(opts.slotId ? { slot_id: opts.slotId } : {}) }`.
   - Update `addService(input: AddServiceInput)`:
     - Keep existing baseline arguments unchanged when v2 fields are omitted, and attach `auth_method`, `slot_id`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, and `ssh_managed_in_vault` only when explicitly provided (`!== undefined`).
   - Update `importSecret(input: ImportSecretInput)`:
     - Pass `vault_password: input.vault_password ?? ""` and include `auth_method` and `slot_id` when provided (`!== undefined` / non-null) so v2 tap-based secret encryption requires zero password typing.
   - Add typed methods calling `this.callMutationTool(...)`:
     - `initVault(input: VaultInitInput): Promise<KmAppVaultInitPayload>` -> `"km_app_vault_init"`
     - `migrateVault(input: VaultMigrateInput): Promise<KmAppVaultMigratePayload>` -> `"km_app_vault_migrate"`
     - `manageVaultSession(input: VaultSessionInput): Promise<KmAppVaultSessionPayload>` -> `"km_app_vault_session"`
     - `enrollSlot(input: SlotEnrollInput): Promise<KmAppSlotMutatePayload>` -> `"km_app_slot_enroll"`
     - `revokeSlot(input: SlotRevokeInput): Promise<KmAppSlotMutatePayload>` -> `"km_app_slot_revoke"`
     - `changeMasterPassword(input: ChangeMasterPasswordInput): Promise<KmAppPasswordChangePayload>` -> `"km_app_change_master_password"`

3. **Expand Vitest unit tests in `ui/src/shared/app-client.test.ts` and rebuild `key_manager/ui_dist/*.html`:**
   - Add tests verifying:
     - Parsing both legacy v1 payloads (without `vault_security` or `vault_format`) and full v2 payloads (`ServiceSummarySchema`, `VaultSecuritySummarySchema`, `KmAppStatePayloadSchema`, `RequestUnlockPayloadSchema`).
     - `getEnrolledAvailableTapSlots`, `resolvePrimaryTapSlot`, and `formatTapUnlockCta` across Touch ID, multi-key Google Titan FIDO2 (`fido2_hmac`), Windows Hello, and unavailable/non-presence providers.
     - `unlockService` v2 tap options (`authMethod: "tap"`, `slotId`) AND legacy positional `(service, password, ttl)` compatibility.
     - Passwordless v2 `importSecret` (`auth_method: "tap"`, omitted `vault_password`), v2 `addService` (`allowed_commands`, `lock_on_sleep`, `confirm_each_use`), `initVault`, `migrateVault` (including `failed_services` error payloads), `manageVaultSession` (`unseal`, `seal`, `set_mode`), `enrollSlot`, `revokeSlot`, and `changeMasterPassword`.
   - Run `cd ui && npm run build` so `key_manager/ui_dist/vault.html` and `key_manager/ui_dist/unlock-card.html` stay synchronized with the updated shared module.

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run the exact `verification_command`:
  `cd ui && npm run typecheck && npm test && npm run build && cd .. && /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`
- Verify `git status` contains changes strictly within `allowed_files`.
- Run `pa wo verify WO-08.1` to stamp the cryptographic receipt and commit.
- Surface any out-of-scope observations under `out_of_scope_findings` in `Completion Report` without editing forbidden files.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
- **`ui/src/shared/types.ts`**:
  - Added Vault v2 enums and inferred types (`VaultFormatSchema`, `VaultVersionSchema`, `SessionModeSchema`, `TapSlotTypeSchema`, `SlotTypeSchema`, `AuthMethodSchema`).
  - Added `ProviderStatusSchema`, `KeySlotSummarySchema`, and `VaultSecuritySummarySchema` with safe defaults.
  - Extended `ServiceSummarySchema` with additive optional v2 fields (`vault_format`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`) using `optionalFromNull` (`z.preprocess(null -> undefined, schema.optional()).optional()`) so omitted keys stay optional in TypeScript and absent in `.toEqual()` comparisons.
  - Extended `KmAppStatePayloadSchema` (inherited by `OpenVaultPayloadSchema`) and the `"already_unlocked"`, `"locked"`, and `"unknown"` branches of `RequestUnlockPayloadSchema` with optional `vault_security`, and exported `RequestUnlockStructuredSchema` / `RequestUnlockStructured` aliases.
  - Added v2 mutation response schemas (`KmAppVaultInitPayloadSchema`, `KmAppVaultMigratePayloadSchema`, `KmAppVaultSessionPayloadSchema`, `KmAppSlotMutatePayloadSchema`, `KmAppPasswordChangePayloadSchema`) with `.passthrough()` and compatibility normalization for backend keys (`migrated` -> `migrated_services`, `failed` -> `failed_services`, `revoked_slot_id` -> `removed_slot_id`), plus optional `cancelled` and `session_sealed` fields on `KmAppUnlockPayloadSchema` error envelopes.
  - Extended `AddServiceInput`, updated `ImportSecretInput` (making `vault_password` optional for v2 tap imports), added `UnlockServiceOptions`, `VaultInitInput`, `VaultMigrateInput`, `VaultSessionAction`, `VaultSessionInput`, `SlotEnrollInput`, `SlotRevokeInput`, and `ChangeMasterPasswordInput`.
  - Added pure presence-slot helpers: `getEnrolledAvailableTapSlots`, `resolvePrimaryTapSlot`, and `formatTapUnlockCta`.
- **`ui/src/shared/app-client.ts`**:
  - Overloaded `unlockService` to support both legacy positional `(service, password, ttl)` calls (preserving exact v1 wire payload) and v2 options `(service, options?: UnlockServiceOptions)` calls (`auth_method`, `slot_id`, optional `password`).
  - Updated `addService` and `importSecret` to forward v2 fields (`auth_method`, `slot_id`, `allowed_commands`, `allow_shell`, `lock_on_sleep`, `confirm_each_use`, `ssh_managed_in_vault`) and support passwordless v2 secret imports.
  - Added typed v2 client methods: `initVault`, `migrateVault`, `manageVaultSession`, `enrollSlot`, `revokeSlot`, and `changeMasterPassword`.
- **`ui/src/shared/app-client.test.ts`**:
  - Added 5 comprehensive test suites (bringing Vitest total to 42 tests across 4 files) covering legacy v1 vs. v2 schema parsing, presence-slot helpers across Touch ID / multi-key Google Titan FIDO2 / Windows Hello / unavailable & non-presence providers, `unlockService` overloads, passwordless `importSecret`, v2 `addService`, and all 6 new Vault v2 client methods.
- **`key_manager/ui_dist/vault.html` & `key_manager/ui_dist/unlock-card.html`**:
  - Rebuilt single-file zero-network Vite bundles (`411.05 kB` and `391.66 kB`) and verified against `tests/test_ui_assets.py`.

### Verification Results
- `cd ui && npm run typecheck`: PASS (`tsc --noEmit`, 0 errors)
- `cd ui && npm test`: PASS (4 test files, 42 tests passed)
- `cd ui && npm run build`: PASS (`vault.html` 411.05 kB, `unlock-card.html` 391.66 kB)
- `pytest -v`: PASS (637 passed in 31.07s)

### Decisions Made (`decisions_made`)
- Wrapped optional v2 schema properties in `z.preprocess((v) => (v === null ? undefined : v), schema.optional()).optional()` so Zod v3 preserves optional TypeScript property modifiers (`prop?: T | undefined`) for existing `makeService()` fixtures in `ui/src/unlock-card/**` and `ui/src/vault/**` while still converting JSON `null` to `undefined`.
- Normalized backend response key names via `z.preprocess` on `KmAppVaultMigratePayloadSchema` (`migrated` -> `migrated_services`, `failed` -> `failed_services`) and `KmAppSlotMutatePayloadSchema` (`revoked_slot_id` -> `removed_slot_id`) so both the exact `key_manager/server.py` JSON keys and the `WO-08.1` TypeScript property names work seamlessly.

### Dead Ends (`dead_ends`)
- None.

### Out-of-Scope Findings (`out_of_scope_findings`)
- In `key_manager/server.py` (forbidden file for `WO-08.1`), `km_app_vault_migrate` returns `migrated` (success) and `failed` (error), and `km_app_slot_revoke` returns `revoked_slot_id` (success), whereas `WO-08.1` named these fields `migrated_services`, `failed_services`, and `removed_slot_id`. Handled cleanly in `ui/src/shared/types.ts` via `z.preprocess` normalization + `.passthrough()` so downstream `WO-08.2` and `WO-08.3` can safely read either name without modifying `key_manager/server.py`.
- Also noted that `km_app_slot_enroll` in `key_manager/server.py` currently derives `slot_id = slot_type.replace("_", "-")` (single slot ID per `slot_type` rather than unique IDs per FIDO2 key); worth keeping in mind for `WO-08.3` / `WO-08.4` if multi-key FIDO2 enrollment via UI is exercised.
