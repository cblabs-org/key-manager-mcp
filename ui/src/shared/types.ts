/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/shared/types.ts
 * Description: Shared Zod payload schemas, Vault v2 security types, tap-slot
 *              formatting helpers, and command-policy validators.
 * Exported API: ServiceSummarySchema, VaultSecuritySummarySchema, KmApp*PayloadSchema, parseAllowedCommandsInput, findRiskyInterpreterCommands, formatTap*
 */

import { z } from "zod";

/**
 * Matches backend `SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")`
 * in `key_manager/vault.py`.
 */
export const SERVICE_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function isValidServiceName(name: string): boolean {
  return SERVICE_NAME_REGEX.test(name);
}

const optionalFromNull = <T extends z.ZodTypeAny>(schema: T) =>
  z.preprocess((v) => (v === null ? undefined : v), schema.optional()).optional();

export const ServiceTypeSchema = z.enum(["secret", "ssh", "oauth"]);
export type ServiceType = z.infer<typeof ServiceTypeSchema>;

export const ServiceStatusSchema = z.enum(["locked", "unlocked"]);
export type ServiceStatus = z.infer<typeof ServiceStatusSchema>;

export const VaultFormatSchema = z.enum(["v2", "v1", "none"]);
export type VaultFormat = z.infer<typeof VaultFormatSchema>;

export const VaultVersionSchema = z.enum(["uninitialized", "v1_legacy", "v2"]);
export type VaultVersion = z.infer<typeof VaultVersionSchema>;

export const SessionModeSchema = z.enum([
  "keychain_plus_tap",
  "password_session_plus_tap",
]);
export type SessionMode = z.infer<typeof SessionModeSchema>;

export const TapSlotTypeSchema = z.enum([
  "macos_touchid",
  "fido2_hmac",
  "windows_hello",
]);
export type TapSlotType = z.infer<typeof TapSlotTypeSchema>;

export const SlotTypeSchema = z.enum([
  "password",
  "macos_touchid",
  "fido2_hmac",
  "windows_hello",
]);
export type SlotType = z.infer<typeof SlotTypeSchema>;

export const AuthMethodSchema = z.enum(["auto", "tap", "password"]);
export type AuthMethod = z.infer<typeof AuthMethodSchema>;

export const ProviderStatusSchema = z.object({
  slot_type: z.string(),
  available: z.boolean(),
  label: z.string(),
  enforces_user_presence: z.boolean(),
  detail: z
    .string()
    .nullish()
    .transform((v) => v ?? ""),
});
export type ProviderStatus = z.infer<typeof ProviderStatusSchema>;

export const KeySlotSummarySchema = z.object({
  slot_id: z.string(),
  slot_type: SlotTypeSchema,
  label: z.string(),
  created_at: z
    .string()
    .nullish()
    .transform((v) => v ?? ""),
});
export type KeySlotSummary = z.infer<typeof KeySlotSummarySchema>;

export const VaultSecuritySummarySchema = z.object({
  vault_version: VaultVersionSchema,
  vault_id: z.string().nullable().default(null),
  legacy_v1_services: z.array(z.string()).default([]),
  session_mode: SessionModeSchema.default("keychain_plus_tap"),
  session_unsealed: z.boolean().default(true),
  session_expires_at: z.string().nullable().default(null),
  auto_lock_on_system_sleep: z.boolean().default(true),
  default_tap_slot_id: z.string().nullable().default(null),
  manifest_mac_present: optionalFromNull(z.boolean()),
  providers: z.array(ProviderStatusSchema).default([]),
  slots: z.array(KeySlotSummarySchema).default([]),
});
export type VaultSecuritySummary = z.infer<typeof VaultSecuritySummarySchema>;

export const ServiceSummarySchema = z.object({
  service: z.string(),
  type: ServiceTypeSchema,
  description: z
    .string()
    .nullish()
    .transform((v) => v ?? ""),
  status: ServiceStatusSchema,
  ttl_remaining: z.string().nullish(),
  ttl_seconds: z.number().nonnegative().nullish(),
  loaded_at: z.string().nullish(),
  expires_at: z.string().nullish(),
  default_ttl: z
    .string()
    .nullish()
    .transform((v) => v ?? "4h"),
  env_var: z.string().nullish(),
  base_url: z.string().nullish(),
  auth_header: z.string().nullish(),
  ssh_host: z.string().nullish(),
  key_path: z.string().nullish(),
  unlock_command: z.string().nullish(),
  has_vault_file: z
    .boolean()
    .nullish()
    .transform((v) => v ?? false),
  cli_unlock_command: z.string().nullish(),
  vault_format: optionalFromNull(VaultFormatSchema),
  allowed_commands: optionalFromNull(z.array(z.string())),
  allow_shell: optionalFromNull(z.boolean()),
  lock_on_sleep: optionalFromNull(z.boolean()),
  confirm_each_use: optionalFromNull(z.boolean()),
  ssh_managed_in_vault: optionalFromNull(z.boolean()),
});
export type ServiceSummary = z.infer<typeof ServiceSummarySchema>;

export const AuditEventSchema = z.object({
  timestamp: z.string(),
  service: z.string(),
  tool: z.string(),
  target: z.string(),
  ok: z.boolean(),
  detail: z
    .string()
    .nullish()
    .transform((v) => v ?? ""),
});
export type AuditEvent = z.infer<typeof AuditEventSchema>;

export const KmAppStatePayloadSchema = z.object({
  services: z.array(ServiceSummarySchema),
  audit_log: z.array(AuditEventSchema).default([]),
  manifest_path: z
    .string()
    .nullish()
    .transform((v) => v ?? ""),
  manifest_yaml: z.string().optional().default(""),
  unlocked_count: z.number().int().nonnegative(),
  total_count: z.number().int().nonnegative(),
  vault_security: optionalFromNull(VaultSecuritySummarySchema),
});
export type KmAppStatePayload = z.infer<typeof KmAppStatePayloadSchema>;

export const OpenVaultPayloadSchema = KmAppStatePayloadSchema.extend({
  filter: z.string().nullish(),
  focus_service: z.string().nullish(),
});
export type OpenVaultPayload = z.infer<typeof OpenVaultPayloadSchema>;

export const RequestUnlockPayloadSchema = z.discriminatedUnion("state", [
  z.object({
    state: z.literal("already_unlocked"),
    service: z.string(),
    entry: ServiceSummarySchema,
    vault_security: optionalFromNull(VaultSecuritySummarySchema),
  }),
  z.object({
    state: z.literal("locked"),
    service: z.string(),
    requested_ttl: z
      .string()
      .nullish()
      .transform((v) => v ?? "4h"),
    entry: ServiceSummarySchema,
    vault_security: optionalFromNull(VaultSecuritySummarySchema),
  }),
  z.object({
    state: z.literal("unknown"),
    service: z.string(),
    requested_ttl: z
      .string()
      .nullish()
      .transform((v) => v ?? "4h"),
    suggested_env_var: z.string().nullish(),
    suggested_description: z.string().nullish(),
    available: z.array(z.string()).default([]),
    cli_hint: z
      .string()
      .nullish()
      .transform((v) => v ?? ""),
    vault_security: optionalFromNull(VaultSecuritySummarySchema),
  }),
  z.object({
    state: z.literal("error"),
    error: z.string(),
  }),
]);
export type RequestUnlockPayload = z.infer<typeof RequestUnlockPayloadSchema>;

export const RequestUnlockStructuredSchema = RequestUnlockPayloadSchema;
export type RequestUnlockStructured = RequestUnlockPayload;

export const KmAppUnlockPayloadSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      entry: ServiceSummarySchema,
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      retry_after_seconds: z.number().int().nonnegative().optional(),
      cancelled: z.boolean().optional(),
      session_sealed: z.boolean().optional(),
      manifest_tampered: z.boolean().optional(),
    })
    .passthrough(),
]);
export type KmAppUnlockPayload = z.infer<typeof KmAppUnlockPayloadSchema>;

export const KmAppLockPayloadSchema = z.discriminatedUnion("ok", [
  z.object({
    ok: z.literal(true),
    removed: z.boolean(),
    count: z.number().int().nonnegative(),
  }),
  z.object({
    ok: z.literal(false),
    error: z.string(),
  }),
]);
export type KmAppLockPayload = z.infer<typeof KmAppLockPayloadSchema>;

export const KmAppMutatePayloadSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      entry: ServiceSummarySchema,
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      retry_after_seconds: z.number().int().nonnegative().optional(),
      cancelled: z.boolean().optional(),
      manifest_tampered: z.boolean().optional(),
    })
    .passthrough(),
]);
export type KmAppMutatePayload = z.infer<typeof KmAppMutatePayloadSchema>;

export const KmAppRemovePayloadSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      service: z.string(),
      deleted_vault_file: z.boolean(),
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      retry_after_seconds: z.number().int().nonnegative().optional(),
      cancelled: z.boolean().optional(),
      manifest_tampered: z.boolean().optional(),
    })
    .passthrough(),
]);
export type KmAppRemovePayload = z.infer<typeof KmAppRemovePayloadSchema>;

export const KmAppVaultInitPayloadSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      vault_security: optionalFromNull(VaultSecuritySummarySchema),
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      cancelled: z.boolean().optional(),
    })
    .passthrough(),
]);
export type KmAppVaultInitPayload = z.infer<typeof KmAppVaultInitPayloadSchema>;

const KmAppVaultMigratePayloadBaseSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      migrated_services: z.array(z.string()).default([]),
      already_v2: z.array(z.string()).optional(),
      vault_security: optionalFromNull(VaultSecuritySummarySchema),
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      failed_services: z.record(z.string(), z.string()).optional(),
    })
    .passthrough(),
]);

export const KmAppVaultMigratePayloadSchema = z.preprocess((raw) => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return raw;
  }
  const rec = raw as Record<string, unknown>;
  if (
    rec.ok === true &&
    rec.migrated_services === undefined &&
    Array.isArray(rec.migrated)
  ) {
    return { ...rec, migrated_services: rec.migrated };
  }
  if (
    rec.ok === false &&
    rec.failed_services === undefined &&
    rec.failed !== null &&
    typeof rec.failed === "object" &&
    !Array.isArray(rec.failed)
  ) {
    return { ...rec, failed_services: rec.failed };
  }
  return raw;
}, KmAppVaultMigratePayloadBaseSchema);
export type KmAppVaultMigratePayload = z.infer<
  typeof KmAppVaultMigratePayloadSchema
>;

export const KmAppVaultSessionPayloadSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      vault_security: optionalFromNull(VaultSecuritySummarySchema),
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      retry_after_seconds: z.number().int().nonnegative().optional(),
    })
    .passthrough(),
]);
export type KmAppVaultSessionPayload = z.infer<
  typeof KmAppVaultSessionPayloadSchema
>;

const KmAppSlotMutatePayloadBaseSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      slot: optionalFromNull(KeySlotSummarySchema),
      removed_slot_id: optionalFromNull(z.string()),
      revoked_slot_id: optionalFromNull(z.string()),
      vault_security: optionalFromNull(VaultSecuritySummarySchema),
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      retry_after_seconds: z.number().int().nonnegative().optional(),
      cancelled: z.boolean().optional(),
    })
    .passthrough(),
]);

export const KmAppSlotMutatePayloadSchema = z.preprocess((raw) => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return raw;
  }
  const rec = raw as Record<string, unknown>;
  if (
    rec.ok === true &&
    rec.removed_slot_id === undefined &&
    typeof rec.revoked_slot_id === "string"
  ) {
    return { ...rec, removed_slot_id: rec.revoked_slot_id };
  }
  return raw;
}, KmAppSlotMutatePayloadBaseSchema);
export type KmAppSlotMutatePayload = z.infer<
  typeof KmAppSlotMutatePayloadSchema
>;

export const KmAppPasswordChangePayloadSchema = z.discriminatedUnion("ok", [
  z
    .object({
      ok: z.literal(true),
      slot: optionalFromNull(KeySlotSummarySchema),
      vault_security: optionalFromNull(VaultSecuritySummarySchema),
    })
    .passthrough(),
  z
    .object({
      ok: z.literal(false),
      error: z.string(),
      retry_after_seconds: z.number().int().nonnegative().optional(),
    })
    .passthrough(),
]);
export type KmAppPasswordChangePayload = z.infer<
  typeof KmAppPasswordChangePayloadSchema
>;

export interface UnlockServiceOptions {
  password?: string;
  ttl?: string;
  authMethod?: AuthMethod;
  slotId?: string | null;
}

export interface AddServiceInput {
  service: string;
  type: ServiceType;
  description?: string;
  ttl?: string;
  env_var?: string;
  base_url?: string;
  auth_header?: string;
  auth_prefix?: string;
  key_path?: string;
  ssh_host?: string;
  unlock_command?: string;
  secret_value?: string;
  vault_password?: string;
  unlock_immediately?: boolean;
  auth_method?: AuthMethod;
  slot_id?: string | null;
  allowed_commands?: string[];
  allow_shell?: boolean;
  lock_on_sleep?: boolean;
  confirm_each_use?: boolean;
  ssh_managed_in_vault?: boolean;
  overwrite?: boolean;
}

export interface RemoveServiceOptions {
  vault_password?: string;
  auth_method?: AuthMethod;
  slot_id?: string | null;
}

export interface ImportSecretInput {
  service: string;
  secret_value: string;
  vault_password?: string;
  unlock_immediately?: boolean;
  ttl?: string;
  auth_method?: AuthMethod;
  slot_id?: string | null;
}

export interface LockServiceInput {
  service?: string;
  all?: boolean;
}

export interface VaultInitInput {
  master_password: string;
  enroll_slot_type?: TapSlotType | null;
  slot_label?: string;
  session_mode?: SessionMode;
  auto_lock_on_system_sleep?: boolean;
}

export interface VaultMigrateInput {
  master_password: string;
  default_v1_password?: string;
  per_service_passwords?: Record<string, string>;
  enroll_slot_type?: TapSlotType | null;
  slot_label?: string;
  session_mode?: SessionMode;
}

export type VaultSessionAction = "unseal" | "seal" | "set_mode";

export interface VaultSessionInput {
  action: VaultSessionAction;
  master_password?: string;
  ttl?: string;
  session_mode?: SessionMode;
}

export interface SlotEnrollInput {
  slot_type: TapSlotType;
  master_password: string;
  label?: string;
  session_mode?: SessionMode;
}

export interface SlotRevokeInput {
  slot_id: string;
  master_password: string;
}

export interface ChangeMasterPasswordInput {
  current_password: string;
  new_password: string;
}

/**
 * Return enrolled non-password slots whose matching provider is both available
 * and enforces hardware/biometric user presence.
 */
export function getEnrolledAvailableTapSlots(
  security?: VaultSecuritySummary | null,
): KeySlotSummary[] {
  if (!security) {
    return [];
  }
  const availablePresenceTypes = new Set(
    security.providers
      .filter((p) => p.available && p.enforces_user_presence)
      .map((p) => p.slot_type),
  );
  return security.slots.filter(
    (slot) =>
      slot.slot_type !== "password" &&
      availablePresenceTypes.has(slot.slot_type),
  );
}

/**
 * Resolve the primary presence tap slot to offer in 1-click unlock flows.
 */
export function resolvePrimaryTapSlot(
  security?: VaultSecuritySummary | null,
  preferredSlotId?: string | null,
): KeySlotSummary | null {
  const available = getEnrolledAvailableTapSlots(security);
  if (available.length === 0) {
    return null;
  }
  if (preferredSlotId) {
    const preferred = available.find((s) => s.slot_id === preferredSlotId);
    if (preferred) {
      return preferred;
    }
  }
  if (security?.default_tap_slot_id) {
    const defaultSlot = available.find(
      (s) => s.slot_id === security.default_tap_slot_id,
    );
    if (defaultSlot) {
      return defaultSlot;
    }
  }
  return available[0] ?? null;
}

const GENERIC_FIDO2_LABELS = new Set([
  "",
  "fido2",
  "fido2 security key",
  "security key",
]);

/**
 * Format a concise human-readable short label for a presence tap slot
 * (e.g. "Touch ID", "Windows Hello", "Titan USB-C Primary", "Security Key").
 */
export function formatTapSlotShortLabel(slot: KeySlotSummary | null): string {
  if (!slot) {
    return "tap unlock";
  }
  if (slot.slot_type === "macos_touchid") {
    return "Touch ID";
  }
  if (slot.slot_type === "windows_hello") {
    return "Windows Hello";
  }
  if (slot.slot_type === "fido2_hmac") {
    const trimmed = slot.label.trim();
    const isGeneric = GENERIC_FIDO2_LABELS.has(trimmed.toLowerCase());
    return isGeneric ? "Security Key" : trimmed;
  }
  return slot.label.trim() || "tap unlock";
}

/**
 * Format an in-progress prompt label while waiting for hardware/biometric presence.
 */
export function formatTapWaitingLabel(slot: KeySlotSummary | null): string {
  if (!slot) {
    return "Waiting for verification...";
  }
  if (slot.slot_type === "macos_touchid") {
    return "Waiting for Touch ID...";
  }
  if (slot.slot_type === "fido2_hmac") {
    return "Touch your security key...";
  }
  if (slot.slot_type === "windows_hello") {
    return "Waiting for Windows Hello...";
  }
  return "Waiting for verification...";
}

/**
 * Format a quiet retry button label after a failed/cancelled tap attempt.
 */
export function formatRetryTapLabel(slot: KeySlotSummary | null): string {
  return `Retry ${formatTapSlotShortLabel(slot)}`;
}

/**
 * Format a quiet switch-back button label when in Master Password fallback mode.
 */
export function formatUseTapInsteadLabel(slot: KeySlotSummary | null): string {
  return `Use ${formatTapSlotShortLabel(slot)} instead`;
}

/**
 * Format a clear user-facing button label for a presence tap slot action.
 */
export function formatTapUnlockCta(
  slot: KeySlotSummary,
  action: "unlock" | "extend" | "encrypt" = "unlock",
): string {
  const verb =
    action === "extend"
      ? "Extend"
      : action === "encrypt"
        ? "Encrypt"
        : "Unlock";

  if (slot.slot_type === "macos_touchid") {
    return `${verb} with Touch ID`;
  }
  if (slot.slot_type === "windows_hello") {
    return `${verb} with Windows Hello`;
  }
  if (slot.slot_type === "fido2_hmac") {
    const keyName = formatTapSlotShortLabel(slot);
    if (action === "unlock") {
      return `Tap ${keyName}`;
    }
    return `${verb} with ${keyName}`;
  }

  const fallbackLabel = slot.label.trim() || "Master Password";
  return `${verb} with ${fallbackLabel}`;
}

export const RISKY_INTERPRETER_COMMANDS = new Set<string>([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "python",
  "python3",
  "node",
  "perl",
  "ruby",
  "php",
  "pwsh",
  "powershell",
  "cmd",
  "cmd.exe",
  "env",
  "awk",
  "gawk",
  "xargs",
  "find",
]);

/**
 * Split comma- or newline-delimited executable names/paths, trim whitespace,
 * and deduplicate non-empty entries while preserving order.
 */
export function parseAllowedCommandsInput(raw: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of raw.split(/[,\r\n]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  }
  return result;
}

/**
 * Identify shell/interpreter/wrapper executables inside an allowed_commands
 * entry list so the UI can warn users about arbitrary-command bypass risk.
 */
export function findRiskyInterpreterCommands(
  commands: readonly string[],
): string[] {
  const seen = new Set<string>();
  const hits: string[] = [];
  for (const raw of commands) {
    const base = raw.trim().split(/[\\/]/).pop()?.toLowerCase() ?? "";
    if (!base) continue;
    const normalized =
      base.endsWith(".exe") && RISKY_INTERPRETER_COMMANDS.has(base.slice(0, -4))
        ? base.slice(0, -4)
        : base;
    if (
      RISKY_INTERPRETER_COMMANDS.has(base) ||
      RISKY_INTERPRETER_COMMANDS.has(normalized)
    ) {
      if (!seen.has(raw)) {
        seen.add(raw);
        hits.push(raw);
      }
    }
  }
  return hits;
}
