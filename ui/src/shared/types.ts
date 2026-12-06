import { z } from "zod";

/**
 * Matches backend `SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")`
 * in `key_manager/vault.py`.
 */
export const SERVICE_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function isValidServiceName(name: string): boolean {
  return SERVICE_NAME_REGEX.test(name);
}

export const ServiceTypeSchema = z.enum(["secret", "ssh", "oauth"]);
export type ServiceType = z.infer<typeof ServiceTypeSchema>;

export const ServiceStatusSchema = z.enum(["locked", "unlocked"]);
export type ServiceStatus = z.infer<typeof ServiceStatusSchema>;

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
  unlocked_count: z.number().int().nonnegative(),
  total_count: z.number().int().nonnegative(),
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
  }),
  z.object({
    state: z.literal("locked"),
    service: z.string(),
    requested_ttl: z
      .string()
      .nullish()
      .transform((v) => v ?? "4h"),
    entry: ServiceSummarySchema,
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
  }),
  z.object({
    state: z.literal("error"),
    error: z.string(),
  }),
]);
export type RequestUnlockPayload = z.infer<typeof RequestUnlockPayloadSchema>;

export const KmAppUnlockPayloadSchema = z.discriminatedUnion("ok", [
  z.object({
    ok: z.literal(true),
    entry: ServiceSummarySchema,
  }),
  z.object({
    ok: z.literal(false),
    error: z.string(),
    retry_after_seconds: z.number().int().nonnegative().optional(),
  }),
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
  z.object({
    ok: z.literal(true),
    entry: ServiceSummarySchema,
  }),
  z.object({
    ok: z.literal(false),
    error: z.string(),
  }),
]);
export type KmAppMutatePayload = z.infer<typeof KmAppMutatePayloadSchema>;

export const KmAppRemovePayloadSchema = z.discriminatedUnion("ok", [
  z.object({
    ok: z.literal(true),
    service: z.string(),
    deleted_vault_file: z.boolean(),
  }),
  z.object({
    ok: z.literal(false),
    error: z.string(),
  }),
]);
export type KmAppRemovePayload = z.infer<typeof KmAppRemovePayloadSchema>;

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
}

export interface ImportSecretInput {
  service: string;
  secret_value: string;
  vault_password: string;
  unlock_immediately?: boolean;
  ttl?: string;
}

export interface LockServiceInput {
  service?: string;
  all?: boolean;
}
