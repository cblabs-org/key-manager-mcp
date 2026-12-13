/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/shared/app-client.ts
 * Description: Zod-validated MCP Apps SDK wrapper (`KeyManagerAppClient`) for
 *              connecting Vault Console and Unlock Card bundles to host tools.
 * Exported API: createKeyManagerClient, extractToolPayload, toFileUri, isUnsupportedAuxPaneFileError, KeyManagerAppClient
 */

import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
  type McpUiHostCapabilities,
  type McpUiHostContext,
} from "@modelcontextprotocol/ext-apps";
import { z } from "zod";
import {
  KmAppLockPayloadSchema,
  KmAppMutatePayloadSchema,
  KmAppPasswordChangePayloadSchema,
  KmAppRemovePayloadSchema,
  KmAppSlotMutatePayloadSchema,
  KmAppStatePayloadSchema,
  KmAppUnlockPayloadSchema,
  KmAppVaultInitPayloadSchema,
  KmAppVaultMigratePayloadSchema,
  KmAppVaultSessionPayloadSchema,
  type AddServiceInput,
  type ChangeMasterPasswordInput,
  type ImportSecretInput,
  type KmAppLockPayload,
  type KmAppMutatePayload,
  type KmAppPasswordChangePayload,
  type KmAppRemovePayload,
  type KmAppSlotMutatePayload,
  type KmAppStatePayload,
  type KmAppUnlockPayload,
  type KmAppVaultInitPayload,
  type KmAppVaultMigratePayload,
  type KmAppVaultSessionPayload,
  type LockServiceInput,
  type RemoveServiceOptions,
  type SlotEnrollInput,
  type SlotRevokeInput,
  type UnlockServiceOptions,
  type VaultInitInput,
  type VaultMigrateInput,
  type VaultSessionInput,
} from "./types";

export type ToolInputParams = Parameters<NonNullable<App["ontoolinput"]>>[0];
export type ToolResultParams = Parameters<NonNullable<App["ontoolresult"]>>[0];
export type ToolCancelledParams = Parameters<
  NonNullable<App["ontoolcancelled"]>
>[0];

export interface AppLifecycleHandlers {
  onToolInput?: (params: ToolInputParams) => void;
  onToolResult?: (params: ToolResultParams) => void;
  onToolCancelled?: (params: ToolCancelledParams) => void;
  onHostContextChanged?: (ctx: McpUiHostContext) => void;
}

export interface ToggleAuxPaneResult {
  ok: boolean;
  unsupported?: boolean;
  isError?: boolean;
  error?: string;
}

export interface HostActionResult {
  ok: boolean;
  error?: string;
}

export interface ToolResultLike {
  content?: Array<{ type: string; text?: string }>;
  structuredContent?: unknown;
  isError?: boolean;
}

const ToggleAuxPaneResponseSchema = z
  .object({
    isError: z.boolean().optional(),
  })
  .passthrough();

const ErrorEnvelopeSchema = z.object({
  ok: z.literal(false),
  error: z.string(),
});

/**
 * Extract structured payload from a `CallToolResult`.
 * Prefers `structuredContent` when present (e.g. `open_vault`, `request_unlock`),
 * otherwise parses JSON from `content` text blocks (`km_app_*` tools).
 */
export function extractToolPayload(result: ToolResultLike): unknown {
  if (
    result.structuredContent !== undefined &&
    result.structuredContent !== null
  ) {
    const sc = result.structuredContent;
    if (!Array.isArray(sc) && typeof sc === "object") {
      const keys = Object.keys(sc);
      if (
        keys.length === 1 &&
        keys[0] === "result" &&
        typeof (sc as { result?: unknown }).result === "string"
      ) {
        try {
          return JSON.parse((sc as { result: string }).result);
        } catch {
          return sc;
        }
      }
    }
    return sc;
  }

  const textBlocks = (result.content ?? [])
    .filter(
      (block): block is { type: "text"; text: string } =>
        block.type === "text" && typeof block.text === "string",
    )
    .map((block) => block.text.trim())
    .filter((text) => text.length > 0);

  if (textBlocks.length === 0) {
    if (result.isError) {
      return { ok: false, error: "Tool returned an empty error response." };
    }
    throw new Error("Tool result did not contain structuredContent or text.");
  }

  const combined = textBlocks.length === 1 ? textBlocks[0] : textBlocks.join("\n");
  try {
    return JSON.parse(combined);
  } catch {
    if (result.isError) {
      return { ok: false, error: combined };
    }
    throw new Error(`Expected JSON response from tool, got: ${combined.slice(0, 120)}`);
  }
}

function extractErrorMessage(raw: unknown, fallback: string): string {
  if (typeof raw === "object" && raw !== null && "error" in raw) {
    const msg = (raw as { error?: unknown }).error;
    if (typeof msg === "string" && msg.length > 0) {
      return msg;
    }
  }
  if (typeof raw === "string" && raw.length > 0) {
    return raw;
  }
  return fallback;
}

/**
 * Normalize a local filesystem path or `file://` URI into a valid `file:///...` URI.
 * Returns `null` if the input is empty or not an absolute path / `file://` URI.
 */
export function toFileUri(pathOrFileUri: string): string | null {
  const trimmed = pathOrFileUri.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith("file://")) {
    try {
      return new URL(trimmed).href;
    } catch {
      return null;
    }
  }
  // Windows drive path e.g. C:\Users\...
  if (/^[a-zA-Z]:[\\/]/.test(trimmed)) {
    const normalized = trimmed.replace(/\\/g, "/");
    return encodeURI(`file:///${normalized}`);
  }
  if (trimmed.startsWith("/")) {
    return encodeURI(`file://${trimmed}`);
  }
  return null;
}

function applyHostContext(ctx: McpUiHostContext | undefined): void {
  if (!ctx) {
    return;
  }
  if (ctx.theme) {
    applyDocumentTheme(ctx.theme);
  }
  if (ctx.styles?.variables) {
    applyHostStyleVariables(ctx.styles.variables);
  }
  if (ctx.styles?.css?.fonts) {
    applyHostFonts(ctx.styles.css.fonts);
  }
}

function isMethodNotFoundError(err: unknown): boolean {
  if (typeof err === "object" && err !== null && "code" in err) {
    if ((err as { code?: unknown }).code === -32601) {
      return true;
    }
  }
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes("-32601") || /method not found/i.test(msg);
}

export class KeyManagerAppClient {
  private readonly app: App;
  private handlers: AppLifecycleHandlers = {};
  private connected = false;
  private listenersAttached = false;

  constructor(
    info: { name: string; version: string },
    options: { autoResize?: boolean; app?: App } = {},
  ) {
    this.app =
      options.app ??
      new App(info, {}, { autoResize: options.autoResize ?? true });
  }

  /**
   * Register lifecycle handlers prior to `connect()`.
   * Can also be passed directly into `connect(handlers)`.
   */
  setHandlers(handlers: AppLifecycleHandlers): void {
    this.handlers = { ...this.handlers, ...handlers };
  }

  private attachAppListenersOnce(): void {
    if (this.listenersAttached) {
      return;
    }
    this.listenersAttached = true;

    this.app.ontoolinput = (params) => {
      this.handlers.onToolInput?.(params);
    };
    this.app.ontoolresult = (params) => {
      this.handlers.onToolResult?.(params);
    };
    this.app.ontoolcancelled = (params) => {
      this.handlers.onToolCancelled?.(params);
    };
    this.app.onhostcontextchanged = (ctx) => {
      applyHostContext(ctx);
      this.handlers.onHostContextChanged?.(ctx);
    };
  }

  /**
   * Register all `app.on*` handlers BEFORE calling `app.connect()`, then apply
   * initial host theme and CSS style variables.
   */
  async connect(handlers?: AppLifecycleHandlers): Promise<void> {
    if (handlers) {
      this.setHandlers(handlers);
    }
    this.attachAppListenersOnce();
    await this.app.connect();
    this.connected = true;
    applyHostContext(this.app.getHostContext());
  }

  isConnected(): boolean {
    return this.connected;
  }

  getHostCapabilities(): McpUiHostCapabilities | undefined {
    return this.app.getHostCapabilities();
  }

  getHostContext(): McpUiHostContext | undefined {
    return this.app.getHostContext();
  }

  hasMessageCapability(): boolean {
    return Boolean(this.app.getHostCapabilities()?.message);
  }

  hasUpdateModelContextCapability(): boolean {
    return Boolean(this.app.getHostCapabilities()?.updateModelContext);
  }

  hasServerToolsCapability(): boolean {
    return Boolean(this.app.getHostCapabilities()?.serverTools);
  }

  private async callMutationTool<T extends { ok: boolean }>(
    name: string,
    args: Record<string, unknown>,
    schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  ): Promise<T | { ok: false; error: string }> {
    const result = await this.app.callServerTool({
      name,
      arguments: args,
    });

    const raw = extractToolPayload(result as ToolResultLike);

    if (result.isError) {
      const parsed = schema.safeParse(raw);
      if (parsed.success && !parsed.data.ok) {
        return parsed.data;
      }
      return {
        ok: false,
        error: extractErrorMessage(raw, `Tool '${name}' failed.`),
      };
    }

    return schema.parse(raw);
  }

  async fetchVaultState(): Promise<KmAppStatePayload> {
    const result = await this.app.callServerTool({
      name: "km_app_state",
      arguments: {},
    });
    const raw = extractToolPayload(result as ToolResultLike);

    if (result.isError) {
      throw new Error(extractErrorMessage(raw, "Failed to fetch vault state."));
    }

    const errParsed = ErrorEnvelopeSchema.safeParse(raw);
    if (errParsed.success) {
      throw new Error(errParsed.data.error);
    }

    return KmAppStatePayloadSchema.parse(raw);
  }

  async unlockService(
    service: string,
    options?: UnlockServiceOptions,
  ): Promise<KmAppUnlockPayload>;
  async unlockService(
    service: string,
    password: string,
    ttl?: string,
  ): Promise<KmAppUnlockPayload>;
  async unlockService(
    service: string,
    passwordOrOptions?: string | UnlockServiceOptions,
    ttl?: string,
  ): Promise<KmAppUnlockPayload> {
    if (typeof passwordOrOptions === "string") {
      return this.callMutationTool(
        "km_app_unlock",
        { service, password: passwordOrOptions, ttl: ttl ?? "4h" },
        KmAppUnlockPayloadSchema,
      );
    }
    const opts = passwordOrOptions ?? {};
    const args: Record<string, unknown> = {
      service,
      password: opts.password ?? "",
      ttl: opts.ttl ?? "4h",
      auth_method: opts.authMethod ?? "auto",
    };
    if (opts.slotId) {
      args.slot_id = opts.slotId;
    }
    return this.callMutationTool(
      "km_app_unlock",
      args,
      KmAppUnlockPayloadSchema,
    );
  }

  async lockService(input: LockServiceInput): Promise<KmAppLockPayload> {
    const args: Record<string, unknown> = {};
    if (input.all !== undefined) {
      args.all = input.all;
    }
    if (input.service !== undefined) {
      args.service = input.service;
    }
    return this.callMutationTool("km_app_lock", args, KmAppLockPayloadSchema);
  }

  async addService(input: AddServiceInput): Promise<KmAppMutatePayload> {
    const args: Record<string, unknown> = {
      service: input.service,
      type: input.type,
      description: input.description ?? "",
      ttl: input.ttl ?? "4h",
      env_var: input.env_var ?? "",
      base_url: input.base_url ?? "",
      auth_header: input.auth_header ?? "Authorization",
      auth_prefix: input.auth_prefix ?? "Bearer ",
      key_path: input.key_path ?? "",
      ssh_host: input.ssh_host ?? "",
      unlock_command: input.unlock_command ?? "",
      unlock_immediately: Boolean(input.unlock_immediately),
    };

    if (input.secret_value !== undefined && input.secret_value !== "") {
      args.secret_value = input.secret_value;
    }
    if (input.vault_password !== undefined && input.vault_password !== "") {
      args.vault_password = input.vault_password;
    }
    if (input.auth_method !== undefined) {
      args.auth_method = input.auth_method;
    }
    if (
      input.slot_id !== undefined &&
      input.slot_id !== null &&
      input.slot_id !== ""
    ) {
      args.slot_id = input.slot_id;
    }
    if (input.allowed_commands !== undefined) {
      args.allowed_commands = input.allowed_commands;
    }
    if (input.allow_shell !== undefined) {
      args.allow_shell = input.allow_shell;
    }
    if (input.lock_on_sleep !== undefined) {
      args.lock_on_sleep = input.lock_on_sleep;
    }
    if (input.confirm_each_use !== undefined) {
      args.confirm_each_use = input.confirm_each_use;
    }
    if (input.ssh_managed_in_vault !== undefined) {
      args.ssh_managed_in_vault = input.ssh_managed_in_vault;
    }
    if (input.overwrite !== undefined) {
      args.overwrite = input.overwrite;
    }

    return this.callMutationTool(
      "km_app_add_service",
      args,
      KmAppMutatePayloadSchema,
    );
  }

  async importSecret(input: ImportSecretInput): Promise<KmAppMutatePayload> {
    const args: Record<string, unknown> = {
      service: input.service,
      secret_value: input.secret_value,
      vault_password: input.vault_password ?? "",
      unlock_immediately: Boolean(input.unlock_immediately),
      ttl: input.ttl ?? "4h",
    };
    if (input.auth_method !== undefined) {
      args.auth_method = input.auth_method;
    }
    if (
      input.slot_id !== undefined &&
      input.slot_id !== null &&
      input.slot_id !== ""
    ) {
      args.slot_id = input.slot_id;
    }
    return this.callMutationTool(
      "km_app_import_secret",
      args,
      KmAppMutatePayloadSchema,
    );
  }

  async removeService(
    service: string,
    deleteVaultFile = false,
    options?: RemoveServiceOptions,
  ): Promise<KmAppRemovePayload> {
    const args: Record<string, unknown> = {
      service,
      delete_vault_file: deleteVaultFile,
    };
    if (options?.vault_password) {
      args.vault_password = options.vault_password;
    }
    if (options?.auth_method) {
      args.auth_method = options.auth_method;
    }
    if (options?.slot_id) {
      args.slot_id = options.slot_id;
    }
    return this.callMutationTool(
      "km_app_remove_service",
      args,
      KmAppRemovePayloadSchema,
    );
  }

  async resignManifest(
    masterPassword: string,
  ): Promise<KmAppVaultSessionPayload> {
    return this.callMutationTool(
      "km_app_resign_manifest",
      {
        master_password: masterPassword,
      },
      KmAppVaultSessionPayloadSchema,
    );
  }

  async initVault(input: VaultInitInput): Promise<KmAppVaultInitPayload> {
    const args: Record<string, unknown> = {
      master_password: input.master_password,
    };
    if (input.enroll_slot_type !== undefined && input.enroll_slot_type !== null) {
      args.enroll_slot_type = input.enroll_slot_type;
    }
    if (input.slot_label !== undefined) {
      args.slot_label = input.slot_label;
    }
    if (input.session_mode !== undefined) {
      args.session_mode = input.session_mode;
    }
    if (input.auto_lock_on_system_sleep !== undefined) {
      args.auto_lock_on_system_sleep = input.auto_lock_on_system_sleep;
    }
    return this.callMutationTool(
      "km_app_vault_init",
      args,
      KmAppVaultInitPayloadSchema,
    );
  }

  async migrateVault(
    input: VaultMigrateInput,
  ): Promise<KmAppVaultMigratePayload> {
    const args: Record<string, unknown> = {
      master_password: input.master_password,
    };
    if (input.default_v1_password !== undefined) {
      args.default_v1_password = input.default_v1_password;
    }
    if (input.per_service_passwords !== undefined) {
      args.per_service_passwords = input.per_service_passwords;
    }
    if (input.enroll_slot_type !== undefined && input.enroll_slot_type !== null) {
      args.enroll_slot_type = input.enroll_slot_type;
    }
    if (input.slot_label !== undefined) {
      args.slot_label = input.slot_label;
    }
    if (input.session_mode !== undefined) {
      args.session_mode = input.session_mode;
    }
    return this.callMutationTool(
      "km_app_vault_migrate",
      args,
      KmAppVaultMigratePayloadSchema,
    );
  }

  async manageVaultSession(
    input: VaultSessionInput,
  ): Promise<KmAppVaultSessionPayload> {
    const args: Record<string, unknown> = {
      action: input.action,
    };
    if (input.master_password !== undefined) {
      args.master_password = input.master_password;
    }
    if (input.ttl !== undefined) {
      args.ttl = input.ttl;
    }
    if (input.session_mode !== undefined) {
      args.session_mode = input.session_mode;
    }
    return this.callMutationTool(
      "km_app_vault_session",
      args,
      KmAppVaultSessionPayloadSchema,
    );
  }

  async enrollSlot(input: SlotEnrollInput): Promise<KmAppSlotMutatePayload> {
    const args: Record<string, unknown> = {
      slot_type: input.slot_type,
      master_password: input.master_password,
    };
    if (input.label !== undefined) {
      args.label = input.label;
    }
    if (input.session_mode !== undefined) {
      args.session_mode = input.session_mode;
    }
    return this.callMutationTool(
      "km_app_slot_enroll",
      args,
      KmAppSlotMutatePayloadSchema,
    );
  }

  async revokeSlot(input: SlotRevokeInput): Promise<KmAppSlotMutatePayload> {
    return this.callMutationTool(
      "km_app_slot_revoke",
      {
        slot_id: input.slot_id,
        master_password: input.master_password,
      },
      KmAppSlotMutatePayloadSchema,
    );
  }

  async changeMasterPassword(
    input: ChangeMasterPasswordInput,
  ): Promise<KmAppPasswordChangePayload> {
    return this.callMutationTool(
      "km_app_change_master_password",
      {
        current_password: input.current_password,
        new_password: input.new_password,
      },
      KmAppPasswordChangePayloadSchema,
    );
  }

  async sendMessage(text: string): Promise<HostActionResult> {
    if (!this.hasMessageCapability()) {
      return {
        ok: false,
        error: "Host does not support sending messages on this surface.",
      };
    }
    try {
      const result = await this.app.sendMessage({
        role: "user",
        content: [{ type: "text", text }],
      });
      if (result.isError) {
        return { ok: false, error: "Host rejected the message." };
      }
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async updateModelContext(text: string): Promise<HostActionResult> {
    if (!this.hasUpdateModelContextCapability()) {
      return {
        ok: false,
        error: "Host does not support model context updates on this surface.",
      };
    }
    try {
      await this.app.updateModelContext({
        content: text ? [{ type: "text", text }] : [],
      });
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async toggleAuxPaneFile(pathOrFileUri: string): Promise<ToggleAuxPaneResult> {
    const uri = toFileUri(pathOrFileUri);
    if (!uri) {
      return {
        ok: false,
        error: "Invalid file path or file:// URI.",
      };
    }

    try {
      const req = {
        method: "com.google.antigravity/toggle-aux-pane",
        params: {
          tabType: "fileView",
          uri,
        },
      } as unknown as Parameters<App["request"]>[0];

      const result = await this.app.request(req, ToggleAuxPaneResponseSchema);
      if (result?.isError) {
        return {
          ok: false,
          isError: true,
          error: "Aux pane file view is unavailable on this surface.",
        };
      }
      return { ok: true };
    } catch (err) {
      if (isMethodNotFoundError(err)) {
        return {
          ok: false,
          unsupported: true,
          error: "Host does not support aux pane file view.",
        };
      }
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

export function createKeyManagerClient(
  info: { name: string; version: string },
  options: { autoResize?: boolean; app?: App } = {},
): KeyManagerAppClient {
  return new KeyManagerAppClient(info, options);
}
