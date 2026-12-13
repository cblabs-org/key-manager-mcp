import type { App } from "@modelcontextprotocol/ext-apps";
import { describe, expect, it, vi } from "vitest";
import { createKeyManagerClient, extractToolPayload } from "./app-client";
import {
  KmAppStatePayloadSchema,
  OpenVaultPayloadSchema,
  RequestUnlockPayloadSchema,
  RequestUnlockStructuredSchema,
  ServiceSummarySchema,
  VaultSecuritySummarySchema,
  formatRetryTapLabel,
  formatTapSlotShortLabel,
  formatTapUnlockCta,
  formatTapWaitingLabel,
  formatUseTapInsteadLabel,
  getEnrolledAvailableTapSlots,
  resolvePrimaryTapSlot,
  type VaultSecuritySummary,
} from "./types";

interface MockAppStub {
  ontoolinput?: (params: unknown) => void;
  ontoolresult?: (params: unknown) => void;
  ontoolcancelled?: (params: unknown) => void;
  onhostcontextchanged?: (ctx: unknown) => void;
  connect: ReturnType<typeof vi.fn>;
  getHostCapabilities: ReturnType<typeof vi.fn>;
  getHostContext: ReturnType<typeof vi.fn>;
  callServerTool: ReturnType<typeof vi.fn>;
  sendMessage: ReturnType<typeof vi.fn>;
  updateModelContext: ReturnType<typeof vi.fn>;
  request: ReturnType<typeof vi.fn>;
}

function createMockApp(): { stub: MockAppStub; order: string[] } {
  const order: string[] = [];
  const stub: MockAppStub = {
    connect: vi.fn(async () => {
      expect(typeof stub.ontoolinput).toBe("function");
      expect(typeof stub.ontoolresult).toBe("function");
      expect(typeof stub.ontoolcancelled).toBe("function");
      expect(typeof stub.onhostcontextchanged).toBe("function");
      order.push("connect");
    }),
    getHostCapabilities: vi.fn(() => ({
      serverTools: {},
      message: { text: {} },
      updateModelContext: { text: {} },
    })),
    getHostContext: vi.fn(() => undefined),
    callServerTool: vi.fn(),
    sendMessage: vi.fn(async () => ({})),
    updateModelContext: vi.fn(async () => ({})),
    request: vi.fn(async () => ({})),
  };
  return { stub, order };
}

describe("KeyManagerAppClient", () => {
  it("registers all lifecycle handlers before calling app.connect()", async () => {
    const { stub, order } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.1.0" },
      { app: stub as unknown as App },
    );

    const onToolResult = vi.fn();
    await client.connect({ onToolResult });

    expect(order).toEqual(["connect"]);
    expect(client.isConnected()).toBe(true);
    expect(client.hasMessageCapability()).toBe(true);
    expect(client.hasUpdateModelContextCapability()).toBe(true);
    expect(client.hasServerToolsCapability()).toBe(true);

    stub.ontoolresult?.({ structuredContent: { ok: true } });
    expect(onToolResult).toHaveBeenCalledWith({
      structuredContent: { ok: true },
    });
  });

  it("gates sendMessage and updateModelContext on host capabilities", async () => {
    const { stub } = createMockApp();
    stub.getHostCapabilities.mockReturnValue({ serverTools: {} });
    const client = createKeyManagerClient(
      { name: "test", version: "0.1.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    expect(client.hasMessageCapability()).toBe(false);
    expect(client.hasUpdateModelContextCapability()).toBe(false);

    const msgRes = await client.sendMessage("hello");
    expect(msgRes.ok).toBe(false);
    expect(stub.sendMessage).not.toHaveBeenCalled();

    const ctxRes = await client.updateModelContext("context");
    expect(ctxRes.ok).toBe(false);
    expect(stub.updateModelContext).not.toHaveBeenCalled();
  });

  it("parses km_app_* text JSON responses and handles isError & addService empty auth_prefix", async () => {
    const { stub } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.1.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            services: [],
            audit_log: [],
            manifest_path: "/Users/test/.key-manager/manifest.yaml",
            unlocked_count: 0,
            total_count: 0,
          }),
        },
      ],
    });
    const state = await client.fetchVaultState();
    expect(state.manifest_path).toBe("/Users/test/.key-manager/manifest.yaml");

    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: false,
            error: "UI client required.",
          }),
        },
      ],
    });
    await expect(client.fetchVaultState()).rejects.toThrow("UI client required.");

    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            entry: {
              service: "custom-api",
              type: "secret",
              status: "locked",
              has_vault_file: false,
            },
          }),
        },
      ],
    });
    await client.addService({
      service: "custom-api",
      type: "secret",
      base_url: "https://api.example.com",
      auth_header: "X-API-Key",
      auth_prefix: "",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_add_service",
      arguments: expect.objectContaining({
        service: "custom-api",
        auth_header: "X-API-Key",
        auth_prefix: "",
      }),
    });
    const lastArgs = stub.callServerTool.mock.calls.at(-1)?.[0] as {
      arguments: Record<string, unknown>;
    };
    expect("secret_value" in lastArgs.arguments).toBe(false);
    expect("vault_password" in lastArgs.arguments).toBe(false);
  });

  it("handles toggleAuxPaneFile success, isError, and -32601 unsupported errors", async () => {
    const { stub } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.1.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    stub.request.mockResolvedValueOnce({});
    expect(
      await client.toggleAuxPaneFile("/Users/test/.key-manager/manifest.yaml"),
    ).toEqual({ ok: true });
    expect(stub.request).toHaveBeenCalledWith(
      {
        method: "com.google.antigravity/toggle-aux-pane",
        params: {
          tabType: "fileView",
          uri: "file:///Users/test/.key-manager/manifest.yaml",
        },
      },
      expect.anything(),
    );

    stub.request.mockResolvedValueOnce({ isError: true });
    expect(
      await client.toggleAuxPaneFile("/Users/test/.key-manager/manifest.yaml"),
    ).toMatchObject({ ok: false, isError: true });

    stub.request.mockRejectedValueOnce(
      Object.assign(new Error("Method not found"), { code: -32601 }),
    );
    expect(
      await client.toggleAuxPaneFile("/Users/test/.key-manager/manifest.yaml"),
    ).toMatchObject({ ok: false, unsupported: true });

    expect(await client.toggleAuxPaneFile("relative/path.yaml")).toMatchObject({
      ok: false,
    });
  });

  it("defensively unwraps mcp v2.x { result: '<json>' } structuredContent envelopes", async () => {
    const statePayload = {
      services: [],
      audit_log: [],
      manifest_path: "/Users/test/.key-manager/manifest.yaml",
      unlocked_count: 0,
      total_count: 0,
    };
    expect(
      extractToolPayload({
        structuredContent: { result: JSON.stringify(statePayload) },
      }),
    ).toEqual(statePayload);

    const unlockPayload = {
      ok: true,
      entry: {
        service: "demo-api",
        type: "secret",
        description: "",
        status: "unlocked",
        default_ttl: "4h",
        has_vault_file: true,
      },
    };
    expect(
      extractToolPayload({
        structuredContent: { result: JSON.stringify(unlockPayload) },
      }),
    ).toEqual(unlockPayload);

    // Preserves normal structuredContent and falls back gracefully on non-JSON { result: "..." }
    expect(
      extractToolPayload({ structuredContent: { result: "not-json" } }),
    ).toEqual({ result: "not-json" });
    expect(
      extractToolPayload({ structuredContent: { result: '{"a":1}', extra: true } }),
    ).toEqual({ result: '{"a":1}', extra: true });
    expect(
      extractToolPayload({ structuredContent: { ok: true } }),
    ).toEqual({ ok: true });

    // End-to-end through fetchVaultState() and unlockService()
    const { stub } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.1.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    stub.callServerTool.mockResolvedValueOnce({
      structuredContent: { result: JSON.stringify(statePayload) },
      content: [{ type: "text", text: JSON.stringify(statePayload) }],
    });
    const state = await client.fetchVaultState();
    expect(state).toEqual({ ...statePayload, manifest_yaml: "" });

    stub.callServerTool.mockResolvedValueOnce({
      structuredContent: { result: JSON.stringify(unlockPayload) },
      content: [{ type: "text", text: JSON.stringify(unlockPayload) }],
    });
    const unlocked = await client.unlockService("demo-api", "pw", "4h");
    expect(unlocked).toEqual(unlockPayload);
  });

  it("supports v2 tap unlockService options and preserves legacy positional wire payload", async () => {
    const { stub } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.2.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    const okResponse = {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            entry: {
              service: "openai",
              type: "secret",
              status: "unlocked",
              has_vault_file: true,
              vault_format: "v2",
            },
          }),
        },
      ],
    };

    // Legacy positional call keeps exact v1 wire shape (no auth_method / slot_id)
    stub.callServerTool.mockResolvedValueOnce(okResponse);
    await client.unlockService("openai", "legacy-pass", "2h");
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_unlock",
      arguments: {
        service: "openai",
        password: "legacy-pass",
        ttl: "2h",
      },
    });

    // V2 tap call with explicit slotId and no password
    stub.callServerTool.mockResolvedValueOnce(okResponse);
    await client.unlockService("openai", {
      authMethod: "tap",
      slotId: "macos-touchid",
      ttl: "8h",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_unlock",
      arguments: {
        service: "openai",
        password: "",
        ttl: "8h",
        auth_method: "tap",
        slot_id: "macos-touchid",
      },
    });

    // V2 default auto call with omitted options
    stub.callServerTool.mockResolvedValueOnce(okResponse);
    await client.unlockService("openai");
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_unlock",
      arguments: {
        service: "openai",
        password: "",
        ttl: "4h",
        auth_method: "auto",
      },
    });

    // Cancelled / session_sealed error payloads preserved
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: false,
            error: "Vault session is sealed. Unseal with Master Password first.",
            session_sealed: true,
          }),
        },
      ],
    });
    const sealedRes = await client.unlockService("openai", { authMethod: "tap" });
    expect(sealedRes).toMatchObject({
      ok: false,
      session_sealed: true,
    });
  });

  it("supports passwordless v2 importSecret and v2 policy fields on addService", async () => {
    const { stub } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.2.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    const mutateOk = {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            entry: {
              service: "prod-ssh",
              type: "ssh",
              status: "unlocked",
              has_vault_file: true,
              vault_format: "v2",
              allowed_commands: ["git", "kubectl"],
              allow_shell: false,
              lock_on_sleep: true,
              confirm_each_use: true,
              ssh_managed_in_vault: true,
            },
          }),
        },
      ],
    };

    stub.callServerTool.mockResolvedValueOnce(mutateOk);
    await client.importSecret({
      service: "prod-ssh",
      secret_value: "super-secret-value",
      auth_method: "tap",
      slot_id: "fido2-titan-1",
      unlock_immediately: true,
      ttl: "1h",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_import_secret",
      arguments: {
        service: "prod-ssh",
        secret_value: "super-secret-value",
        vault_password: "",
        unlock_immediately: true,
        ttl: "1h",
        auth_method: "tap",
        slot_id: "fido2-titan-1",
      },
    });

    stub.callServerTool.mockResolvedValueOnce(mutateOk);
    await client.addService({
      service: "prod-ssh",
      type: "ssh",
      ssh_host: "prod.example.com",
      secret_value: "-----BEGIN OPENSSH PRIVATE KEY-----",
      auth_method: "tap",
      slot_id: "macos-touchid",
      allowed_commands: ["git", "kubectl"],
      allow_shell: false,
      lock_on_sleep: true,
      confirm_each_use: true,
      ssh_managed_in_vault: true,
      unlock_immediately: true,
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_add_service",
      arguments: expect.objectContaining({
        service: "prod-ssh",
        type: "ssh",
        auth_method: "tap",
        slot_id: "macos-touchid",
        allowed_commands: ["git", "kubectl"],
        allow_shell: false,
        lock_on_sleep: true,
        confirm_each_use: true,
        ssh_managed_in_vault: true,
        unlock_immediately: true,
      }),
    });
  });

  it("calls Vault v2 lifecycle and slot management tools with typed payloads", async () => {
    const { stub } = createMockApp();
    const client = createKeyManagerClient(
      { name: "test", version: "0.2.0" },
      { app: stub as unknown as App },
    );
    await client.connect();

    const sampleSecurity: VaultSecuritySummary = {
      vault_version: "v2",
      vault_id: "11111111-2222-3333-4444-555555555555",
      legacy_v1_services: [],
      session_mode: "keychain_plus_tap",
      session_unsealed: true,
      session_expires_at: null,
      auto_lock_on_system_sleep: true,
      default_tap_slot_id: "macos-touchid",
      providers: [
        {
          slot_type: "macos_touchid",
          available: true,
          label: "Touch ID",
          enforces_user_presence: true,
          detail: "Touch ID ready",
        },
      ],
      slots: [
        {
          slot_id: "master-password",
          slot_type: "password",
          label: "Master Password",
          created_at: "2026-12-10T00:00:00Z",
        },
        {
          slot_id: "macos-touchid",
          slot_type: "macos_touchid",
          label: "Mac Touch ID",
          created_at: "2026-12-10T00:01:00Z",
        },
      ],
    };

    // initVault
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: true, vault_security: sampleSecurity }),
        },
      ],
    });
    const initRes = await client.initVault({
      master_password: "correct horse battery staple",
      enroll_slot_type: "macos_touchid",
      slot_label: "Mac Touch ID",
      session_mode: "keychain_plus_tap",
      auto_lock_on_system_sleep: true,
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_vault_init",
      arguments: {
        master_password: "correct horse battery staple",
        enroll_slot_type: "macos_touchid",
        slot_label: "Mac Touch ID",
        session_mode: "keychain_plus_tap",
        auto_lock_on_system_sleep: true,
      },
    });
    expect(initRes.ok).toBe(true);
    if (initRes.ok) {
      expect(initRes.vault_security?.vault_version).toBe("v2");
    }

    // migrateVault success (normalizes backend `migrated` -> `migrated_services`)
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            migrated: ["openai", "stripe"],
            already_v2: [],
            vault_security: sampleSecurity,
          }),
        },
      ],
    });
    const migrateOk = await client.migrateVault({
      master_password: "new-master",
      default_v1_password: "old-shared-password",
      per_service_passwords: { stripe: "stripe-only-pass" },
      enroll_slot_type: "macos_touchid",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_vault_migrate",
      arguments: {
        master_password: "new-master",
        default_v1_password: "old-shared-password",
        per_service_passwords: { stripe: "stripe-only-pass" },
        enroll_slot_type: "macos_touchid",
      },
    });
    expect(migrateOk.ok).toBe(true);
    if (migrateOk.ok) {
      expect(migrateOk.migrated_services).toEqual(["openai", "stripe"]);
    }

    // migrateVault error with failed_services (both `failed` and `failed_services`)
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: false,
            error: "Failed to decrypt one or more legacy v1 services.",
            failed: { stripe: "Wrong password" },
          }),
        },
      ],
    });
    const migrateFail = await client.migrateVault({
      master_password: "new-master",
      default_v1_password: "wrong",
    });
    expect(migrateFail).toMatchObject({
      ok: false,
      failed_services: { stripe: "Wrong password" },
    });

    // manageVaultSession (unseal, seal, set_mode)
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: true, vault_security: sampleSecurity }),
        },
      ],
    });
    await client.manageVaultSession({
      action: "unseal",
      master_password: "pw",
      ttl: "8h",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_vault_session",
      arguments: { action: "unseal", master_password: "pw", ttl: "8h" },
    });

    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: true, vault_security: sampleSecurity }),
        },
      ],
    });
    await client.manageVaultSession({ action: "seal" });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_vault_session",
      arguments: { action: "seal" },
    });

    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: true, vault_security: sampleSecurity }),
        },
      ],
    });
    await client.manageVaultSession({
      action: "set_mode",
      master_password: "pw",
      session_mode: "password_session_plus_tap",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_vault_session",
      arguments: {
        action: "set_mode",
        master_password: "pw",
        session_mode: "password_session_plus_tap",
      },
    });

    // enrollSlot
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            slot: {
              slot_id: "fido2-titan-1",
              slot_type: "fido2_hmac",
              label: "Google Titan Primary",
              created_at: "2026-12-10T01:00:00Z",
            },
            vault_security: sampleSecurity,
          }),
        },
      ],
    });
    const enrollRes = await client.enrollSlot({
      slot_type: "fido2_hmac",
      master_password: "pw",
      label: "Google Titan Primary",
      session_mode: "keychain_plus_tap",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_slot_enroll",
      arguments: {
        slot_type: "fido2_hmac",
        master_password: "pw",
        label: "Google Titan Primary",
        session_mode: "keychain_plus_tap",
      },
    });
    expect(enrollRes.ok).toBe(true);
    if (enrollRes.ok) {
      expect(enrollRes.slot?.slot_id).toBe("fido2-titan-1");
    }

    // revokeSlot (normalizes backend `revoked_slot_id` -> `removed_slot_id`)
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            revoked_slot_id: "fido2-titan-1",
            vault_security: sampleSecurity,
          }),
        },
      ],
    });
    const revokeRes = await client.revokeSlot({
      slot_id: "fido2-titan-1",
      master_password: "pw",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_slot_revoke",
      arguments: {
        slot_id: "fido2-titan-1",
        master_password: "pw",
      },
    });
    expect(revokeRes.ok).toBe(true);
    if (revokeRes.ok) {
      expect(revokeRes.removed_slot_id).toBe("fido2-titan-1");
    }

    // changeMasterPassword
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            vault_security: sampleSecurity,
          }),
        },
      ],
    });
    const pwRes = await client.changeMasterPassword({
      current_password: "old",
      new_password: "new",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_change_master_password",
      arguments: {
        current_password: "old",
        new_password: "new",
      },
    });
    expect(pwRes.ok).toBe(true);

    // removeService with Vault v2 auth options
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({
            ok: true,
            service: "github",
            deleted_vault_file: true,
          }),
        },
      ],
    });
    const remRes = await client.removeService("github", true, {
      auth_method: "password",
      vault_password: "new",
    });
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_remove_service",
      arguments: {
        service: "github",
        delete_vault_file: true,
        vault_password: "new",
        auth_method: "password",
      },
    });
    expect(remRes.ok).toBe(true);

    // resignManifest
    stub.callServerTool.mockResolvedValueOnce({
      content: [
        {
          type: "text",
          text: JSON.stringify({ ok: true, vault_security: sampleSecurity }),
        },
      ],
    });
    const resignRes = await client.resignManifest("new");
    expect(stub.callServerTool).toHaveBeenLastCalledWith({
      name: "km_app_resign_manifest",
      arguments: { master_password: "new" },
    });
    expect(resignRes.ok).toBe(true);
  });
});

describe("Vault v2 Zod schemas and presence-slot helpers", () => {
  it("parses legacy v1 payloads without v2 fields and full v2 payloads cleanly", () => {
    // Legacy v1 ServiceSummary omits v2 keys
    const legacySvc = ServiceSummarySchema.parse({
      service: "legacy-api",
      type: "secret",
      status: "locked",
    });
    expect(legacySvc.vault_format).toBeUndefined();
    expect("vault_format" in legacySvc).toBe(false);

    // Full v2 ServiceSummary
    const v2Svc = ServiceSummarySchema.parse({
      service: "v2-api",
      type: "secret",
      status: "unlocked",
      has_vault_file: true,
      vault_format: "v2",
      allowed_commands: ["curl"],
      allow_shell: false,
      lock_on_sleep: true,
      confirm_each_use: true,
      ssh_managed_in_vault: false,
    });
    expect(v2Svc.vault_format).toBe("v2");
    expect(v2Svc.allowed_commands).toEqual(["curl"]);
    expect(v2Svc.lock_on_sleep).toBe(true);
    expect(v2Svc.confirm_each_use).toBe(true);

    // VaultSecuritySummary defaults
    const minimalSec = VaultSecuritySummarySchema.parse({
      vault_version: "uninitialized",
    });
    expect(minimalSec).toEqual({
      vault_version: "uninitialized",
      vault_id: null,
      legacy_v1_services: [],
      session_mode: "keychain_plus_tap",
      session_unsealed: true,
      session_expires_at: null,
      auto_lock_on_system_sleep: true,
      default_tap_slot_id: null,
      providers: [],
      slots: [],
    });

    // KmAppStatePayload & OpenVaultPayload with and without vault_security
    const legacyState = KmAppStatePayloadSchema.parse({
      services: [],
      unlocked_count: 0,
      total_count: 0,
    });
    expect(legacyState.vault_security).toBeUndefined();
    expect(legacyState.manifest_yaml).toBe("");

    const v2OpenVault = OpenVaultPayloadSchema.parse({
      services: [v2Svc],
      unlocked_count: 1,
      total_count: 1,
      manifest_yaml: "services:\n  v2-api:\n    type: secret\n",
      vault_security: minimalSec,
      filter: "all",
    });
    expect(v2OpenVault.vault_security?.vault_version).toBe("uninitialized");
    expect(v2OpenVault.manifest_yaml).toContain("v2-api");

    // RequestUnlockPayload / RequestUnlockStructuredSchema alias
    expect(RequestUnlockStructuredSchema).toBe(RequestUnlockPayloadSchema);
    const lockedReq = RequestUnlockStructuredSchema.parse({
      state: "locked",
      service: "v2-api",
      requested_ttl: "4h",
      entry: v2Svc,
      vault_security: minimalSec,
    });
    expect(lockedReq.state).toBe("locked");
    if (lockedReq.state === "locked") {
      expect(lockedReq.vault_security?.vault_version).toBe("uninitialized");
    }

    const unknownReq = RequestUnlockStructuredSchema.parse({
      state: "unknown",
      service: "new-svc",
      vault_security: null,
    });
    expect(unknownReq.state).toBe("unknown");
    if (unknownReq.state === "unknown") {
      expect(unknownReq.vault_security).toBeUndefined();
    }
  });

  it("filters available presence tap slots, resolves primary slot, and formats CTAs", () => {
    const security: VaultSecuritySummary = {
      vault_version: "v2",
      vault_id: "vault-123",
      legacy_v1_services: [],
      session_mode: "keychain_plus_tap",
      session_unsealed: true,
      session_expires_at: null,
      auto_lock_on_system_sleep: true,
      default_tap_slot_id: "fido2-titan-1",
      providers: [
        {
          slot_type: "macos_touchid",
          available: true,
          label: "Touch ID",
          enforces_user_presence: true,
          detail: "Ready",
        },
        {
          slot_type: "fido2_hmac",
          available: true,
          label: "FIDO2 Security Key",
          enforces_user_presence: true,
          detail: "2 keys detected",
        },
        {
          slot_type: "windows_hello",
          available: false,
          label: "Windows Hello",
          enforces_user_presence: true,
          detail: "Unavailable on macOS",
        },
        {
          slot_type: "fake_non_presence",
          available: true,
          label: "Silent Keychain",
          enforces_user_presence: false,
          detail: "Does not enforce presence",
        },
      ],
      slots: [
        {
          slot_id: "master-password",
          slot_type: "password",
          label: "Master Password",
          created_at: "",
        },
        {
          slot_id: "macos-touchid",
          slot_type: "macos_touchid",
          label: "Mac Touch ID",
          created_at: "",
        },
        {
          slot_id: "fido2-titan-1",
          slot_type: "fido2_hmac",
          label: "Google Titan Primary",
          created_at: "",
        },
        {
          slot_id: "fido2-titan-2",
          slot_type: "fido2_hmac",
          label: "FIDO2 Security Key",
          created_at: "",
        },
        {
          slot_id: "win-hello",
          slot_type: "windows_hello",
          label: "Windows Hello",
          created_at: "",
        },
      ],
    };

    const available = getEnrolledAvailableTapSlots(security);
    expect(available.map((s) => s.slot_id)).toEqual([
      "macos-touchid",
      "fido2-titan-1",
      "fido2-titan-2",
    ]);

    // Resolves preferredSlotId > default_tap_slot_id > first available
    expect(resolvePrimaryTapSlot(security, "macos-touchid")?.slot_id).toBe(
      "macos-touchid",
    );
    expect(resolvePrimaryTapSlot(security)?.slot_id).toBe("fido2-titan-1");
    expect(
      resolvePrimaryTapSlot({ ...security, default_tap_slot_id: "win-hello" })
        ?.slot_id,
    ).toBe("macos-touchid");
    expect(resolvePrimaryTapSlot(null)).toBeNull();
    expect(
      getEnrolledAvailableTapSlots({
        ...security,
        providers: security.providers.map((p) => ({
          ...p,
          enforces_user_presence: false,
        })),
      }),
    ).toEqual([]);

    // CTA formatting
    expect(
      formatTapUnlockCta({
        slot_id: "macos-touchid",
        slot_type: "macos_touchid",
        label: "Mac Touch ID",
        created_at: "",
      }),
    ).toBe("Unlock with Touch ID");
    expect(
      formatTapUnlockCta(
        {
          slot_id: "macos-touchid",
          slot_type: "macos_touchid",
          label: "Mac Touch ID",
          created_at: "",
        },
        "extend",
      ),
    ).toBe("Extend with Touch ID");
    expect(
      formatTapUnlockCta(
        {
          slot_id: "macos-touchid",
          slot_type: "macos_touchid",
          label: "Mac Touch ID",
          created_at: "",
        },
        "encrypt",
      ),
    ).toBe("Encrypt with Touch ID");

    expect(
      formatTapUnlockCta({
        slot_id: "fido2-titan-1",
        slot_type: "fido2_hmac",
        label: "Google Titan Primary",
        created_at: "",
      }),
    ).toBe("Tap Google Titan Primary");
    expect(
      formatTapUnlockCta({
        slot_id: "fido2-titan-2",
        slot_type: "fido2_hmac",
        label: "FIDO2 Security Key",
        created_at: "",
      }),
    ).toBe("Tap Security Key");
    expect(
      formatTapUnlockCta(
        {
          slot_id: "fido2-titan-1",
          slot_type: "fido2_hmac",
          label: "Google Titan Primary",
          created_at: "",
        },
        "extend",
      ),
    ).toBe("Extend with Google Titan Primary");

    expect(
      formatTapUnlockCta({
        slot_id: "win-hello",
        slot_type: "windows_hello",
        label: "Windows Hello",
        created_at: "",
      }),
    ).toBe("Unlock with Windows Hello");
  });

  it("formats shared presence-tap short, waiting, retry, and switch-back labels", () => {
    const touchIdSlot = {
      slot_id: "macos-touchid",
      slot_type: "macos_touchid" as const,
      label: "MacBook Touch ID",
      created_at: "",
    };
    const namedFidoSlot = {
      slot_id: "fido2-titan-1",
      slot_type: "fido2_hmac" as const,
      label: "Titan USB-C Primary",
      created_at: "",
    };
    const genericFidoSlot = {
      slot_id: "fido2-generic",
      slot_type: "fido2_hmac" as const,
      label: "FIDO2 Security Key",
      created_at: "",
    };
    const emptyFidoSlot = {
      slot_id: "fido2-empty",
      slot_type: "fido2_hmac" as const,
      label: "   ",
      created_at: "",
    };
    const winHelloSlot = {
      slot_id: "win-hello",
      slot_type: "windows_hello" as const,
      label: "Windows Hello",
      created_at: "",
    };
    const fallbackSlot = {
      slot_id: "pw-1",
      slot_type: "password" as const,
      label: "Master Password",
      created_at: "",
    };

    // Short labels
    expect(formatTapSlotShortLabel(touchIdSlot)).toBe("Touch ID");
    expect(formatTapSlotShortLabel(namedFidoSlot)).toBe("Titan USB-C Primary");
    expect(formatTapSlotShortLabel(genericFidoSlot)).toBe("Security Key");
    expect(formatTapSlotShortLabel(emptyFidoSlot)).toBe("Security Key");
    expect(formatTapSlotShortLabel(winHelloSlot)).toBe("Windows Hello");
    expect(formatTapSlotShortLabel(fallbackSlot)).toBe("Master Password");
    expect(formatTapSlotShortLabel(null)).toBe("tap unlock");

    // Waiting labels
    expect(formatTapWaitingLabel(touchIdSlot)).toBe("Waiting for Touch ID...");
    expect(formatTapWaitingLabel(namedFidoSlot)).toBe(
      "Touch your security key...",
    );
    expect(formatTapWaitingLabel(genericFidoSlot)).toBe(
      "Touch your security key...",
    );
    expect(formatTapWaitingLabel(winHelloSlot)).toBe(
      "Waiting for Windows Hello...",
    );
    expect(formatTapWaitingLabel(fallbackSlot)).toBe(
      "Waiting for verification...",
    );
    expect(formatTapWaitingLabel(null)).toBe("Waiting for verification...");

    // Retry labels
    expect(formatRetryTapLabel(touchIdSlot)).toBe("Retry Touch ID");
    expect(formatRetryTapLabel(namedFidoSlot)).toBe(
      "Retry Titan USB-C Primary",
    );
    expect(formatRetryTapLabel(genericFidoSlot)).toBe("Retry Security Key");
    expect(formatRetryTapLabel(winHelloSlot)).toBe("Retry Windows Hello");
    expect(formatRetryTapLabel(null)).toBe("Retry tap unlock");

    // Use-instead labels
    expect(formatUseTapInsteadLabel(touchIdSlot)).toBe("Use Touch ID instead");
    expect(formatUseTapInsteadLabel(namedFidoSlot)).toBe(
      "Use Titan USB-C Primary instead",
    );
    expect(formatUseTapInsteadLabel(genericFidoSlot)).toBe(
      "Use Security Key instead",
    );
    expect(formatUseTapInsteadLabel(winHelloSlot)).toBe(
      "Use Windows Hello instead",
    );
    expect(formatUseTapInsteadLabel(null)).toBe("Use tap unlock instead");
  });
});
