import type { App } from "@modelcontextprotocol/ext-apps";
import { describe, expect, it, vi } from "vitest";
import { createKeyManagerClient, extractToolPayload } from "./app-client";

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
    expect(state).toEqual(statePayload);

    stub.callServerTool.mockResolvedValueOnce({
      structuredContent: { result: JSON.stringify(unlockPayload) },
      content: [{ type: "text", text: JSON.stringify(unlockPayload) }],
    });
    const unlocked = await client.unlockService("demo-api", "pw", "4h");
    expect(unlocked).toEqual(unlockPayload);
  });
});
