import { describe, expect, it } from "vitest";
import type {
  AuditEvent,
  KmAppStatePayload,
  OpenVaultPayload,
  ServiceSummary,
} from "../shared/types";
import {
  buildCliUnlockCommand,
  buildNotifyAgentMessage,
  buildPinContextText,
  collectAuditServiceOptions,
  createInitialVaultState,
  filterAuditEvents,
  filterServices,
  getCooldownRemainingSeconds,
  matchesServiceFilter,
  mergeVaultPayload,
  resolveEffectiveTtl,
  resolveFilterInitialization,
  resolveInitialTtlSelection,
  validateAddServiceForm,
  validateImportSecretForm,
  type AddServiceFormValues,
} from "./state";

function makeService(overrides: Partial<ServiceSummary> = {}): ServiceSummary {
  const serviceName = overrides.service ?? "hermes";
  const defaultTtl = overrides.default_ttl ?? "4h";
  return {
    service: serviceName,
    type: "secret",
    description: "Hermes daemon API",
    status: "locked",
    ttl_remaining: null,
    ttl_seconds: null,
    loaded_at: null,
    expires_at: null,
    default_ttl: defaultTtl,
    env_var: "HERMES_API_KEY",
    base_url: "http://192.168.51.2:8642",
    auth_header: "Authorization",
    ssh_host: null,
    key_path: null,
    unlock_command: null,
    has_vault_file: true,
    cli_unlock_command: `key-manager unlock ${serviceName} ${defaultTtl}`,
    ...overrides,
  };
}

function makeBaseAddForm(
  overrides: Partial<AddServiceFormValues> = {},
): AddServiceFormValues {
  return {
    service: "openai",
    type: "secret",
    description: "OpenAI API",
    ttlPreset: "4h",
    customTtl: "",
    envVar: "OPENAI_API_KEY",
    baseUrl: "https://api.openai.com",
    authHeader: "Authorization",
    authPrefix: "Bearer ",
    keyPath: "",
    sshHost: "",
    unlockCommand: "",
    secretValue: "",
    vaultPassword: "",
    unlockImmediately: false,
    ...overrides,
  };
}

describe("Filter initialization, pills, and service search", () => {
  it("initializes filter pills case-insensitively and falls back to search input", () => {
    expect(resolveFilterInitialization(undefined)).toEqual({
      pill: "all",
      searchQuery: "",
    });
    expect(resolveFilterInitialization(null)).toEqual({
      pill: "all",
      searchQuery: "",
    });
    expect(resolveFilterInitialization("  ")).toEqual({
      pill: "all",
      searchQuery: "",
    });
    expect(resolveFilterInitialization("UNLOCKED")).toEqual({
      pill: "unlocked",
      searchQuery: "",
    });
    expect(resolveFilterInitialization(" Locked ")).toEqual({
      pill: "locked",
      searchQuery: "",
    });
    expect(resolveFilterInitialization("Secret")).toEqual({
      pill: "secret",
      searchQuery: "",
    });
    expect(resolveFilterInitialization("SSH")).toEqual({
      pill: "ssh",
      searchQuery: "",
    });
    expect(resolveFilterInitialization("oAuTh")).toEqual({
      pill: "oauth",
      searchQuery: "",
    });
    expect(resolveFilterInitialization("ALL")).toEqual({
      pill: "all",
      searchQuery: "",
    });

    // Non-pill text falls back to search input under "all"
    expect(resolveFilterInitialization("hermes")).toEqual({
      pill: "all",
      searchQuery: "hermes",
    });
    expect(resolveFilterInitialization("  prod-ssh  ")).toEqual({
      pill: "all",
      searchQuery: "prod-ssh",
    });
  });

  it("matches services across status/type pills and metadata search fields", () => {
    const secretUnlocked = makeService({
      service: "hermes",
      type: "secret",
      status: "unlocked",
      description: "Internal daemon",
      env_var: "HERMES_TOKEN",
      base_url: "https://hermes.local",
    });
    const sshLocked = makeService({
      service: "prod-box",
      type: "ssh",
      status: "locked",
      description: "Production deploy key",
      env_var: null,
      base_url: null,
      ssh_host: "copperdock.internal",
      key_path: "~/.ssh/id_ed25519",
      has_vault_file: false,
    });
    const oauthSvc = makeService({
      service: "gcp",
      type: "oauth",
      status: "locked",
      description: "Google Cloud ADC",
      env_var: null,
      base_url: null,
      unlock_command: "gcloud auth application-default login",
      has_vault_file: false,
    });

    const all = [secretUnlocked, sshLocked, oauthSvc];

    expect(filterServices(all, "all", "").map((s) => s.service)).toEqual([
      "hermes",
      "prod-box",
      "gcp",
    ]);
    expect(filterServices(all, "unlocked", "").map((s) => s.service)).toEqual([
      "hermes",
    ]);
    expect(filterServices(all, "locked", "").map((s) => s.service)).toEqual([
      "prod-box",
      "gcp",
    ]);
    expect(filterServices(all, "secret", "").map((s) => s.service)).toEqual([
      "hermes",
    ]);
    expect(filterServices(all, "ssh", "").map((s) => s.service)).toEqual([
      "prod-box",
    ]);
    expect(filterServices(all, "oauth", "").map((s) => s.service)).toEqual([
      "gcp",
    ]);

    // Search matches service, description, env_var, base_url, ssh_host
    expect(matchesServiceFilter(secretUnlocked, "all", "HERMES_TOKEN")).toBe(
      true,
    );
    expect(matchesServiceFilter(secretUnlocked, "all", "hermes.local")).toBe(
      true,
    );
    expect(matchesServiceFilter(secretUnlocked, "all", "daemon")).toBe(true);
    expect(matchesServiceFilter(sshLocked, "all", "copperdock")).toBe(true);
    expect(matchesServiceFilter(sshLocked, "unlocked", "copperdock")).toBe(
      false,
    );
    expect(matchesServiceFilter(oauthSvc, "oauth", "google")).toBe(true);
  });
});

describe("TTL resolution and Add/Import wizard validation", () => {
  it("resolves preset vs custom default TTL selections", () => {
    expect(resolveInitialTtlSelection("1h")).toEqual({
      ttlPreset: "1h",
      customTtl: "",
    });
    expect(resolveInitialTtlSelection("2h30m")).toEqual({
      ttlPreset: "custom",
      customTtl: "2h30m",
    });
    expect(resolveInitialTtlSelection("")).toEqual({
      ttlPreset: "4h",
      customTtl: "",
    });
    expect(resolveInitialTtlSelection("invalid")).toEqual({
      ttlPreset: "4h",
      customTtl: "",
    });

    expect(resolveEffectiveTtl("30m", "")).toEqual({
      valid: true,
      ttl: "30m",
    });
    expect(resolveEffectiveTtl("custom", "45m")).toEqual({
      valid: true,
      ttl: "45m",
    });
    expect(resolveEffectiveTtl("custom", "0m").valid).toBe(false);
    expect(resolveEffectiveTtl("custom", "   ").valid).toBe(false);
  });

  it("validates service slug, URL, and Add wizard secret/password coupling", () => {
    const badSlug = validateAddServiceForm(
      makeBaseAddForm({ service: "../escape" }),
    );
    expect(badSlug.ok).toBe(false);
    if (!badSlug.ok) {
      expect(badSlug.fieldErrors.service).toBeDefined();
    }

    const badUrl = validateAddServiceForm(
      makeBaseAddForm({ baseUrl: "ftp://example.com" }),
    );
    expect(badUrl.ok).toBe(false);
    if (!badUrl.ok) {
      expect(badUrl.fieldErrors.baseUrl).toBeDefined();
    }

    const missingVaultPw = validateAddServiceForm(
      makeBaseAddForm({
        secretValue: "sk-1234",
        vaultPassword: "",
      }),
    );
    expect(missingVaultPw.ok).toBe(false);
    if (!missingVaultPw.ok) {
      expect(missingVaultPw.fieldErrors.vaultPassword).toBeDefined();
    }

    const missingSecretForPw = validateAddServiceForm(
      makeBaseAddForm({
        secretValue: "",
        vaultPassword: "master-password",
      }),
    );
    expect(missingSecretForPw.ok).toBe(false);
    if (!missingSecretForPw.ok) {
      expect(missingSecretForPw.fieldErrors.secretValue).toBeDefined();
    }

    const unlockImmediatelyWithoutSecret = validateAddServiceForm(
      makeBaseAddForm({
        secretValue: "",
        vaultPassword: "",
        unlockImmediately: true,
      }),
    );
    expect(unlockImmediatelyWithoutSecret.ok).toBe(false);
    if (!unlockImmediatelyWithoutSecret.ok) {
      expect(unlockImmediatelyWithoutSecret.fieldErrors.secretValue).toBeDefined();
      expect(
        unlockImmediatelyWithoutSecret.fieldErrors.vaultPassword,
      ).toBeDefined();
    }

    // Valid secret with empty auth_prefix and inline encryption + unlock
    const validSecret = validateAddServiceForm(
      makeBaseAddForm({
        authHeader: "X-API-Key",
        authPrefix: "",
        secretValue: "sk-live-secret",
        vaultPassword: "pw",
        unlockImmediately: true,
      }),
    );
    expect(validSecret.ok).toBe(true);
    if (validSecret.ok) {
      expect(validSecret.payload).toEqual({
        service: "openai",
        type: "secret",
        description: "OpenAI API",
        ttl: "4h",
        env_var: "OPENAI_API_KEY",
        base_url: "https://api.openai.com",
        auth_header: "X-API-Key",
        auth_prefix: "",
        secret_value: "sk-live-secret",
        vault_password: "pw",
        unlock_immediately: true,
      });
    }

    // Valid secret without inline secret value
    const validMetadataOnly = validateAddServiceForm(makeBaseAddForm());
    expect(validMetadataOnly.ok).toBe(true);
    if (validMetadataOnly.ok) {
      expect(validMetadataOnly.payload.secret_value).toBeUndefined();
      expect(validMetadataOnly.payload.vault_password).toBeUndefined();
    }

    // Valid SSH and OAuth forms
    const validSsh = validateAddServiceForm(
      makeBaseAddForm({
        service: "prod-ssh",
        type: "ssh",
        keyPath: "~/.ssh/id_ed25519",
        sshHost: "prod",
      }),
    );
    expect(validSsh.ok).toBe(true);
    if (validSsh.ok) {
      expect(validSsh.payload).toMatchObject({
        service: "prod-ssh",
        type: "ssh",
        key_path: "~/.ssh/id_ed25519",
        ssh_host: "prod",
      });
    }

    const validOauth = validateAddServiceForm(
      makeBaseAddForm({
        service: "gcp",
        type: "oauth",
        unlockCommand: "gcloud auth login",
      }),
    );
    expect(validOauth.ok).toBe(true);
    if (validOauth.ok) {
      expect(validOauth.payload).toMatchObject({
        service: "gcp",
        type: "oauth",
        unlock_command: "gcloud auth login",
      });
    }
  });

  it("validates Import Secret form fields", () => {
    const missing = validateImportSecretForm({
      service: "hermes",
      secretValue: "",
      vaultPassword: "",
      ttlPreset: "4h",
      customTtl: "",
      unlockImmediately: true,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.fieldErrors.secretValue).toBeDefined();
      expect(missing.fieldErrors.vaultPassword).toBeDefined();
    }

    const valid = validateImportSecretForm({
      service: "hermes",
      secretValue: "my-token",
      vaultPassword: "my-password",
      ttlPreset: "custom",
      customTtl: "90m",
      unlockImmediately: false,
    });
    expect(valid).toEqual({
      ok: true,
      payload: {
        service: "hermes",
        secret_value: "my-token",
        vault_password: "my-password",
        ttl: "90m",
        unlock_immediately: false,
      },
    });
  });
});

describe("Background state merge and cooldown calculation", () => {
  it("preserves active inline drawers and TTL choices across 30s background resync", () => {
    const lockedHermes = makeService({
      service: "hermes",
      status: "locked",
      default_ttl: "4h",
    });
    const unlockedGithub = makeService({
      service: "github",
      status: "unlocked",
      default_ttl: "1h",
      expires_at: "2026-12-06T22:00:00+00:00",
    });

    const initial = mergeVaultPayload(
      createInitialVaultState(),
      {
        services: [lockedHermes, unlockedGithub],
        audit_log: [],
        manifest_path: "/Users/test/.key-manager/manifest.yaml",
        unlocked_count: 1,
        total_count: 2,
      } satisfies KmAppStatePayload,
    );

    // User opens Unlock drawer on hermes and Extend drawer on github
    const withOpenDrawers = {
      ...initial,
      activeTab: "vault" as const,
      activePill: "all" as const,
      searchQuery: "her",
      cardStates: {
        ...initial.cardStates,
        hermes: {
          ...initial.cardStates.hermes,
          openDrawer: "unlock" as const,
          ttlPreset: "custom",
          customTtl: "2h",
          inlineError: "Wrong password for 'hermes'.",
          cooldownUntilMs: 1_700_000_060_000,
        },
        github: {
          ...initial.cardStates.github,
          openDrawer: "extend" as const,
          ttlPreset: "8h",
        },
      },
    };

    // 30s resync arrives while hermes is still locked and github is still unlocked
    const afterResync = mergeVaultPayload(
      withOpenDrawers,
      {
        services: [lockedHermes, unlockedGithub],
        audit_log: [],
        manifest_path: "/Users/test/.key-manager/manifest.yaml",
        unlocked_count: 1,
        total_count: 2,
      },
      { applyOpenParams: false },
    );

    expect(afterResync.cardStates.hermes.openDrawer).toBe("unlock");
    expect(afterResync.cardStates.hermes.ttlPreset).toBe("custom");
    expect(afterResync.cardStates.hermes.customTtl).toBe("2h");
    expect(afterResync.cardStates.hermes.inlineError).toBe(
      "Wrong password for 'hermes'.",
    );
    expect(afterResync.cardStates.hermes.cooldownUntilMs).toBe(
      1_700_000_060_000,
    );
    expect(afterResync.cardStates.github.openDrawer).toBe("extend");
    expect(afterResync.cardStates.github.ttlPreset).toBe("8h");
    expect(afterResync.searchQuery).toBe("her");
  });

  it("closes stale unlock/extend drawers if external CLI changes service status", () => {
    const base = mergeVaultPayload(createInitialVaultState(), {
      services: [
        makeService({ service: "hermes", status: "locked" }),
        makeService({ service: "github", status: "unlocked" }),
      ],
      audit_log: [],
      manifest_path: "/Users/test/.key-manager/manifest.yaml",
      unlocked_count: 1,
      total_count: 2,
    });

    const edited = {
      ...base,
      cardStates: {
        hermes: {
          ...base.cardStates.hermes,
          openDrawer: "unlock" as const,
          inlineError: "Wrong password",
          cooldownUntilMs: 123456,
        },
        github: {
          ...base.cardStates.github,
          openDrawer: "extend" as const,
        },
      },
    };

    const synced = mergeVaultPayload(edited, {
      services: [
        makeService({ service: "hermes", status: "unlocked" }),
        makeService({ service: "github", status: "locked" }),
      ],
      audit_log: [],
      manifest_path: "/Users/test/.key-manager/manifest.yaml",
      unlocked_count: 1,
      total_count: 2,
    });

    expect(synced.cardStates.hermes.openDrawer).toBeNull();
    expect(synced.cardStates.hermes.inlineError).toBeNull();
    expect(synced.cardStates.hermes.cooldownUntilMs).toBeNull();
    expect(synced.cardStates.github.openDrawer).toBeNull();
  });

  it("applies open_vault filter and clears conflicting old filters for focus_service", () => {
    const sshSvc = makeService({
      service: "prod-ssh",
      type: "ssh",
      status: "locked",
      has_vault_file: false,
    });
    const secretSvc = makeService({
      service: "hermes",
      type: "secret",
      status: "locked",
    });

    const withSshFilter = {
      ...createInitialVaultState(),
      activePill: "ssh" as const,
      activeTab: "audit" as const,
    };

    const focusedPayload: OpenVaultPayload = {
      services: [sshSvc, secretSvc],
      audit_log: [],
      manifest_path: "/Users/test/.key-manager/manifest.yaml",
      unlocked_count: 0,
      total_count: 2,
      filter: null,
      focus_service: "hermes",
    };

    const hydrated = mergeVaultPayload(withSshFilter, focusedPayload, {
      applyOpenParams: true,
    });
    expect(hydrated.activeTab).toBe("vault");
    expect(hydrated.focusService).toBe("hermes");
    expect(hydrated.activePill).toBe("all");
    expect(hydrated.searchQuery).toBe("");
  });

  it("computes remaining cooldown seconds accurately", () => {
    expect(getCooldownRemainingSeconds(null, 1000)).toBe(0);
    expect(getCooldownRemainingSeconds(1000, 1000)).toBe(0);
    expect(getCooldownRemainingSeconds(999, 1000)).toBe(0);
    expect(getCooldownRemainingSeconds(1001, 1000)).toBe(1);
    expect(getCooldownRemainingSeconds(61000, 1000)).toBe(60);
  });
});

describe("Audit Log filtering and non-secret summary builders", () => {
  it("filters audit log events by service dropdown and text query", () => {
    const events: AuditEvent[] = [
      {
        timestamp: "2026-12-06T20:00:00Z",
        service: "hermes",
        tool: "authenticated_request",
        target: "GET /health",
        ok: true,
        detail: "HTTP 200",
      },
      {
        timestamp: "2026-12-06T20:01:00Z",
        service: "prod-ssh",
        tool: "ssh_command",
        target: "prod-ssh: uptime",
        ok: false,
        detail: "Connection refused",
      },
    ];

    expect(filterAuditEvents(events, "", "")).toHaveLength(2);
    expect(filterAuditEvents(events, "hermes", "")).toHaveLength(1);
    expect(filterAuditEvents(events, "", "refused")[0].service).toBe(
      "prod-ssh",
    );
    expect(filterAuditEvents(events, "", "failed")[0].service).toBe(
      "prod-ssh",
    );

    const options = collectAuditServiceOptions(
      [makeService({ service: "alpha" })],
      events,
    );
    expect(options).toEqual(["alpha", "hermes", "prod-ssh"]);
  });

  it("builds strictly non-secret Pin/Notify summaries and CLI unlock commands", () => {
    const now = Date.parse("2026-12-06T20:00:00Z");
    const unlocked = makeService({
      service: "hermes",
      status: "unlocked",
      expires_at: "2026-12-06T21:05:00Z",
      env_var: "HERMES_API_KEY",
      base_url: "https://hermes.local",
    });

    const pinText = buildPinContextText(unlocked, now);
    expect(pinText).toContain("hermes");
    expect(pinText).toContain("status=unlocked (1h 05m 00s remaining)");
    expect(pinText).toContain("env_var=HERMES_API_KEY");

    const notifyText = buildNotifyAgentMessage(unlocked, now);
    expect(notifyText).toContain("'hermes'");
    expect(notifyText).toContain("unlocked");
    expect(notifyText).toContain("1h 05m 00s remaining");

    const notImported = makeService({
      service: "stripe",
      status: "locked",
      has_vault_file: false,
    });
    expect(buildPinContextText(notImported, now)).toContain("status=not_imported");
    expect(buildNotifyAgentMessage(notImported, now)).toContain(
      "no imported vault secret",
    );

    expect(buildCliUnlockCommand(notImported)).toBe(
      "key-manager unlock stripe 4h",
    );
    expect(buildCliUnlockCommand(notImported, "8h")).toBe(
      "key-manager unlock stripe 8h",
    );
  });
});
