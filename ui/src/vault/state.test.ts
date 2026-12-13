import { describe, expect, it } from "vitest";
import type {
  AuditEvent,
  KmAppStatePayload,
  OpenVaultPayload,
  ServiceSummary,
  VaultSecuritySummary,
} from "../shared/types";
import {
  applyCardUnlockFailure,
  buildCliUnlockCommand,
  buildNotifyAgentMessage,
  buildPinContextText,
  collectAuditServiceOptions,
  createInitialVaultState,
  filterAuditEvents,
  filterServices,
  findRiskyInterpreterCommands,
  getCooldownRemainingSeconds,
  isServiceTapEligible,
  matchesServiceFilter,
  mergeVaultPayload,
  parseAllowedCommandsInput,
  resolveCardActionPlan,
  resolveEffectiveTtl,
  resolveFilterInitialization,
  resolveInitialTtlSelection,
  validateAddServiceForm,
  validateChangeMasterPasswordForm,
  validateImportSecretForm,
  validateVaultInitForm,
  validateVaultMigrateForm,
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
        manifest_yaml: "services: {}\n",
        unlocked_count: 1,
        total_count: 2,
      } satisfies KmAppStatePayload,
    );
    expect(initial.manifestYaml).toBe("services: {}\n");

    // User opens Details + Unlock drawer on hermes and Extend drawer on github
    const withOpenDrawers = {
      ...initial,
      activeTab: "vault" as const,
      activePill: "all" as const,
      searchQuery: "her",
      cardStates: {
        ...initial.cardStates,
        hermes: {
          ...initial.cardStates.hermes,
          detailsOpen: true,
          openDrawer: "unlock" as const,
          ttlPreset: "custom",
          customTtl: "2h",
          inlineError: "Wrong password for 'hermes'.",
          cooldownUntilMs: 1_700_000_060_000,
        },
        github: {
          ...initial.cardStates.github,
          detailsOpen: true,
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
        manifest_yaml: "",
        unlocked_count: 1,
        total_count: 2,
      },
      { applyOpenParams: false },
    );

    expect(afterResync.manifestYaml).toBe("");
    expect(afterResync.cardStates.hermes.detailsOpen).toBe(true);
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
      manifest_yaml: "",
      unlocked_count: 1,
      total_count: 2,
    });

    const edited = {
      ...base,
      cardStates: {
        hermes: {
          ...base.cardStates.hermes,
          detailsOpen: true,
          openDrawer: "unlock" as const,
          inlineError: "Wrong password",
          cooldownUntilMs: 123456,
        },
        github: {
          ...base.cardStates.github,
          detailsOpen: true,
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
      manifest_yaml: "",
      unlocked_count: 1,
      total_count: 2,
    });

    expect(synced.cardStates.hermes.detailsOpen).toBe(false);
    expect(synced.cardStates.hermes.openDrawer).toBeNull();
    expect(synced.cardStates.hermes.inlineError).toBeNull();
    expect(synced.cardStates.hermes.cooldownUntilMs).toBeNull();
    expect(synced.cardStates.github.detailsOpen).toBe(false);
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
      manifest_yaml: "",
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

function makeV2Security(
  overrides: Partial<VaultSecuritySummary> = {},
): VaultSecuritySummary {
  return {
    vault_version: "v2",
    vault_id: "vault-123",
    legacy_v1_services: [],
    session_mode: "keychain_plus_tap",
    session_unsealed: true,
    session_expires_at: null,
    auto_lock_on_system_sleep: true,
    default_tap_slot_id: "touchid-1",
    providers: [
      {
        slot_type: "macos_touchid",
        available: true,
        label: "macOS Touch ID",
        enforces_user_presence: true,
        detail: "",
      },
      {
        slot_type: "fido2_hmac",
        available: true,
        label: "FIDO2 Security Key",
        enforces_user_presence: true,
        detail: "",
      },
    ],
    slots: [
      {
        slot_id: "pw-1",
        slot_type: "password",
        label: "Master Password",
        created_at: "2026-12-01T00:00:00Z",
      },
      {
        slot_id: "touchid-1",
        slot_type: "macos_touchid",
        label: "MacBook Touch ID",
        created_at: "2026-12-01T00:05:00Z",
      },
      {
        slot_id: "fido2-1",
        slot_type: "fido2_hmac",
        label: "Titan USB-C Primary",
        created_at: "2026-12-02T00:00:00Z",
      },
    ],
    ...overrides,
  };
}

describe("Vault v2 validators, policy parsing, and state merging", () => {
  it("parses comma- and newline-delimited allowed commands with deduplication", () => {
    expect(parseAllowedCommandsInput("")).toEqual([]);
    expect(parseAllowedCommandsInput(" , \n  ")).toEqual([]);
    expect(
      parseAllowedCommandsInput("curl, gh\npython3, curl\r\n/usr/bin/jq , gh"),
    ).toEqual(["curl", "gh", "python3", "/usr/bin/jq"]);
  });

  it("validates Vault v2 initialization form", () => {
    const empty = validateVaultInitForm({
      masterPassword: "",
      confirmMasterPassword: "",
      sessionMode: "keychain_plus_tap",
    });
    expect(empty.ok).toBe(false);
    if (!empty.ok) {
      expect(empty.fieldErrors.masterPassword).toBeDefined();
      expect(empty.fieldErrors.confirmMasterPassword).toBeDefined();
    }

    const mismatch = validateVaultInitForm({
      masterPassword: "secret-master-pw",
      confirmMasterPassword: "different-pw",
      sessionMode: "keychain_plus_tap",
    });
    expect(mismatch.ok).toBe(false);
    if (!mismatch.ok) {
      expect(mismatch.fieldErrors.confirmMasterPassword).toBeDefined();
    }

    const valid = validateVaultInitForm({
      masterPassword: "secret-master-pw",
      confirmMasterPassword: "secret-master-pw",
      sessionMode: "password_session_plus_tap",
      enrollSlotType: "fido2_hmac",
      slotLabel: "  Titan USB-C Primary  ",
    });
    expect(valid).toEqual({
      ok: true,
      payload: {
        master_password: "secret-master-pw",
        session_mode: "password_session_plus_tap",
        enroll_slot_type: "fido2_hmac",
        slot_label: "Titan USB-C Primary",
      },
    });
  });

  it("validates Legacy v1 migration form for both v1_legacy and already-v2 vaults", () => {
    const missingLegacyPw = validateVaultMigrateForm({
      masterPassword: "new-master-pw",
      confirmMasterPassword: "new-master-pw",
      vaultVersion: "v1_legacy",
      defaultV1Password: "",
      perServicePasswords: { openai: "v1-openai-pw" },
      legacyV1Services: ["openai", "github"],
    });
    expect(missingLegacyPw.ok).toBe(false);
    if (!missingLegacyPw.ok) {
      expect(missingLegacyPw.fieldErrors.defaultV1Password).toContain("github");
    }

    const validPerServiceOnly = validateVaultMigrateForm({
      masterPassword: "new-master-pw",
      confirmMasterPassword: "new-master-pw",
      vaultVersion: "v1_legacy",
      defaultV1Password: "",
      perServicePasswords: { openai: "pw1", github: "pw2" },
      legacyV1Services: ["openai", "github"],
      enrollSlotType: "macos_touchid",
      slotLabel: "MacBook Touch ID",
      sessionMode: "keychain_plus_tap",
    });
    expect(validPerServiceOnly).toEqual({
      ok: true,
      payload: {
        master_password: "new-master-pw",
        per_service_passwords: { openai: "pw1", github: "pw2" },
        session_mode: "keychain_plus_tap",
        enroll_slot_type: "macos_touchid",
        slot_label: "MacBook Touch ID",
      },
    });

    // When already on v2, confirmation password is not required
    const validAlreadyV2 = validateVaultMigrateForm({
      masterPassword: "existing-master-pw",
      vaultVersion: "v2",
      defaultV1Password: "shared-v1-pw",
      legacyV1Services: ["stripe"],
    });
    expect(validAlreadyV2).toEqual({
      ok: true,
      payload: {
        master_password: "existing-master-pw",
        default_v1_password: "shared-v1-pw",
      },
    });
  });

  it("validates Change Master Password form", () => {
    const identical = validateChangeMasterPasswordForm({
      currentPassword: "same-password",
      newPassword: "same-password",
      confirmNewPassword: "same-password",
    });
    expect(identical.ok).toBe(false);
    if (!identical.ok) {
      expect(identical.fieldErrors.newPassword).toBeDefined();
    }

    const mismatch = validateChangeMasterPasswordForm({
      currentPassword: "old-password",
      newPassword: "new-password",
      confirmNewPassword: "other-password",
    });
    expect(mismatch.ok).toBe(false);
    if (!mismatch.ok) {
      expect(mismatch.fieldErrors.confirmNewPassword).toBeDefined();
    }

    const valid = validateChangeMasterPasswordForm({
      currentPassword: "old-password",
      newPassword: "new-password",
      confirmNewPassword: "new-password",
    });
    expect(valid).toEqual({
      ok: true,
      payload: {
        current_password: "old-password",
        new_password: "new-password",
      },
    });
  });

  it("supports Vault v2 passwordless Add Service, policy fields, and vault-managed SSH", () => {
    const v2TapSecret = validateAddServiceForm(
      makeBaseAddForm({
        secretValue: "sk-v2-token",
        vaultPassword: "",
        unlockImmediately: true,
        lockOnSleep: true,
        confirmEachUse: true,
        allowedCommandsRaw: "curl, gh\ncurl",
      }),
      { isV2: true, authMode: "tap", slotId: "touchid-1" },
    );
    expect(v2TapSecret.ok).toBe(true);
    if (v2TapSecret.ok) {
      expect(v2TapSecret.payload).toMatchObject({
        service: "openai",
        secret_value: "sk-v2-token",
        unlock_immediately: true,
        auth_method: "tap",
        slot_id: "touchid-1",
        lock_on_sleep: true,
        confirm_each_use: true,
        allowed_commands: ["curl", "gh"],
      });
      expect(v2TapSecret.payload.vault_password).toBeUndefined();
    }

    const v2VaultSsh = validateAddServiceForm(
      makeBaseAddForm({
        service: "prod-ssh",
        type: "ssh",
        keyPath: "~/.ssh/id_ed25519",
        sshHost: "prod-box",
        sshManagedInVault: true,
        secretValue: "ssh-passphrase-or-key",
        vaultPassword: "",
        unlockImmediately: true,
      }),
      { isV2: true, authMode: "tap", slotId: "fido2-1" },
    );
    expect(v2VaultSsh.ok).toBe(true);
    if (v2VaultSsh.ok) {
      expect(v2VaultSsh.payload).toMatchObject({
        service: "prod-ssh",
        type: "ssh",
        ssh_managed_in_vault: true,
        secret_value: "ssh-passphrase-or-key",
        auth_method: "tap",
        slot_id: "fido2-1",
        unlock_immediately: true,
      });
    }
  });

  it("supports Vault v2 passwordless Import Secret and password fallback", () => {
    const tapImport = validateImportSecretForm(
      {
        service: "hermes",
        secretValue: "sk-v2-secret",
        vaultPassword: "",
        ttlPreset: "4h",
        customTtl: "",
        unlockImmediately: true,
      },
      { isV2: true, authMode: "tap", slotId: "fido2-1" },
    );
    expect(tapImport).toEqual({
      ok: true,
      payload: {
        service: "hermes",
        secret_value: "sk-v2-secret",
        unlock_immediately: true,
        ttl: "4h",
        auth_method: "tap",
        slot_id: "fido2-1",
      },
    });

    const pwImportMissing = validateImportSecretForm(
      {
        service: "hermes",
        secretValue: "sk-v2-secret",
        vaultPassword: "",
        ttlPreset: "4h",
        customTtl: "",
        unlockImmediately: true,
      },
      { isV2: true, authMode: "password" },
    );
    expect(pwImportMissing.ok).toBe(false);
    if (!pwImportMissing.ok) {
      expect(pwImportMissing.fieldErrors.vaultPassword).toContain(
        "Master Password",
      );
    }
  });

  it("preserves vaultSecurity, authMode, and selectedSlotId across resyncs and falls back on tap failure", () => {
    const v2Sec = makeV2Security();
    const v2Secret = makeService({
      service: "openai",
      vault_format: "v2",
      status: "locked",
    });
    const v1Secret = makeService({
      service: "legacy-api",
      vault_format: "v1",
      status: "locked",
    });
    const extSsh = makeService({
      service: "prod-ssh",
      type: "ssh",
      ssh_managed_in_vault: false,
      status: "locked",
    });

    expect(isServiceTapEligible(v2Secret, v2Sec)).toBe(true);
    expect(isServiceTapEligible(v1Secret, v2Sec)).toBe(false);
    expect(isServiceTapEligible(extSsh, v2Sec)).toBe(false);
    expect(
      isServiceTapEligible(
        v2Secret,
        makeV2Security({
          session_mode: "password_session_plus_tap",
          session_unsealed: false,
        }),
      ),
    ).toBe(false);

    const hydrated = mergeVaultPayload(createInitialVaultState(), {
      services: [v2Secret, v1Secret, extSsh],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 0,
      total_count: 3,
      vault_security: v2Sec,
    });

    expect(hydrated.vaultSecurity?.vault_version).toBe("v2");
    expect(hydrated.cardStates.openai.detailsOpen).toBe(false);
    expect(hydrated.cardStates.openai.authMode).toBe("tap");
    expect(hydrated.cardStates.openai.selectedSlotId).toBe("touchid-1");
    expect(hydrated.cardStates["legacy-api"].authMode).toBe("password");
    expect(hydrated.cardStates["prod-ssh"].authMode).toBe("password");

    // User opens drawer, chooses secondary FIDO2 key and custom TTL
    const withDrawer = {
      ...hydrated,
      cardStates: {
        ...hydrated.cardStates,
        openai: {
          ...hydrated.cardStates.openai,
          detailsOpen: true,
          openDrawer: "unlock" as const,
          selectedSlotId: "fido2-1",
          ttlPreset: "custom",
          customTtl: "2h",
        },
      },
    };

    // 30s background resync preserves drawer, selectedSlotId, authMode, and TTL
    const resynced = mergeVaultPayload(withDrawer, {
      services: [v2Secret, v1Secret, extSsh],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 0,
      total_count: 3,
      vault_security: v2Sec,
    });
    expect(resynced.cardStates.openai.detailsOpen).toBe(true);
    expect(resynced.cardStates.openai.openDrawer).toBe("unlock");
    expect(resynced.cardStates.openai.authMode).toBe("tap");
    expect(resynced.cardStates.openai.selectedSlotId).toBe("fido2-1");
    expect(resynced.cardStates.openai.ttlPreset).toBe("custom");
    expect(resynced.cardStates.openai.customTtl).toBe("2h");

    // Tap cancel/failure transitions authMode -> password while preserving TTL
    const afterTapFail = applyCardUnlockFailure(
      resynced.cardStates.openai,
      "Touch ID cancelled by user.",
      { fromTap: true },
    );
    expect(afterTapFail.authMode).toBe("password");
    expect(afterTapFail.detailsOpen).toBe(true);
    expect(afterTapFail.openDrawer).toBe("unlock");
    expect(afterTapFail.busy).toBe(false);
    expect(afterTapFail.busyAction).toBeNull();
    expect(afterTapFail.ttlPreset).toBe("custom");
    expect(afterTapFail.customTtl).toBe("2h");
    expect(afterTapFail.inlineError).toBe("Touch ID cancelled by user.");
  });

  it("normalizes closed tap-eligible cards to authMode 'tap' across post-enrollment/migration transitions while preserving open drawers", () => {
    const v1Sec = makeV2Security({
      vault_version: "v1_legacy",
      default_tap_slot_id: null,
      slots: [],
    });
    const v2Sec = makeV2Security();
    const svc = makeService({
      service: "openai",
      vault_format: "v1",
      status: "locked",
    });

    // Initial v1 state -> card starts in password mode
    const initialV1 = mergeVaultPayload(createInitialVaultState(), {
      services: [svc],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 0,
      total_count: 1,
      vault_security: v1Sec,
    });
    expect(initialV1.cardStates.openai.authMode).toBe("password");
    expect(initialV1.cardStates.openai.selectedSlotId).toBeNull();

    // Post-migration / post-enrollment refresh: even if vaultSecurity was already v2
    // (regression test for the pre-overwrite bug) or closed after earlier fallback,
    // closed tap-eligible cards unconditionally normalize to authMode="tap" + valid slot.
    const strandedClosedState = {
      ...initialV1,
      vaultSecurity: v2Sec,
      cardStates: {
        openai: {
          ...initialV1.cardStates.openai,
          openDrawer: null,
          authMode: "password" as const,
          selectedSlotId: "revoked-slot-id",
        },
      },
    };
    const migratedSvc = makeService({
      service: "openai",
      vault_format: "v2",
      status: "locked",
    });
    const normalized = mergeVaultPayload(strandedClosedState, {
      services: [migratedSvc],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 0,
      total_count: 1,
      vault_security: v2Sec,
    });
    expect(normalized.cardStates.openai.authMode).toBe("tap");
    expect(normalized.cardStates.openai.selectedSlotId).toBe("touchid-1");

    // Open fallback drawer in password mode must stay preserved across 30s background resyncs
    const withOpenFallbackDrawer = {
      ...normalized,
      cardStates: {
        openai: {
          ...normalized.cardStates.openai,
          detailsOpen: true,
          openDrawer: "unlock" as const,
          authMode: "password" as const,
          ttlPreset: "custom",
          customTtl: "2h30m",
          inlineError: "Touch ID cancelled.",
          cooldownUntilMs: 1_700_000_030_000,
        },
      },
    };
    const afterBackgroundResync = mergeVaultPayload(withOpenFallbackDrawer, {
      services: [migratedSvc],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 0,
      total_count: 1,
      vault_security: v2Sec,
    });
    expect(afterBackgroundResync.cardStates.openai.detailsOpen).toBe(true);
    expect(afterBackgroundResync.cardStates.openai.openDrawer).toBe("unlock");
    expect(afterBackgroundResync.cardStates.openai.authMode).toBe("password");
    expect(afterBackgroundResync.cardStates.openai.ttlPreset).toBe("custom");
    expect(afterBackgroundResync.cardStates.openai.customTtl).toBe("2h30m");
    expect(afterBackgroundResync.cardStates.openai.inlineError).toBe(
      "Touch ID cancelled.",
    );
    expect(afterBackgroundResync.cardStates.openai.cooldownUntilMs).toBe(
      1_700_000_030_000,
    );
  });

  it("auto-opens fallback drawer with preserved TTL on 1-click tap failure for unlock and extend", () => {
    const v2Sec = makeV2Security();
    const lockedSvc = makeService({
      service: "hermes",
      vault_format: "v2",
      status: "locked",
      default_ttl: "4h",
    });
    const unlockedSvc = makeService({
      service: "stripe",
      vault_format: "v2",
      status: "unlocked",
      default_ttl: "2h30m",
    });

    const hydrated = mergeVaultPayload(createInitialVaultState(), {
      services: [lockedSvc, unlockedSvc],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 1,
      total_count: 2,
      vault_security: v2Sec,
    });

    // 1-click locked tap failure from closed card -> expands details + opens unlock drawer in password mode, preserves 4h TTL
    const busyLocked = {
      ...hydrated.cardStates.hermes,
      detailsOpen: false,
      openDrawer: null,
      busy: true,
      busyAction: "tap" as const,
    };
    const unlockFallback = applyCardUnlockFailure(
      busyLocked,
      "Touch ID cancelled by user.",
      { fromTap: true, drawerMode: "unlock", retryAfterSeconds: 15, nowMs: 10_000 },
    );
    expect(unlockFallback.detailsOpen).toBe(true);
    expect(unlockFallback.openDrawer).toBe("unlock");
    expect(unlockFallback.authMode).toBe("password");
    expect(unlockFallback.busy).toBe(false);
    expect(unlockFallback.busyAction).toBeNull();
    expect(unlockFallback.ttlPreset).toBe("4h");
    expect(unlockFallback.customTtl).toBe("");
    expect(unlockFallback.inlineError).toBe("Touch ID cancelled by user.");
    expect(unlockFallback.cooldownUntilMs).toBe(25_000);

    // 1-click unlocked extend tap failure from closed card -> expands details + opens extend drawer, preserves custom 2h30m TTL
    const busyUnlocked = {
      ...hydrated.cardStates.stripe,
      detailsOpen: false,
      openDrawer: null,
      busy: true,
      busyAction: "tap" as const,
    };
    const extendFallback = applyCardUnlockFailure(
      busyUnlocked,
      "Security key tap timed out.",
      { fromTap: true, drawerMode: "extend", nowMs: 20_000 },
    );
    expect(extendFallback.detailsOpen).toBe(true);
    expect(extendFallback.openDrawer).toBe("extend");
    expect(extendFallback.authMode).toBe("password");
    expect(extendFallback.busy).toBe(false);
    expect(extendFallback.busyAction).toBeNull();
    expect(extendFallback.ttlPreset).toBe("custom");
    expect(extendFallback.customTtl).toBe("2h30m");
    expect(extendFallback.inlineError).toBe("Security key tap timed out.");

    // Password-mode failure preserves openDrawer and authMode
    const pwFail = applyCardUnlockFailure(
      { ...unlockFallback, busy: true, busyAction: "password" },
      "Wrong Master Password.",
      { nowMs: 30_000 },
    );
    expect(pwFail.openDrawer).toBe("unlock");
    expect(pwFail.authMode).toBe("password");
    expect(pwFail.busy).toBe(false);
    expect(pwFail.busyAction).toBeNull();
  });

  it("resolves Google-auth card action plans across tap-eligible, multi-slot, Windows Hello, SSH, v1, sealed, and OAuth cards", () => {
    const multiSlotSec = makeV2Security();
    const singleTouchIdSec = makeV2Security({
      slots: multiSlotSec.slots.filter((s) => s.slot_id !== "fido2-1"),
    });
    const winHelloSec = makeV2Security({
      default_tap_slot_id: "win-hello-1",
      providers: [
        {
          slot_type: "windows_hello",
          available: true,
          label: "Windows Hello",
          enforces_user_presence: true,
          detail: "",
        },
      ],
      slots: [
        {
          slot_id: "pw-1",
          slot_type: "password",
          label: "Master Password",
          created_at: "",
        },
        {
          slot_id: "win-hello-1",
          slot_type: "windows_hello",
          label: "Windows Hello",
          created_at: "",
        },
      ],
    });
    const sealedSec = makeV2Security({
      session_mode: "password_session_plus_tap",
      session_unsealed: false,
    });

    const lockedV2 = makeService({
      service: "openai",
      vault_format: "v2",
      status: "locked",
    });
    const unlockedV2 = makeService({
      service: "openai",
      vault_format: "v2",
      status: "unlocked",
    });

    // 1. Locked Touch ID single-slot -> concise "Unlock" CTA
    const touchIdLockedPlan = resolveCardActionPlan(
      lockedV2,
      { selectedSlotId: "touchid-1", inlineError: null },
      singleTouchIdSec,
    );
    expect(touchIdLockedPlan.tapEligible).toBe(true);
    expect(touchIdLockedPlan.primaryAction).toMatchObject({
      kind: "tap_unlock",
      label: "Unlock",
      waitingLabel: "Waiting for Touch ID...",
    });
    expect(touchIdLockedPlan.secondaryDrawerToggle).toEqual({
      label: "Try another way",
      drawerKind: "unlock",
      quiet: true,
    });
    expect(touchIdLockedPlan.alternativeTapSlots).toEqual([]);
    expect(touchIdLockedPlan.drawerTapButton).toMatchObject({
      label: "Unlock with Touch ID",
      isRetry: false,
    });

    // 2. Locked multi-slot (Touch ID + Titan FIDO2) with tap failure error -> Retry Touch ID + direct alt Titan button
    const multiSlotErrorPlan = resolveCardActionPlan(
      lockedV2,
      { selectedSlotId: "touchid-1", inlineError: "Touch ID cancelled." },
      multiSlotSec,
    );
    expect(multiSlotErrorPlan.alternativeTapSlots.map((s) => s.slot_id)).toEqual([
      "fido2-1",
    ]);
    expect(multiSlotErrorPlan.drawerTapButton).toMatchObject({
      label: "Retry Touch ID",
      isRetry: true,
    });

    // 3. Locked Windows Hello -> concise "Unlock" CTA
    const winHelloPlan = resolveCardActionPlan(
      lockedV2,
      { selectedSlotId: "win-hello-1", inlineError: null },
      winHelloSec,
    );
    expect(winHelloPlan.primaryAction).toMatchObject({
      kind: "tap_unlock",
      label: "Unlock",
      waitingLabel: "Waiting for Windows Hello...",
    });

    // 4. Unlocked tap-eligible -> 1-click concise "Extend" + Lock
    const unlockedTapPlan = resolveCardActionPlan(
      unlockedV2,
      { selectedSlotId: "touchid-1", inlineError: null },
      multiSlotSec,
    );
    expect(unlockedTapPlan.primaryAction).toMatchObject({
      kind: "tap_extend",
      label: "Extend",
      waitingLabel: "Waiting for Touch ID...",
    });
    expect(unlockedTapPlan.secondaryDrawerToggle).toEqual({
      label: "Options",
      drawerKind: "extend",
      quiet: true,
    });
    expect(unlockedTapPlan.showLockButton).toBe(true);
    expect(unlockedTapPlan.alternativeTapSlots.map((s) => s.slot_id)).toEqual([
      "fido2-1",
    ]);
    expect(unlockedTapPlan.drawerTapButton).toMatchObject({
      label: "Extend with Touch ID",
      isRetry: false,
    });

    // 5. External SSH key (copperdock) -> direct password Unlock, concise Extend alongside Lock
    const externalSshLocked = makeService({
      service: "copperdock",
      type: "ssh",
      status: "locked",
      ssh_managed_in_vault: false,
      has_vault_file: false,
    });
    const sshLockedPlan = resolveCardActionPlan(
      externalSshLocked,
      { selectedSlotId: null, inlineError: null },
      multiSlotSec,
    );
    expect(sshLockedPlan.tapEligible).toBe(false);
    expect(sshLockedPlan.primaryAction).toEqual({
      kind: "drawer_unlock",
      label: "Unlock",
    });
    expect(sshLockedPlan.secondaryDrawerToggle).toBeNull();
    expect(sshLockedPlan.drawerTapButton).toBeNull();

    const sshUnlockedPlan = resolveCardActionPlan(
      { ...externalSshLocked, status: "unlocked" },
      { selectedSlotId: null, inlineError: null },
      multiSlotSec,
    );
    expect(sshUnlockedPlan.primaryAction).toEqual({
      kind: "lock",
      label: "Lock",
    });
    expect(sshUnlockedPlan.secondaryDrawerToggle).toEqual({
      label: "Extend",
      drawerKind: "extend",
      quiet: false,
    });

    // 6. Legacy v1 secret on v2 vault -> direct Unlock + Migrate to v2
    const legacyV1Plan = resolveCardActionPlan(
      makeService({ service: "legacy-api", vault_format: "v1", status: "locked" }),
      { selectedSlotId: null, inlineError: null },
      multiSlotSec,
    );
    expect(legacyV1Plan.tapEligible).toBe(false);
    expect(legacyV1Plan.primaryAction).toEqual({
      kind: "drawer_unlock",
      label: "Unlock",
    });
    expect(legacyV1Plan.showMigrateToV2).toBe(true);
    expect(legacyV1Plan.secondaryDrawerToggle).toBeNull();

    // 7. Sealed workday session -> direct Unlock, no stale retry-tap button
    const sealedPlan = resolveCardActionPlan(
      lockedV2,
      { selectedSlotId: "touchid-1", inlineError: "Session sealed." },
      sealedSec,
    );
    expect(sealedPlan.tapEligible).toBe(false);
    expect(sealedPlan.primaryAction).toEqual({
      kind: "drawer_unlock",
      label: "Unlock",
    });
    expect(sealedPlan.drawerTapButton).toBeNull();

    // 8. Unimported secret -> Import Secret
    const unimportedPlan = resolveCardActionPlan(
      makeService({ service: "stripe", has_vault_file: false, status: "locked" }),
      { selectedSlotId: null, inlineError: null },
      multiSlotSec,
    );
    expect(unimportedPlan.primaryAction).toEqual({
      kind: "import_secret",
      label: "Import Secret",
    });

    // 9. OAuth locked & unlocked
    const oauthLockedPlan = resolveCardActionPlan(
      makeService({
        service: "gcp",
        type: "oauth",
        status: "locked",
        unlock_command: "gcloud auth login",
      }),
      { selectedSlotId: null, inlineError: null },
      multiSlotSec,
    );
    expect(oauthLockedPlan.primaryAction).toEqual({
      kind: "copy_oauth",
      label: "Copy Unlock Command",
    });
    expect(oauthLockedPlan.showCopyCli).toBe(false);

    const oauthUnlockedPlan = resolveCardActionPlan(
      makeService({ service: "gcp", type: "oauth", status: "unlocked" }),
      { selectedSlotId: null, inlineError: null },
      multiSlotSec,
    );
    expect(oauthUnlockedPlan.primaryAction).toEqual({
      kind: "lock",
      label: "Lock",
    });
    expect(oauthUnlockedPlan.secondaryDrawerToggle).toBeNull();
  });

  it("enforces allow_shell opt-in, interpreter warnings, overwrite flag, and v2 auth across types", () => {
    expect(findRiskyInterpreterCommands(["gh", "python3", "/bin/bash", "stripe"])).toEqual([
      "python3",
      "/bin/bash",
    ]);

    // allowShell=true only emitted when allowedCommands is empty
    const shellOptIn = validateAddServiceForm(
      makeBaseAddForm({
        allowShell: true,
        overwrite: true,
        secretValue: "tok",
        vaultPassword: "pw",
      }),
    );
    expect(shellOptIn.ok).toBe(true);
    if (shellOptIn.ok) {
      expect(shellOptIn.payload.allow_shell).toBe(true);
      expect(shellOptIn.payload.overwrite).toBe(true);
    }

    const cmdsOverrideShell = validateAddServiceForm(
      makeBaseAddForm({
        allowShell: true,
        allowedCommandsRaw: "gh",
        secretValue: "tok",
        vaultPassword: "pw",
      }),
    );
    expect(cmdsOverrideShell.ok).toBe(true);
    if (cmdsOverrideShell.ok) {
      expect(cmdsOverrideShell.payload.allowed_commands).toEqual(["gh"]);
      expect(cmdsOverrideShell.payload.allow_shell).toBeUndefined();
    }

    // Vault v2 requires Master Password or tap even for OAuth / metadata-only services
    const v2OauthMissingPw = validateAddServiceForm(
      makeBaseAddForm({
        service: "gcp",
        type: "oauth",
        unlockCommand: "gcloud auth login",
        vaultPassword: "",
      }),
      { isV2: true, authMode: "password" },
    );
    expect(v2OauthMissingPw.ok).toBe(false);

    const v2OauthTap = validateAddServiceForm(
      makeBaseAddForm({
        service: "gcp",
        type: "oauth",
        unlockCommand: "gcloud auth login",
        vaultPassword: "",
      }),
      { isV2: true, authMode: "tap", slotId: "touchid-1" },
    );
    expect(v2OauthTap.ok).toBe(true);
    if (v2OauthTap.ok) {
      expect(v2OauthTap.payload.auth_method).toBe("tap");
      expect(v2OauthTap.payload.slot_id).toBe("touchid-1");
    }
  });
});
