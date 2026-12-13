import { describe, expect, it } from "vitest";
import {
  formatRetryTapLabel,
  formatTapSlotShortLabel,
  formatUseTapInsteadLabel,
  type KmAppStatePayload,
  type RequestUnlockPayload,
  type ServiceSummary,
  type VaultSecuritySummary,
} from "../shared/types";
import {
  applyServiceCreated,
  applyUnlockFailure,
  applyUnlockSuccess,
  applyVaultStateRefresh,
  buildContinueInChatMessage,
  buildLockedCliCommand,
  buildUnknownCliHint,
  createLoadingState,
  createStateFromPayload,
  formatTapWaitingLabel,
  getCooldownRemainingSeconds,
  parseToolResultToState,
  resolveEffectiveTtl,
  resolveTapEligibility,
  resolveTtlSelection,
  validateImportAndUnlockForm,
  validateUnknownRegisterForm,
  validateUnlockCredentialsForm,
  type UnknownServiceDraft,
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

function makeDraft(
  overrides: Partial<UnknownServiceDraft> = {},
): UnknownServiceDraft {
  return {
    service: "openai",
    type: "secret",
    envVar: "OPENAI_API_KEY",
    description: "OpenAI API token",
    ttlPreset: "4h",
    customTtl: "",
    baseUrl: "",
    authHeader: "Authorization",
    authPrefix: "Bearer ",
    keyPath: "",
    sshHost: "",
    unlockCommand: "",
    unlockImmediately: true,
    ...overrides,
  };
}

describe("Unlock Card pre-fill resolution & payload hydration", () => {
  it("resolves TTL selections across presets, custom durations, and fallbacks", () => {
    expect(resolveTtlSelection("30m", "4h")).toEqual({
      ttlPreset: "30m",
      customTtl: "",
    });
    expect(resolveTtlSelection("2h30m", "4h")).toEqual({
      ttlPreset: "custom",
      customTtl: "2h30m",
    });
    expect(resolveTtlSelection("", "1h")).toEqual({
      ttlPreset: "1h",
      customTtl: "",
    });
    expect(resolveTtlSelection("invalid", "90s")).toEqual({
      ttlPreset: "custom",
      customTtl: "90s",
    });
    expect(resolveTtlSelection("", "")).toEqual({
      ttlPreset: "4h",
      customTtl: "",
    });

    expect(resolveEffectiveTtl("8h", "")).toEqual({ valid: true, ttl: "8h" });
    expect(resolveEffectiveTtl("custom", "45m")).toEqual({
      valid: true,
      ttl: "45m",
    });
    expect(resolveEffectiveTtl("custom", "0s").valid).toBe(false);
    expect(resolveEffectiveTtl("custom", "bad").valid).toBe(false);
  });

  it("hydrates locked, already_unlocked, unknown, and error payloads with pre-fills", () => {
    const lockedPayload: RequestUnlockPayload = {
      state: "locked",
      service: "hermes",
      requested_ttl: "2h30m",
      entry: makeService({ default_ttl: "1h" }),
    };
    const lockedState = createStateFromPayload(lockedPayload);
    expect(lockedState.kind).toBe("locked");
    if (lockedState.kind === "locked") {
      expect(lockedState.requestedTtl).toBe("2h30m");
      expect(lockedState.ttlPreset).toBe("custom");
      expect(lockedState.customTtl).toBe("2h30m");
    }

    const alreadyUnlockedPayload: RequestUnlockPayload = {
      state: "already_unlocked",
      service: "hermes",
      entry: makeService({
        status: "unlocked",
        default_ttl: "8h",
        loaded_at: "2026-12-06T20:00:00Z",
        expires_at: "2026-12-07T04:00:00Z",
      }),
    };
    const unlockedState = createStateFromPayload(alreadyUnlockedPayload);
    expect(unlockedState.kind).toBe("unlocked");
    if (unlockedState.kind === "unlocked") {
      expect(unlockedState.alreadyUnlocked).toBe(true);
      expect(unlockedState.extendOpen).toBe(false);
      expect(unlockedState.extendTtlPreset).toBe("8h");
    }

    const unknownPayload: RequestUnlockPayload = {
      state: "unknown",
      service: "stripe",
      requested_ttl: "1h",
      suggested_env_var: "STRIPE_API_KEY",
      suggested_description: "Stripe secret key",
      available: ["hermes", "github"],
      cli_hint: "key-manager add stripe --type secret",
    };
    const unknownState = createStateFromPayload(unknownPayload);
    expect(unknownState.kind).toBe("unknown");
    if (unknownState.kind === "unknown") {
      expect(unknownState.draft.service).toBe("stripe");
      expect(unknownState.draft.type).toBe("secret");
      expect(unknownState.draft.envVar).toBe("STRIPE_API_KEY");
      expect(unknownState.draft.description).toBe("Stripe secret key");
      expect(unknownState.draft.ttlPreset).toBe("1h");
      expect(unknownState.draft.unlockImmediately).toBe(true);
      expect(unknownState.available).toEqual(["hermes", "github"]);
      expect(unknownState.cliHint).toBe("key-manager add stripe --type secret");
    }

    const errorState = createStateFromPayload({
      state: "error",
      error: "Invalid service name",
    });
    expect(errorState).toEqual({
      kind: "error",
      error: "Invalid service name",
    });
  });

  it("parses tool results safely from structuredContent, text JSON, and malformed inputs", () => {
    const fromStructured = parseToolResultToState({
      structuredContent: {
        state: "locked",
        service: "hermes",
        requested_ttl: "30m",
        entry: makeService(),
      },
    });
    expect(fromStructured.kind).toBe("locked");

    const fromText = parseToolResultToState({
      content: [
        {
          type: "text",
          text: JSON.stringify({ state: "error", error: "TTL must be positive" }),
        },
      ],
      isError: true,
    });
    expect(fromText).toEqual({
      kind: "error",
      error: "TTL must be positive",
    });

    const fromUnstructuredError = parseToolResultToState({
      content: [{ type: "text", text: "Connection timed out" }],
      isError: true,
    });
    expect(fromUnstructuredError).toEqual({
      kind: "error",
      error: "Connection timed out",
    });

    const fromEmpty = parseToolResultToState({});
    expect(fromEmpty.kind).toBe("error");
    expect(createLoadingState("  hermes  ", "1h")).toEqual({
      kind: "loading",
      serviceHint: "hermes",
      ttlHint: "1h",
    });
  });
});

describe("Unlock Card state transitions & rate-limit error handling", () => {
  it("transitions locked -> unlocked on unlock success", () => {
    const locked = createStateFromPayload({
      state: "locked",
      service: "hermes",
      requested_ttl: "4h",
      entry: makeService(),
    });
    const errored = applyUnlockFailure(locked, "Wrong password", 0, 1000);
    const unlockedEntry = makeService({
      status: "unlocked",
      loaded_at: "2026-12-06T20:00:00Z",
      expires_at: "2026-12-07T00:00:00Z",
      ttl_seconds: 14400,
    });

    const unlocked = applyUnlockSuccess(errored, unlockedEntry);
    expect(unlocked.kind).toBe("unlocked");
    if (unlocked.kind === "unlocked") {
      expect(unlocked.alreadyUnlocked).toBe(false);
      expect(unlocked.inlineError).toBeNull();
      expect(unlocked.cooldownUntilMs).toBeNull();
      expect(unlocked.extendOpen).toBe(false);
      expect(unlocked.entry.status).toBe("unlocked");
    }
  });

  it("shows rate-limit countdown only when retry_after_seconds > 0", () => {
    const locked = createStateFromPayload({
      state: "locked",
      service: "hermes",
      requested_ttl: "4h",
      entry: makeService(),
    });

    const noCooldownZero = applyUnlockFailure(
      locked,
      "Wrong password for 'hermes'.",
      0,
      10_000,
    );
    expect(noCooldownZero.kind).toBe("locked");
    if (noCooldownZero.kind === "locked") {
      expect(noCooldownZero.inlineError).toBe("Wrong password for 'hermes'.");
      expect(noCooldownZero.cooldownUntilMs).toBeNull();
      expect(getCooldownRemainingSeconds(noCooldownZero.cooldownUntilMs, 10_000)).toBe(0);
    }

    const noCooldownUndefined = applyUnlockFailure(
      locked,
      "Wrong password for 'hermes'.",
      undefined,
      10_000,
    );
    if (noCooldownUndefined.kind === "locked") {
      expect(noCooldownUndefined.cooldownUntilMs).toBeNull();
    }

    const withCooldown = applyUnlockFailure(
      locked,
      "Too many failed attempts for 'hermes'. Try again in 45s.",
      45,
      10_000,
    );
    if (withCooldown.kind === "locked") {
      expect(withCooldown.cooldownUntilMs).toBe(55_000);
      expect(getCooldownRemainingSeconds(withCooldown.cooldownUntilMs, 10_000)).toBe(45);
      expect(getCooldownRemainingSeconds(withCooldown.cooldownUntilMs, 54_100)).toBe(1);
      expect(getCooldownRemainingSeconds(withCooldown.cooldownUntilMs, 55_000)).toBe(0);
    }

    // Also tracks cooldown when Extend TTL fails on an already unlocked card
    const alreadyUnlocked = createStateFromPayload({
      state: "already_unlocked",
      service: "hermes",
      entry: makeService({ status: "unlocked" }),
    });
    const extendFail = applyUnlockFailure(
      alreadyUnlocked,
      "Rate limited",
      30,
      20_000,
    );
    if (extendFail.kind === "unlocked") {
      expect(extendFail.inlineError).toBe("Rate limited");
      expect(extendFail.cooldownUntilMs).toBe(50_000);
    }
  });

  it("transitions unknown -> unlocked for immediate secrets, or unknown -> locked for ssh/oauth/deferred", () => {
    const unknown = createStateFromPayload({
      state: "unknown",
      service: "openai",
      requested_ttl: "1h",
      suggested_env_var: "OPENAI_API_KEY",
      suggested_description: "OpenAI key",
      available: [],
      cli_hint: "",
    });

    const unlockedRes = applyServiceCreated(
      unknown,
      makeService({
        service: "openai",
        status: "unlocked",
        default_ttl: "1h",
        loaded_at: "2026-12-06T20:00:00Z",
        expires_at: "2026-12-06T21:00:00Z",
      }),
      { requestedTtl: "1h" },
    );
    expect(unlockedRes.kind).toBe("unlocked");
    if (unlockedRes.kind === "unlocked") {
      expect(unlockedRes.entry.service).toBe("openai");
      expect(unlockedRes.alreadyUnlocked).toBe(false);
    }

    const sshLockedRes = applyServiceCreated(
      unknown,
      makeService({
        service: "prod-ssh",
        type: "ssh",
        status: "locked",
        key_path: "~/.ssh/id_ed25519",
        ssh_host: "prod-box",
        env_var: null,
        base_url: null,
        has_vault_file: false,
      }),
      { requestedTtl: "8h" },
    );
    expect(sshLockedRes.kind).toBe("locked");
    if (sshLockedRes.kind === "locked") {
      expect(sshLockedRes.entry.type).toBe("ssh");
      expect(sshLockedRes.ttlPreset).toBe("8h");
      expect(sshLockedRes.statusNotice).toContain("SSH passphrase");
    }

    const oauthLockedRes = applyServiceCreated(
      unknown,
      makeService({
        service: "gcp",
        type: "oauth",
        status: "locked",
        unlock_command: "gcloud auth application-default login",
        has_vault_file: false,
      }),
      { requestedTtl: "4h" },
    );
    expect(oauthLockedRes.kind).toBe("locked");
    if (oauthLockedRes.kind === "locked") {
      expect(oauthLockedRes.entry.type).toBe("oauth");
      expect(oauthLockedRes.statusNotice).toContain("Refresh Status");
    }

    const deferredSecretRes = applyServiceCreated(
      unknown,
      makeService({
        service: "openai",
        type: "secret",
        status: "locked",
        has_vault_file: false,
      }),
      { requestedTtl: "30m" },
    );
    expect(deferredSecretRes.kind).toBe("locked");
    if (deferredSecretRes.kind === "locked") {
      expect(deferredSecretRes.ttlPreset).toBe("30m");
      expect(deferredSecretRes.statusNotice).toContain("Import and unlock");
    }
  });

  it("handles OAuth Refresh Status and unlocked expiry reconciliation", () => {
    const oauthLocked = createStateFromPayload({
      state: "locked",
      service: "gcp",
      requested_ttl: "4h",
      entry: makeService({
        service: "gcp",
        type: "oauth",
        status: "locked",
        unlock_command: "gcloud auth application-default login",
        has_vault_file: false,
      }),
    });

    const stillLockedPayload: KmAppStatePayload = {
      services: [
        makeService({
          service: "gcp",
          type: "oauth",
          status: "locked",
          unlock_command: "gcloud auth application-default login",
          has_vault_file: false,
        }),
      ],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 0,
      total_count: 1,
    };
    const stillLocked = applyVaultStateRefresh(oauthLocked, stillLockedPayload);
    expect(stillLocked.kind).toBe("locked");
    if (stillLocked.kind === "locked") {
      expect(stillLocked.statusNotice).toContain("Still locked");
    }

    const nowUnlocked = applyVaultStateRefresh(oauthLocked, {
      ...stillLockedPayload,
      services: [
        makeService({
          service: "gcp",
          type: "oauth",
          status: "unlocked",
          expires_at: "2026-12-06T23:00:00Z",
        }),
      ],
      unlocked_count: 1,
    });
    expect(nowUnlocked.kind).toBe("unlocked");

    const expiredBackToLocked = applyVaultStateRefresh(nowUnlocked, stillLockedPayload);
    expect(expiredBackToLocked.kind).toBe("locked");
    if (expiredBackToLocked.kind === "locked") {
      expect(expiredBackToLocked.statusNotice).toContain("expired");
    }
  });
});

describe("Unlock Card form validation and non-secret message/CLI builders", () => {
  it("validates unlock, import & unlock, and unknown register forms", () => {
    expect(
      validateUnlockCredentialsForm({
        password: "",
        ttlPreset: "4h",
        customTtl: "",
        passwordLabel: "Vault Password",
      }).ok,
    ).toBe(false);

    expect(
      validateUnlockCredentialsForm({
        password: "secret-password",
        ttlPreset: "custom",
        customTtl: "2h",
        passwordLabel: "Vault Password",
      }),
    ).toEqual({
      ok: true,
      payload: { password: "secret-password", ttl: "2h" },
    });

    const badImport = validateImportAndUnlockForm({
      service: "stripe",
      secretValue: "",
      vaultPassword: "",
      ttlPreset: "custom",
      customTtl: "0m",
    });
    expect(badImport.ok).toBe(false);
    if (!badImport.ok) {
      expect(badImport.fieldErrors.secretValue).toBeDefined();
      expect(badImport.fieldErrors.vaultPassword).toBeDefined();
      expect(badImport.fieldErrors.ttl).toBeDefined();
    }

    expect(
      validateImportAndUnlockForm({
        service: "stripe",
        secretValue: "sk_test_123",
        vaultPassword: "vault-pw",
        ttlPreset: "1h",
        customTtl: "",
      }),
    ).toEqual({
      ok: true,
      payload: {
        service: "stripe",
        secret_value: "sk_test_123",
        vault_password: "vault-pw",
        unlock_immediately: true,
        ttl: "1h",
      },
    });

    const badServiceName = validateUnknownRegisterForm(
      makeDraft({ service: "../bad" }),
      { secretValue: "sk", vaultPassword: "pw" },
    );
    expect(badServiceName.ok).toBe(false);
    if (!badServiceName.ok) {
      expect(badServiceName.fieldErrors.service).toBeDefined();
    }

    const missingImmediateSecrets = validateUnknownRegisterForm(
      makeDraft({ unlockImmediately: true }),
      { secretValue: "", vaultPassword: "" },
    );
    expect(missingImmediateSecrets.ok).toBe(false);
    if (!missingImmediateSecrets.ok) {
      expect(missingImmediateSecrets.fieldErrors.secretValue).toBeDefined();
      expect(missingImmediateSecrets.fieldErrors.vaultPassword).toBeDefined();
    }

    const badBaseUrl = validateUnknownRegisterForm(
      makeDraft({ baseUrl: "ftp://api.example.com" }),
      { secretValue: "sk", vaultPassword: "pw" },
    );
    expect(badBaseUrl.ok).toBe(false);
    if (!badBaseUrl.ok) {
      expect(badBaseUrl.fieldErrors.baseUrl).toBeDefined();
    }

    const validSecret = validateUnknownRegisterForm(
      makeDraft({ service: "openai.prod_1", ttlPreset: "8h" }),
      { secretValue: "sk-123", vaultPassword: "pw" },
    );
    expect(validSecret).toEqual({
      ok: true,
      payload: {
        service: "openai.prod_1",
        type: "secret",
        description: "OpenAI API token",
        ttl: "8h",
        env_var: "OPENAI_API_KEY",
        base_url: "",
        secret_value: "sk-123",
        vault_password: "pw",
        unlock_immediately: true,
      },
    });

    const validSsh = validateUnknownRegisterForm(
      makeDraft({
        service: "prod-ssh",
        type: "ssh",
        keyPath: "~/.ssh/id_ed25519",
        sshHost: "prod",
      }),
      { secretValue: "", vaultPassword: "" },
    );
    expect(validSsh).toEqual({
      ok: true,
      payload: {
        service: "prod-ssh",
        type: "ssh",
        description: "OpenAI API token",
        ttl: "4h",
        key_path: "~/.ssh/id_ed25519",
        ssh_host: "prod",
      },
    });
  });

  it("builds exact Continue in chat messages and CLI commands without secrets", () => {
    expect(buildContinueInChatMessage("hermes")).toBe(
      "Credential 'hermes' is unlocked. Please continue.",
    );

    const secretSvc = makeService({ service: "hermes", default_ttl: "4h" });
    expect(buildLockedCliCommand(secretSvc)).toBe("key-manager unlock hermes 4h");
    expect(buildLockedCliCommand(secretSvc, "8h")).toBe(
      "key-manager unlock hermes 8h",
    );

    const unimportedSvc = makeService({
      service: "stripe",
      has_vault_file: false,
      default_ttl: "1h",
    });
    expect(buildLockedCliCommand(unimportedSvc, "30m")).toBe(
      "key-manager import stripe && key-manager unlock stripe 30m",
    );

    const oauthSvc = makeService({
      service: "gcp",
      type: "oauth",
      unlock_command: "gcloud auth application-default login",
    });
    expect(buildLockedCliCommand(oauthSvc)).toBe(
      "gcloud auth application-default login",
    );

    expect(buildUnknownCliHint("stripe", "  custom hint  ")).toBe("custom hint");
    expect(
      buildUnknownCliHint("stripe", "", {
        service: "stripe",
        envVar: "STRIPE_KEY",
        ttlPreset: "1h",
      }),
    ).toContain("key-manager add stripe --type secret --env-var STRIPE_KEY");
  });
});

function makeV2Security(
  overrides: Partial<VaultSecuritySummary> = {},
): VaultSecuritySummary {
  return {
    vault_version: "v2",
    vault_id: "vault-test-id",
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
        label: "Mac Touch ID",
        enforces_user_presence: true,
        detail: "Secure Enclave ready",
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
        detail: "macOS host",
      },
    ],
    slots: [
      {
        slot_id: "pw-1",
        slot_type: "password",
        label: "Master Password",
        created_at: "2026-12-06T00:00:00Z",
      },
      {
        slot_id: "touchid-1",
        slot_type: "macos_touchid",
        label: "Mac Touch ID",
        created_at: "2026-12-06T00:00:00Z",
      },
    ],
    ...overrides,
  };
}

describe("Vault v2 Tap Eligibility, Fallback, and Passwordless Validation", () => {
  it("resolves tap eligibility across Touch ID, multi-FIDO2, Windows Hello, sealed sessions, v1 entries, and SSH keys", () => {
    const v2Secret = makeService({ vault_format: "v2" });

    // v2 Touch ID
    const touchIdElig = resolveTapEligibility(v2Secret, makeV2Security());
    expect(touchIdElig.isV2).toBe(true);
    expect(touchIdElig.canTap).toBe(true);
    expect(touchIdElig.availableSlots).toHaveLength(1);
    expect(touchIdElig.fallbackReason).toBeNull();

    // Multiple FIDO2 Titan keys
    const multiFidoSecurity = makeV2Security({
      default_tap_slot_id: "titan-primary",
      slots: [
        {
          slot_id: "pw-1",
          slot_type: "password",
          label: "Master Password",
          created_at: "",
        },
        {
          slot_id: "titan-primary",
          slot_type: "fido2_hmac",
          label: "Google Titan Primary",
          created_at: "",
        },
        {
          slot_id: "titan-backup",
          slot_type: "fido2_hmac",
          label: "Google Titan Backup",
          created_at: "",
        },
      ],
    });
    const multiFidoElig = resolveTapEligibility(v2Secret, multiFidoSecurity);
    expect(multiFidoElig.canTap).toBe(true);
    expect(multiFidoElig.availableSlots.map((s) => s.slot_id)).toEqual([
      "titan-primary",
      "titan-backup",
    ]);

    // Windows Hello
    const winHelloSecurity = makeV2Security({
      default_tap_slot_id: "win-hello-1",
      providers: [
        {
          slot_type: "windows_hello",
          available: true,
          label: "Windows Hello",
          enforces_user_presence: true,
          detail: "TPM 2.0 ready",
        },
      ],
      slots: [
        {
          slot_id: "win-hello-1",
          slot_type: "windows_hello",
          label: "Windows Hello",
          created_at: "",
        },
      ],
    });
    const winHelloElig = resolveTapEligibility(v2Secret, winHelloSecurity);
    expect(winHelloElig.canTap).toBe(true);
    expect(winHelloElig.availableSlots[0]?.slot_type).toBe("windows_hello");

    // Sealed workday session
    const sealedElig = resolveTapEligibility(
      v2Secret,
      makeV2Security({
        session_mode: "password_session_plus_tap",
        session_unsealed: false,
      }),
    );
    expect(sealedElig.sessionSealed).toBe(true);
    expect(sealedElig.canTap).toBe(false);
    expect(sealedElig.fallbackReason).toContain("Workday session is sealed");

    // Unmigrated v1 entry on a v2 vault
    const legacyEntryElig = resolveTapEligibility(
      makeService({ vault_format: "v1" }),
      makeV2Security(),
    );
    expect(legacyEntryElig.isLegacyV1Entry).toBe(true);
    expect(legacyEntryElig.canTap).toBe(false);
    expect(legacyEntryElig.fallbackReason).toContain("Legacy v1 secret");

    // External unvaulted SSH key
    const externalSshElig = resolveTapEligibility(
      makeService({
        service: "pi-ssh",
        type: "ssh",
        ssh_managed_in_vault: false,
        has_vault_file: false,
      }),
      makeV2Security(),
    );
    expect(externalSshElig.isExternalUnvaultedSsh).toBe(true);
    expect(externalSshElig.canTap).toBe(false);
    expect(externalSshElig.fallbackReason).toContain("External SSH key");

    // Vault-managed SSH key CAN tap on v2
    const managedSshElig = resolveTapEligibility(
      makeService({
        service: "pi-ssh",
        type: "ssh",
        ssh_managed_in_vault: true,
        has_vault_file: true,
        vault_format: "v2",
      }),
      makeV2Security(),
    );
    expect(managedSshElig.isExternalUnvaultedSsh).toBe(false);
    expect(managedSshElig.canTap).toBe(true);

    // Waiting labels (re-exported from shared/types)
    expect(formatTapWaitingLabel(touchIdElig.availableSlots[0])).toBe(
      "Waiting for Touch ID...",
    );
    expect(formatTapWaitingLabel(multiFidoElig.availableSlots[0])).toBe(
      "Touch your security key...",
    );
    expect(formatTapWaitingLabel(winHelloElig.availableSlots[0])).toBe(
      "Waiting for Windows Hello...",
    );
    expect(formatTapWaitingLabel(null)).toBe("Waiting for verification...");

    // Google-auth slot-specific switch-back & retry labels
    expect(formatTapSlotShortLabel(touchIdElig.availableSlots[0])).toBe(
      "Touch ID",
    );
    expect(formatUseTapInsteadLabel(touchIdElig.availableSlots[0])).toBe(
      "Use Touch ID instead",
    );
    expect(formatUseTapInsteadLabel(multiFidoElig.availableSlots[0])).toBe(
      "Use Google Titan Primary instead",
    );
    expect(formatUseTapInsteadLabel(winHelloElig.availableSlots[0])).toBe(
      "Use Windows Hello instead",
    );
    expect(formatUseTapInsteadLabel(null)).toBe("Use tap unlock instead");
    expect(formatRetryTapLabel(touchIdElig.availableSlots[0])).toBe(
      "Retry Touch ID",
    );
    expect(formatRetryTapLabel(multiFidoElig.availableSlots[0])).toBe(
      "Retry Google Titan Primary",
    );
  });

  it("falls back automatically from tap to password while preserving 4h and custom TTLs in locked and unlocked states", () => {
    const security = makeV2Security();

    // Locked state with 4h TTL
    const locked4h = createStateFromPayload({
      state: "locked",
      service: "rpi",
      requested_ttl: "4h",
      entry: makeService({ service: "rpi", vault_format: "v2" }),
      vault_security: security,
    });
    expect(locked4h.kind).toBe("locked");
    if (locked4h.kind === "locked") {
      expect(locked4h.authMode).toBe("tap");
      expect(locked4h.selectedSlotId).toBe("touchid-1");
      expect(locked4h.ttlPreset).toBe("4h");
    }

    const locked4hFallback = applyUnlockFailure(
      locked4h,
      "Touch ID cancelled by user.",
      undefined,
      10_000,
      { fromTap: true },
    );
    expect(locked4hFallback.kind).toBe("locked");
    if (locked4hFallback.kind === "locked") {
      expect(locked4hFallback.authMode).toBe("password");
      expect(locked4hFallback.ttlPreset).toBe("4h");
      expect(locked4hFallback.customTtl).toBe("");
      expect(locked4hFallback.inlineError).toBe("Touch ID cancelled by user.");
    }

    // Locked state with custom 2h30m TTL + sessionSealed
    const lockedCustom = createStateFromPayload({
      state: "locked",
      service: "rpi",
      requested_ttl: "2h30m",
      entry: makeService({ service: "rpi", vault_format: "v2" }),
      vault_security: security,
    });
    const lockedCustomFallback = applyUnlockFailure(
      lockedCustom,
      "Workday session is sealed.",
      undefined,
      20_000,
      { fromTap: true, sessionSealed: true },
    );
    expect(lockedCustomFallback.kind).toBe("locked");
    if (lockedCustomFallback.kind === "locked") {
      expect(lockedCustomFallback.authMode).toBe("password");
      expect(lockedCustomFallback.ttlPreset).toBe("custom");
      expect(lockedCustomFallback.customTtl).toBe("2h30m");
      expect(lockedCustomFallback.vaultSecurity?.session_unsealed).toBe(false);
    }

    // Unlocked state (Extend TTL) with custom 2h30m TTL
    const unlocked = createStateFromPayload({
      state: "already_unlocked",
      service: "rpi",
      entry: makeService({
        service: "rpi",
        status: "unlocked",
        default_ttl: "2h30m",
        vault_format: "v2",
      }),
      vault_security: security,
    });
    expect(unlocked.kind).toBe("unlocked");
    if (unlocked.kind === "unlocked") {
      expect(unlocked.authMode).toBe("tap");
      expect(unlocked.extendTtlPreset).toBe("custom");
      expect(unlocked.extendCustomTtl).toBe("2h30m");
    }

    const extendFallback = applyUnlockFailure(
      unlocked,
      "Security key tap timed out.",
      undefined,
      30_000,
      { fromTap: true },
    );
    expect(extendFallback.kind).toBe("unlocked");
    if (extendFallback.kind === "unlocked") {
      expect(extendFallback.authMode).toBe("password");
      expect(extendFallback.extendTtlPreset).toBe("custom");
      expect(extendFallback.extendCustomTtl).toBe("2h30m");
      expect(extendFallback.inlineError).toBe("Security key tap timed out.");
    }
  });

  it("preserves and refreshes vaultSecurity across unlock success, service creation, and state refresh", () => {
    const security = makeV2Security();
    const locked = createStateFromPayload({
      state: "locked",
      service: "hermes",
      requested_ttl: "4h",
      entry: makeService({ vault_format: "v2" }),
      vault_security: security,
    });

    const unlocked = applyUnlockSuccess(
      locked,
      makeService({ status: "unlocked", vault_format: "v2" }),
    );
    expect(unlocked.kind).toBe("unlocked");
    if (unlocked.kind === "unlocked") {
      expect(unlocked.vaultSecurity?.vault_version).toBe("v2");
      expect(unlocked.authMode).toBe("tap");
      expect(unlocked.selectedSlotId).toBe("touchid-1");
    }

    const sealedRefresh = applyVaultStateRefresh(unlocked, {
      services: [makeService({ status: "unlocked", vault_format: "v2" })],
      audit_log: [],
      manifest_path: "/tmp/manifest.yaml",
      manifest_yaml: "",
      unlocked_count: 1,
      total_count: 1,
      vault_security: makeV2Security({
        session_mode: "password_session_plus_tap",
        session_unsealed: false,
      }),
    });
    expect(sealedRefresh.kind).toBe("unlocked");
    if (sealedRefresh.kind === "unlocked") {
      expect(sealedRefresh.vaultSecurity?.session_unsealed).toBe(false);
      expect(sealedRefresh.authMode).toBe("password");
    }
  });

  it("supports passwordless v2 tap and Master Password validation for Import & Unknown Register forms", () => {
    // v2 tap import: no vaultPassword required
    const v2TapImport = validateImportAndUnlockForm(
      {
        service: "stripe",
        secretValue: "sk_live_abc",
        vaultPassword: "",
        ttlPreset: "4h",
        customTtl: "",
      },
      { isV2: true, authMode: "tap", slotId: "touchid-1" },
    );
    expect(v2TapImport).toEqual({
      ok: true,
      payload: {
        service: "stripe",
        secret_value: "sk_live_abc",
        vault_password: "",
        unlock_immediately: true,
        ttl: "4h",
        auth_method: "tap",
        slot_id: "touchid-1",
      },
    });

    // v2 password import: requires Master Password
    const v2PwMissing = validateImportAndUnlockForm(
      {
        service: "stripe",
        secretValue: "sk_live_abc",
        vaultPassword: "",
        ttlPreset: "4h",
        customTtl: "",
      },
      { isV2: true, authMode: "password" },
    );
    expect(v2PwMissing.ok).toBe(false);
    if (!v2PwMissing.ok) {
      expect(v2PwMissing.fieldErrors.vaultPassword).toBe(
        "Master password is required.",
      );
    }

    const v2PwValid = validateImportAndUnlockForm(
      {
        service: "stripe",
        secretValue: "sk_live_abc",
        vaultPassword: "master-password",
        ttlPreset: "1h",
        customTtl: "",
      },
      { isV2: true, authMode: "password" },
    );
    expect(v2PwValid).toEqual({
      ok: true,
      payload: {
        service: "stripe",
        secret_value: "sk_live_abc",
        vault_password: "master-password",
        unlock_immediately: true,
        ttl: "1h",
        auth_method: "password",
      },
    });

    // v2 tap unknown registration: no vaultPassword required, omits vault_password
    const v2TapRegister = validateUnknownRegisterForm(
      makeDraft({ service: "openai", ttlPreset: "4h", unlockImmediately: true }),
      { secretValue: "sk-v2-key", vaultPassword: "" },
      { isV2: true, authMode: "tap", slotId: "titan-primary" },
    );
    expect(v2TapRegister).toEqual({
      ok: true,
      payload: {
        service: "openai",
        type: "secret",
        description: "OpenAI API token",
        ttl: "4h",
        env_var: "OPENAI_API_KEY",
        base_url: "",
        secret_value: "sk-v2-key",
        unlock_immediately: true,
        auth_method: "tap",
        slot_id: "titan-primary",
      },
    });

    // v2 password unknown registration: requires Master Password
    const v2PwRegisterMissing = validateUnknownRegisterForm(
      makeDraft({ service: "openai", unlockImmediately: true }),
      { secretValue: "sk-v2-key", vaultPassword: "" },
      { isV2: true, authMode: "password" },
    );
    expect(v2PwRegisterMissing.ok).toBe(false);
    if (!v2PwRegisterMissing.ok) {
      expect(v2PwRegisterMissing.fieldErrors.vaultPassword).toBe(
        "Master password is required.",
      );
    }

    const v2PwRegisterValid = validateUnknownRegisterForm(
      makeDraft({ service: "openai", unlockImmediately: true }),
      { secretValue: "sk-v2-key", vaultPassword: "master-password" },
      { isV2: true, authMode: "password" },
    );
    expect(v2PwRegisterValid).toEqual({
      ok: true,
      payload: {
        service: "openai",
        type: "secret",
        description: "OpenAI API token",
        ttl: "4h",
        env_var: "OPENAI_API_KEY",
        base_url: "",
        secret_value: "sk-v2-key",
        vault_password: "master-password",
        unlock_immediately: true,
        auth_method: "password",
      },
    });

    // Policy fields & Vault v2 auth across SSH/OAuth
    const v2PolicySecret = validateUnknownRegisterForm(
      makeDraft({
        service: "gh-api",
        allowedCommandsRaw: "gh",
        allowShell: true,
        lockOnSleep: true,
        confirmEachUse: true,
        unlockImmediately: true,
      }),
      { secretValue: "ghp_123", vaultPassword: "" },
      { isV2: true, authMode: "tap", slotId: "titan-primary" },
    );
    expect(v2PolicySecret.ok).toBe(true);
    if (v2PolicySecret.ok) {
      expect(v2PolicySecret.payload.allowed_commands).toEqual(["gh"]);
      expect(v2PolicySecret.payload.allow_shell).toBeUndefined();
      expect(v2PolicySecret.payload.lock_on_sleep).toBe(true);
      expect(v2PolicySecret.payload.confirm_each_use).toBe(true);
    }

    const v2SshMissingPw = validateUnknownRegisterForm(
      makeDraft({
        service: "prod-ssh",
        type: "ssh",
        keyPath: "~/.ssh/id_ed25519",
        sshHost: "prod-box",
      }),
      { secretValue: "", vaultPassword: "" },
      { isV2: true, authMode: "password" },
    );
    expect(v2SshMissingPw.ok).toBe(false);
  });
});
