import { describe, expect, it } from "vitest";
import type {
  KmAppStatePayload,
  RequestUnlockPayload,
  ServiceSummary,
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
  getCooldownRemainingSeconds,
  parseToolResultToState,
  resolveEffectiveTtl,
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
