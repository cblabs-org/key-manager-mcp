import { describe, expect, it } from "vitest";
import { extractToolPayload, toFileUri } from "./app-client";
import {
  computeProgressRatio,
  computeRemainingSeconds,
  formatCountdown,
  getTtlUrgency,
  isValidTtlInput,
  parseDurationSeconds,
} from "./ttl";
import {
  isValidServiceName,
  KmAppLockPayloadSchema,
  KmAppMutatePayloadSchema,
  KmAppRemovePayloadSchema,
  KmAppStatePayloadSchema,
  KmAppUnlockPayloadSchema,
  OpenVaultPayloadSchema,
  RequestUnlockPayloadSchema,
  SERVICE_NAME_REGEX,
  ServiceSummarySchema,
} from "./types";

describe("TTL calculations & formatting", () => {
  it("computes remaining seconds accurately and clamps expired timestamps to 0", () => {
    const now = Date.parse("2026-12-06T20:00:00.000Z");
    expect(computeRemainingSeconds("2026-12-06T20:05:30.900Z", now)).toBe(330);
    expect(computeRemainingSeconds("2026-12-06T20:00:00.000Z", now)).toBe(0);
    expect(computeRemainingSeconds("2026-12-06T19:55:00.000Z", now)).toBe(0);
    expect(computeRemainingSeconds(null, now)).toBe(0);
    expect(computeRemainingSeconds(undefined, now)).toBe(0);
    expect(computeRemainingSeconds("not-a-date", now)).toBe(0);
  });

  it("formats countdown strings cleanly across hours, minutes, seconds, and expiry", () => {
    expect(formatCountdown(14345)).toBe("3h 59m 05s");
    expect(formatCountdown(3600)).toBe("1h 00m 00s");
    expect(formatCountdown(899)).toBe("14m 59s");
    expect(formatCountdown(65)).toBe("1m 05s");
    expect(formatCountdown(45)).toBe("45s");
    expect(formatCountdown(0)).toBe("expired");
    expect(formatCountdown(-10)).toBe("expired");
    expect(formatCountdown(Number.NaN)).toBe("expired");
  });

  it("classifies urgency at 15m (900s), 5m (300s), and 0s boundaries", () => {
    expect(getTtlUrgency(14400)).toBe("ok");
    expect(getTtlUrgency(900)).toBe("ok");
    expect(getTtlUrgency(899)).toBe("warning");
    expect(getTtlUrgency(300)).toBe("warning");
    expect(getTtlUrgency(299)).toBe("danger");
    expect(getTtlUrgency(1)).toBe("danger");
    expect(getTtlUrgency(0)).toBe("expired");
    expect(getTtlUrgency(-1)).toBe("expired");
  });

  it("computes clamped progress ratio between loaded_at and expires_at", () => {
    const loaded = "2026-12-06T18:00:00Z";
    const expires = "2026-12-06T22:00:00Z";
    expect(
      computeProgressRatio(loaded, expires, Date.parse("2026-12-06T18:00:00Z")),
    ).toBe(1);
    expect(
      computeProgressRatio(loaded, expires, Date.parse("2026-12-06T20:00:00Z")),
    ).toBe(0.5);
    expect(
      computeProgressRatio(loaded, expires, Date.parse("2026-12-06T22:00:00Z")),
    ).toBe(0);
    expect(
      computeProgressRatio(loaded, expires, Date.parse("2026-12-06T23:00:00Z")),
    ).toBe(0);
    expect(
      computeProgressRatio(loaded, expires, Date.parse("2026-12-06T17:00:00Z")),
    ).toBe(1);
    expect(computeProgressRatio(null, expires)).toBe(0);
    expect(computeProgressRatio(expires, loaded)).toBe(0);
  });

  it("validates TTL duration inputs identically to backend parse_duration", () => {
    expect(parseDurationSeconds("4h")).toBe(14400);
    expect(parseDurationSeconds("30m")).toBe(1800);
    expect(parseDurationSeconds("2h30m15s")).toBe(9015);
    expect(parseDurationSeconds("3600")).toBe(3600);
    expect(isValidTtlInput("90s")).toBe(true);

    expect(isValidTtlInput("")).toBe(false);
    expect(isValidTtlInput("0")).toBe(false);
    expect(isValidTtlInput("0h")).toBe(false);
    expect(isValidTtlInput("-1h")).toBe(false);
    expect(isValidTtlInput("4h foo")).toBe(false);
    expect(isValidTtlInput("abc")).toBe(false);

    // Bounded by MAX_TTL_SECONDS (7 days = 168h = 604800s)
    expect(parseDurationSeconds("168h")).toBe(7 * 24 * 3600);
    expect(parseDurationSeconds(String(7 * 24 * 3600))).toBe(7 * 24 * 3600);
    expect(parseDurationSeconds("169h")).toBeNull();
    expect(isValidTtlInput(String(7 * 24 * 3600 + 1))).toBe(false);
  });
});

describe("Service name & Zod payload schemas", () => {
  it("validates service names against SERVICE_NAME_REGEX", () => {
    expect(SERVICE_NAME_REGEX.test("hermes")).toBe(true);
    expect(isValidServiceName("ota-signing.v1_key")).toBe(true);
    expect(isValidServiceName("a".repeat(64))).toBe(true);

    expect(isValidServiceName("")).toBe(false);
    expect(isValidServiceName("-leading-dash")).toBe(false);
    expect(isValidServiceName(".hidden")).toBe(false);
    expect(isValidServiceName("../secret")).toBe(false);
    expect(isValidServiceName("has space")).toBe(false);
    expect(isValidServiceName("a".repeat(65))).toBe(false);
  });

  it("parses ServiceSummary objects across secret, ssh, and oauth types", () => {
    const unlockedSecret = ServiceSummarySchema.parse({
      service: "hermes",
      type: "secret",
      description: "Hermes API",
      status: "unlocked",
      ttl_remaining: "3h59m",
      ttl_seconds: 14340,
      loaded_at: "2026-12-06T19:00:00+00:00",
      expires_at: "2026-12-06T23:00:00+00:00",
      default_ttl: "4h",
      env_var: "HERMES_API_KEY",
      base_url: "http://192.168.51.2:8642",
      auth_header: "Authorization",
      ssh_host: null,
      key_path: null,
      unlock_command: null,
      has_vault_file: true,
      cli_unlock_command: "key-manager unlock hermes 4h",
    });
    expect(unlockedSecret.status).toBe("unlocked");
    expect(unlockedSecret.has_vault_file).toBe(true);

    const notImportedSecret = ServiceSummarySchema.parse({
      service: "new-api",
      type: "secret",
      status: "locked",
      has_vault_file: false,
    });
    expect(notImportedSecret.description).toBe("");
    expect(notImportedSecret.default_ttl).toBe("4h");
    expect(notImportedSecret.has_vault_file).toBe(false);

    const oauthSvc = ServiceSummarySchema.parse({
      service: "gcp",
      type: "oauth",
      status: "locked",
      unlock_command: "gcloud auth application-default login",
    });
    expect(oauthSvc.type).toBe("oauth");
    expect(oauthSvc.has_vault_file).toBe(false);
  });

  it("parses KmAppUnlockPayload for success, zero-cooldown failure, and lockout", () => {
    const okPayload = KmAppUnlockPayloadSchema.parse({
      ok: true,
      entry: {
        service: "hermes",
        type: "secret",
        status: "unlocked",
        has_vault_file: true,
      },
    });
    expect(okPayload.ok).toBe(true);

    const wrongPassword = KmAppUnlockPayloadSchema.parse({
      ok: false,
      error: "Wrong password for 'hermes'.",
      retry_after_seconds: 0,
    });
    expect(wrongPassword.ok).toBe(false);
    if (!wrongPassword.ok) {
      expect(wrongPassword.retry_after_seconds).toBe(0);
    }

    const rateLimited = KmAppUnlockPayloadSchema.parse({
      ok: false,
      error: "Too many failed attempts for 'hermes'. Try again in 60s.",
      retry_after_seconds: 60,
    });
    expect(rateLimited.ok).toBe(false);
    if (!rateLimited.ok) {
      expect(rateLimited.retry_after_seconds).toBe(60);
    }
  });

  it("parses all 4 RequestUnlockPayload states (locked, already_unlocked, unknown, error)", () => {
    const locked = RequestUnlockPayloadSchema.parse({
      state: "locked",
      service: "hermes",
      requested_ttl: "2h",
      entry: {
        service: "hermes",
        type: "secret",
        status: "locked",
        has_vault_file: true,
      },
    });
    expect(locked.state).toBe("locked");

    const alreadyUnlocked = RequestUnlockPayloadSchema.parse({
      state: "already_unlocked",
      service: "hermes",
      entry: {
        service: "hermes",
        type: "secret",
        status: "unlocked",
        has_vault_file: true,
      },
    });
    expect(alreadyUnlocked.state).toBe("already_unlocked");

    const unknown = RequestUnlockPayloadSchema.parse({
      state: "unknown",
      service: "stripe",
      requested_ttl: "4h",
      suggested_env_var: "STRIPE_API_KEY",
      suggested_description: "Stripe API key",
      available: ["hermes", "github-ssh"],
      cli_hint: "key-manager add stripe ...",
    });
    expect(unknown.state).toBe("unknown");
    if (unknown.state === "unknown") {
      expect(unknown.available).toEqual(["hermes", "github-ssh"]);
      expect(unknown.suggested_env_var).toBe("STRIPE_API_KEY");
    }

    const err = RequestUnlockPayloadSchema.parse({
      state: "error",
      error: "TTL must be positive",
    });
    expect(err.state).toBe("error");
    if (err.state === "error") {
      expect(err.error).toBe("TTL must be positive");
    }
  });

  it("parses open_vault, km_app_state, lock, mutate, and remove payloads", () => {
    const vaultState = OpenVaultPayloadSchema.parse({
      services: [
        {
          service: "hermes",
          type: "secret",
          status: "unlocked",
          has_vault_file: true,
        },
      ],
      audit_log: [
        {
          timestamp: "2026-12-06T20:00:00+00:00",
          service: "hermes",
          tool: "authenticated_request",
          target: "GET /health",
          ok: true,
          detail: "HTTP 200",
        },
      ],
      manifest_path: "/Users/test/.key-manager/manifest.yaml",
      unlocked_count: 1,
      total_count: 1,
      filter: "unlocked",
      focus_service: "hermes",
    });
    expect(vaultState.audit_log).toHaveLength(1);
    expect(KmAppStatePayloadSchema.parse(vaultState).total_count).toBe(1);

    expect(
      KmAppLockPayloadSchema.parse({ ok: true, removed: true, count: 1 }),
    ).toEqual({ ok: true, removed: true, count: 1 });

    expect(
      KmAppMutatePayloadSchema.parse({
        ok: true,
        entry: {
          service: "ssh-prod",
          type: "ssh",
          status: "locked",
          key_path: "/Users/test/.ssh/id_ed25519",
          ssh_host: "prod",
        },
      }).ok,
    ).toBe(true);

    expect(
      KmAppRemovePayloadSchema.parse({
        ok: true,
        service: "ssh-prod",
        deleted_vault_file: false,
      }),
    ).toEqual({
      ok: true,
      service: "ssh-prod",
      deleted_vault_file: false,
    });
  });
});

describe("App client payload & URI helpers", () => {
  it("extracts structuredContent first and falls back to JSON text content", () => {
    expect(
      extractToolPayload({
        structuredContent: { state: "locked", service: "hermes" },
        content: [{ type: "text", text: '{"ignored":true}' }],
      }),
    ).toEqual({ state: "locked", service: "hermes" });

    expect(
      extractToolPayload({
        content: [{ type: "text", text: '{"ok":true,"count":2}' }],
      }),
    ).toEqual({ ok: true, count: 2 });

    expect(
      extractToolPayload({
        isError: true,
        content: [{ type: "text", text: "UI client required." }],
      }),
    ).toEqual({ ok: false, error: "UI client required." });
  });

  it("normalizes local file paths and file:// URIs", () => {
    expect(toFileUri("/Users/mcneillm/.key-manager/manifest.yaml")).toBe(
      "file:///Users/mcneillm/.key-manager/manifest.yaml",
    );
    expect(toFileUri("/Users/mcneillm/my vault/manifest.yaml")).toBe(
      "file:///Users/mcneillm/my%20vault/manifest.yaml",
    );
    expect(toFileUri("file:///Users/mcneillm/.key-manager/manifest.yaml")).toBe(
      "file:///Users/mcneillm/.key-manager/manifest.yaml",
    );
    expect(toFileUri("relative/path.yaml")).toBeNull();
    expect(toFileUri("   ")).toBeNull();
  });
});
