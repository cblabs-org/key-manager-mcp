/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/vault/state.ts
 * Description: Pure Vault Console state store, filter/card plan helpers, and form
 *              validation logic for services, slots, setup, and migration.
 * Exported API: createInitialVaultState, mergeVaultPayload, resolveCardActionPlan, validateAddServiceForm, validateVaultInitForm, validateVaultMigrateForm
 */

import {
  computeRemainingSeconds,
  formatCountdown,
  isValidTtlInput,
  TTL_PRESETS,
} from "../shared/ttl";
import {
  findRiskyInterpreterCommands,
  formatRetryTapLabel,
  formatTapUnlockCta,
  formatTapWaitingLabel,
  getEnrolledAvailableTapSlots,
  isValidServiceName,
  parseAllowedCommandsInput,
  resolvePrimaryTapSlot,
  RISKY_INTERPRETER_COMMANDS,
  type AddServiceInput,
  type AuditEvent,
  type ChangeMasterPasswordInput,
  type ImportSecretInput,
  type KeySlotSummary,
  type KmAppStatePayload,
  type OpenVaultPayload,
  type ServiceSummary,
  type ServiceType,
  type SessionMode,
  type TapSlotType,
  type VaultInitInput,
  type VaultMigrateInput,
  type VaultSecuritySummary,
} from "../shared/types";

export type FilterPill = "all" | "unlocked" | "locked" | "secret" | "ssh" | "oauth";
export type VaultTab = "vault" | "audit";
export type DrawerKind = "unlock" | "extend" | null;
export type BannerTone = "info" | "success" | "warning" | "danger";
export type CardAuthMode = "tap" | "password";
export type CardBusyAction = "tap" | "password" | "lock" | null;

export interface V2AuthContext {
  isV2?: boolean;
  authMode?: CardAuthMode;
  slotId?: string | null;
}

export const FILTER_PILLS: ReadonlyArray<{ id: FilterPill; label: string }> = [
  { id: "all", label: "All" },
  { id: "unlocked", label: "Unlocked" },
  { id: "locked", label: "Locked" },
  { id: "secret", label: "Secret" },
  { id: "ssh", label: "SSH" },
  { id: "oauth", label: "OAuth" },
];

const PILL_IDS = new Set<string>(FILTER_PILLS.map((pill) => pill.id));

export interface ServiceCardUiState {
  detailsOpen: boolean;
  openDrawer: DrawerKind;
  ttlPreset: string;
  customTtl: string;
  authMode: CardAuthMode;
  selectedSlotId: string | null;
  inlineError: string | null;
  cooldownUntilMs: number | null;
  busy: boolean;
  busyAction?: CardBusyAction;
  feedbackText: string | null;
}

export interface GlobalBanner {
  tone: BannerTone;
  message: string;
}

export interface VaultState {
  services: ServiceSummary[];
  auditLog: AuditEvent[];
  manifestPath: string;
  manifestYaml: string;
  unlockedCount: number;
  totalCount: number;
  vaultSecurity: VaultSecuritySummary | null;
  setupBannerDismissed: boolean;
  activeTab: VaultTab;
  activePill: FilterPill;
  searchQuery: string;
  focusService: string | null;
  auditServiceFilter: string;
  auditSearchQuery: string;
  isLoading: boolean;
  isConnected: boolean;
  hasInitialHydration: boolean;
  auxPaneFileUnsupported: boolean;
  globalBanner: GlobalBanner | null;
  cardStates: Record<string, ServiceCardUiState>;
  zeroCrossRefreshed: Record<string, string>;
}

export function resolveInitialTtlSelection(
  defaultTtl: string | null | undefined,
): { ttlPreset: string; customTtl: string } {
  const trimmed = (defaultTtl ?? "").trim();
  if (!trimmed) {
    return { ttlPreset: "4h", customTtl: "" };
  }
  if ((TTL_PRESETS as readonly string[]).includes(trimmed)) {
    return { ttlPreset: trimmed, customTtl: "" };
  }
  if (isValidTtlInput(trimmed)) {
    return { ttlPreset: "custom", customTtl: trimmed };
  }
  return { ttlPreset: "4h", customTtl: "" };
}

export function resolveEffectiveTtl(
  ttlPreset: string,
  customTtl: string,
): { valid: true; ttl: string } | { valid: false; error: string } {
  const candidate =
    ttlPreset === "custom" ? customTtl.trim() : ttlPreset.trim();
  if (!candidate || !isValidTtlInput(candidate)) {
    return {
      valid: false,
      error: "Enter a positive TTL up to 7d (such as 30m, 2h30m, or 90s).",
    };
  }
  return { valid: true, ttl: candidate };
}

/**
 * Determine whether a Vault v2 presence tap slot can currently unlock/encrypt
 * credentials without requiring a password prompt.
 */
export function isVaultTapAvailable(
  vaultSecurity: VaultSecuritySummary | null | undefined,
): boolean {
  if (!vaultSecurity || vaultSecurity.vault_version !== "v2") {
    return false;
  }
  if (
    vaultSecurity.session_mode === "password_session_plus_tap" &&
    !vaultSecurity.session_unsealed
  ) {
    return false;
  }
  return getEnrolledAvailableTapSlots(vaultSecurity).length > 0;
}

/**
 * Determine whether a specific service card is eligible for 1-click tap unlock/extend.
 */
export function isServiceTapEligible(
  svc: ServiceSummary,
  vaultSecurity: VaultSecuritySummary | null | undefined,
): boolean {
  if (!isVaultTapAvailable(vaultSecurity)) {
    return false;
  }
  if (svc.type === "oauth") {
    return false;
  }
  if (svc.vault_format === "v1") {
    return false;
  }
  if (svc.type === "ssh" && !svc.ssh_managed_in_vault) {
    return false;
  }
  return true;
}

export function createCardUiState(
  svc: ServiceSummary,
  vaultSecurity: VaultSecuritySummary | null = null,
): ServiceCardUiState {
  const initialTtl = resolveInitialTtlSelection(svc.default_ttl);
  const canTap = isServiceTapEligible(svc, vaultSecurity);
  const primarySlot: KeySlotSummary | null = canTap
    ? resolvePrimaryTapSlot(vaultSecurity)
    : null;
  return {
    detailsOpen: false,
    openDrawer: null,
    ttlPreset: initialTtl.ttlPreset,
    customTtl: initialTtl.customTtl,
    authMode: canTap ? "tap" : "password",
    selectedSlotId: primarySlot?.slot_id ?? null,
    inlineError: null,
    cooldownUntilMs: null,
    busy: false,
    busyAction: null,
    feedbackText: null,
  };
}

export type CardPrimaryAction =
  | {
      kind: "tap_unlock";
      label: string;
      waitingLabel: string;
      slot: KeySlotSummary;
    }
  | {
      kind: "tap_extend";
      label: string;
      waitingLabel: string;
      slot: KeySlotSummary;
    }
  | {
      kind: "drawer_unlock";
      label: "Unlock";
    }
  | {
      kind: "import_secret";
      label: "Import Secret";
    }
  | {
      kind: "copy_oauth";
      label: "Copy Unlock Command";
    }
  | {
      kind: "lock";
      label: "Lock";
    };

export interface CardActionPlan {
  tapEligible: boolean;
  availableTapSlots: KeySlotSummary[];
  activeSlot: KeySlotSummary | null;
  alternativeTapSlots: KeySlotSummary[];
  primaryAction: CardPrimaryAction;
  secondaryDrawerToggle: {
    label: "Try another way" | "Options" | "Extend";
    drawerKind: "unlock" | "extend";
    quiet: boolean;
  } | null;
  showLockButton: boolean;
  showCopyCli: boolean;
  showMigrateToV2: boolean;
  drawerTapButton: {
    label: string;
    slot: KeySlotSummary;
    isRetry: boolean;
  } | null;
}

/**
 * Compute the Google-auth least-friction button and inline drawer hierarchy
 * for a Vault Console service card.
 */
export function resolveCardActionPlan(
  svc: ServiceSummary,
  ui: Pick<ServiceCardUiState, "selectedSlotId" | "inlineError">,
  vaultSecurity: VaultSecuritySummary | null | undefined,
): CardActionPlan {
  const showMigrateToV2 =
    svc.vault_format === "v1" && vaultSecurity?.vault_version === "v2";

  const canTapService =
    isServiceTapEligible(svc, vaultSecurity) &&
    !(svc.status === "locked" && svc.type === "secret" && !svc.has_vault_file);
  const availableTapSlots = canTapService
    ? getEnrolledAvailableTapSlots(vaultSecurity)
    : [];
  const activeSlot = canTapService
    ? resolvePrimaryTapSlot(vaultSecurity, ui.selectedSlotId)
    : null;
  const tapEligible = Boolean(canTapService && activeSlot);
  const alternativeTapSlots =
    tapEligible && activeSlot
      ? availableTapSlots.filter((s) => s.slot_id !== activeSlot.slot_id)
      : [];

  if (svc.status === "unlocked") {
    if (svc.type === "oauth") {
      return {
        tapEligible: false,
        availableTapSlots: [],
        activeSlot: null,
        alternativeTapSlots: [],
        primaryAction: { kind: "lock", label: "Lock" },
        secondaryDrawerToggle: null,
        showLockButton: true,
        showCopyCli: false,
        showMigrateToV2,
        drawerTapButton: null,
      };
    }

    if (tapEligible && activeSlot) {
      const isRetry = Boolean(ui.inlineError);
      return {
        tapEligible: true,
        availableTapSlots,
        activeSlot,
        alternativeTapSlots,
        primaryAction: {
          kind: "tap_extend",
          label: "Extend",
          waitingLabel: formatTapWaitingLabel(activeSlot),
          slot: activeSlot,
        },
        secondaryDrawerToggle: {
          label: "Options",
          drawerKind: "extend",
          quiet: true,
        },
        showLockButton: true,
        showCopyCli: false,
        showMigrateToV2,
        drawerTapButton: {
          label: isRetry
            ? formatRetryTapLabel(activeSlot)
            : formatTapUnlockCta(activeSlot, "extend"),
          slot: activeSlot,
          isRetry,
        },
      };
    }

    return {
      tapEligible: false,
      availableTapSlots: [],
      activeSlot: null,
      alternativeTapSlots: [],
      primaryAction: { kind: "lock", label: "Lock" },
      secondaryDrawerToggle: {
        label: "Extend",
        drawerKind: "extend",
        quiet: false,
      },
      showLockButton: true,
      showCopyCli: false,
      showMigrateToV2,
      drawerTapButton: null,
    };
  }

  if (svc.type === "oauth") {
    return {
      tapEligible: false,
      availableTapSlots: [],
      activeSlot: null,
      alternativeTapSlots: [],
      primaryAction: { kind: "copy_oauth", label: "Copy Unlock Command" },
      secondaryDrawerToggle: null,
      showLockButton: false,
      showCopyCli: false,
      showMigrateToV2,
      drawerTapButton: null,
    };
  }

  if (svc.type === "secret" && !svc.has_vault_file) {
    return {
      tapEligible: false,
      availableTapSlots: [],
      activeSlot: null,
      alternativeTapSlots: [],
      primaryAction: { kind: "import_secret", label: "Import Secret" },
      secondaryDrawerToggle: null,
      showLockButton: false,
      showCopyCli: false,
      showMigrateToV2,
      drawerTapButton: null,
    };
  }

  if (tapEligible && activeSlot) {
    const isRetry = Boolean(ui.inlineError);
    return {
      tapEligible: true,
      availableTapSlots,
      activeSlot,
      alternativeTapSlots,
      primaryAction: {
        kind: "tap_unlock",
        label: "Unlock",
        waitingLabel: formatTapWaitingLabel(activeSlot),
        slot: activeSlot,
      },
      secondaryDrawerToggle: {
        label: "Try another way",
        drawerKind: "unlock",
        quiet: true,
      },
      showLockButton: false,
      showCopyCli: true,
      showMigrateToV2,
      drawerTapButton: {
        label: isRetry
          ? formatRetryTapLabel(activeSlot)
          : formatTapUnlockCta(activeSlot, "unlock"),
        slot: activeSlot,
        isRetry,
      },
    };
  }

  return {
    tapEligible: false,
    availableTapSlots: [],
    activeSlot: null,
    alternativeTapSlots: [],
    primaryAction: { kind: "drawer_unlock", label: "Unlock" },
    secondaryDrawerToggle: null,
    showLockButton: false,
    showCopyCli: true,
    showMigrateToV2,
    drawerTapButton: null,
  };
}

export function createInitialVaultState(): VaultState {
  return {
    services: [],
    auditLog: [],
    manifestPath: "",
    manifestYaml: "",
    unlockedCount: 0,
    totalCount: 0,
    vaultSecurity: null,
    setupBannerDismissed: false,
    activeTab: "vault",
    activePill: "all",
    searchQuery: "",
    focusService: null,
    auditServiceFilter: "",
    auditSearchQuery: "",
    isLoading: true,
    isConnected: false,
    hasInitialHydration: false,
    auxPaneFileUnsupported: false,
    globalBanner: null,
    cardStates: {},
    zeroCrossRefreshed: {},
  };
}

/**
 * Initialize pill + search input from `open_vault.filter`.
 * Matches `All`, `Unlocked`, `Locked`, `Secret`, `SSH`, `OAuth` case-insensitively;
 * any other non-empty text populates the search query under `All`.
 */
export function resolveFilterInitialization(
  rawFilter: string | null | undefined,
): { pill: FilterPill; searchQuery: string } {
  if (typeof rawFilter !== "string") {
    return { pill: "all", searchQuery: "" };
  }
  const trimmed = rawFilter.trim();
  if (!trimmed) {
    return { pill: "all", searchQuery: "" };
  }
  const lower = trimmed.toLowerCase();
  if (PILL_IDS.has(lower)) {
    return { pill: lower as FilterPill, searchQuery: "" };
  }
  return { pill: "all", searchQuery: trimmed };
}

export function matchesServiceFilter(
  service: ServiceSummary,
  pill: FilterPill,
  searchQuery: string,
): boolean {
  switch (pill) {
    case "unlocked":
      if (service.status !== "unlocked") return false;
      break;
    case "locked":
      if (service.status !== "locked") return false;
      break;
    case "secret":
    case "ssh":
    case "oauth":
      if (service.type !== pill) return false;
      break;
    case "all":
      break;
  }

  const query = searchQuery.trim().toLowerCase();
  if (!query) {
    return true;
  }

  const haystack = [
    service.service,
    service.description,
    service.env_var,
    service.base_url,
    service.ssh_host,
  ];
  return haystack.some(
    (field) => typeof field === "string" && field.toLowerCase().includes(query),
  );
}

export function filterServices(
  services: readonly ServiceSummary[],
  pill: FilterPill,
  searchQuery: string,
): ServiceSummary[] {
  return services.filter((svc) => matchesServiceFilter(svc, pill, searchQuery));
}

export function filterAuditEvents(
  events: readonly AuditEvent[],
  serviceFilter: string,
  searchQuery: string,
): AuditEvent[] {
  const svcTrimmed = serviceFilter.trim();
  const query = searchQuery.trim().toLowerCase();

  return events.filter((event) => {
    if (svcTrimmed && event.service !== svcTrimmed) {
      return false;
    }
    if (!query) {
      return true;
    }
    const statusLabel = event.ok ? "ok" : "failed";
    const fields = [
      event.timestamp,
      event.service,
      event.tool,
      event.target,
      event.detail,
      statusLabel,
    ];
    return fields.some((field) => field.toLowerCase().includes(query));
  });
}

export function collectAuditServiceOptions(
  services: readonly ServiceSummary[],
  events: readonly AuditEvent[],
): string[] {
  const names = new Set<string>();
  for (const svc of services) {
    if (svc.service) {
      names.add(svc.service);
    }
  }
  for (const event of events) {
    if (event.service) {
      names.add(event.service);
    }
  }
  return Array.from(names).sort((a, b) => a.localeCompare(b));
}

/**
 * Merge a fresh `km_app_state` or `open_vault` payload into current UI state
 * while preserving active inline card drawers, TTL selections, inline errors,
 * and rate-limit cooldowns across background resyncs.
 */
export function mergeVaultPayload(
  state: VaultState,
  payload: KmAppStatePayload | OpenVaultPayload,
  options: { applyOpenParams?: boolean } = {},
): VaultState {
  const nextVaultSecurity = payload.vault_security ?? state.vaultSecurity;

  const availableTapSlotIds = new Set(
    getEnrolledAvailableTapSlots(nextVaultSecurity).map((s) => s.slot_id),
  );
  const defaultTapSlotId =
    resolvePrimaryTapSlot(nextVaultSecurity)?.slot_id ?? null;

  const nextCardStates: Record<string, ServiceCardUiState> = {};
  const nextZeroCrossed: Record<string, string> = {};

  for (const svc of payload.services) {
    const prev = state.cardStates[svc.service];
    const canTap = isServiceTapEligible(svc, nextVaultSecurity);

    if (!prev) {
      nextCardStates[svc.service] = createCardUiState(svc, nextVaultSecurity);
    } else {
      let detailsOpen = prev.detailsOpen ?? false;
      let openDrawer = prev.openDrawer;
      let inlineError = prev.inlineError;
      let cooldownUntilMs = prev.cooldownUntilMs;
      let authMode: CardAuthMode = prev.authMode;
      let selectedSlotId: string | null = prev.selectedSlotId;

      if (svc.status === "unlocked" && openDrawer === "unlock") {
        openDrawer = null;
        detailsOpen = false;
        inlineError = null;
        cooldownUntilMs = null;
      } else if (svc.status === "locked" && openDrawer === "extend") {
        openDrawer = null;
        detailsOpen = false;
        inlineError = null;
      }

      if (!canTap) {
        authMode = "password";
        selectedSlotId = null;
      } else {
        if (
          selectedSlotId === null ||
          !availableTapSlotIds.has(selectedSlotId)
        ) {
          selectedSlotId = defaultTapSlotId;
        }
        if (openDrawer === null) {
          authMode = "tap";
        }
      }

      nextCardStates[svc.service] = {
        ...prev,
        detailsOpen,
        openDrawer,
        authMode,
        selectedSlotId,
        inlineError,
        cooldownUntilMs,
      };
    }

    const prevZero = state.zeroCrossRefreshed[svc.service];
    if (
      prevZero &&
      svc.status === "unlocked" &&
      svc.expires_at &&
      svc.expires_at === prevZero
    ) {
      nextZeroCrossed[svc.service] = prevZero;
    }
  }

  let activePill = state.activePill;
  let searchQuery = state.searchQuery;
  let focusService = state.focusService;
  let activeTab = state.activeTab;

  if (options.applyOpenParams) {
    const openPayload = payload as Partial<OpenVaultPayload>;
    const hasExplicitFilter =
      typeof openPayload.filter === "string" &&
      openPayload.filter.trim() !== "";

    if (hasExplicitFilter) {
      const resolved = resolveFilterInitialization(openPayload.filter);
      activePill = resolved.pill;
      searchQuery = resolved.searchQuery;
    }

    if (
      typeof openPayload.focus_service === "string" &&
      openPayload.focus_service.trim() !== ""
    ) {
      focusService = openPayload.focus_service.trim();
      activeTab = "vault";
      if (!hasExplicitFilter) {
        const target = payload.services.find((s) => s.service === focusService);
        if (target && !matchesServiceFilter(target, activePill, searchQuery)) {
          activePill = "all";
          searchQuery = "";
        }
      }
    } else if (openPayload.focus_service === null) {
      focusService = null;
    }
  }

  return {
    ...state,
    services: payload.services,
    auditLog: payload.audit_log,
    manifestPath: payload.manifest_path || state.manifestPath,
    manifestYaml:
      typeof payload.manifest_yaml === "string"
        ? payload.manifest_yaml
        : state.manifestYaml,
    unlockedCount: payload.unlocked_count,
    totalCount: payload.total_count,
    vaultSecurity: nextVaultSecurity,
    activePill,
    searchQuery,
    focusService,
    activeTab,
    isLoading: false,
    hasInitialHydration: true,
    cardStates: nextCardStates,
    zeroCrossRefreshed: nextZeroCrossed,
  };
}

/**
 * Apply an unlock/extend error to a card's UI state.
 * On tap failure/cancellation, transitions `authMode` to `"password"` and
 * automatically opens the fallback drawer (`openDrawer = drawerMode ?? openDrawer ?? "unlock"`)
 * while preserving `ttlPreset` and `customTtl`.
 */
export function applyCardUnlockFailure(
  cardState: ServiceCardUiState,
  error: string,
  options: {
    retryAfterSeconds?: number;
    fromTap?: boolean;
    drawerMode?: "unlock" | "extend";
    nowMs?: number;
  } = {},
): ServiceCardUiState {
  const nowMs = options.nowMs ?? Date.now();
  const retryAfter =
    options.retryAfterSeconds !== undefined && options.retryAfterSeconds > 0
      ? nowMs + options.retryAfterSeconds * 1000
      : null;
  return {
    ...cardState,
    busy: false,
    busyAction: null,
    detailsOpen: options.fromTap ? true : cardState.detailsOpen,
    openDrawer: options.fromTap
      ? (options.drawerMode ?? cardState.openDrawer ?? "unlock")
      : cardState.openDrawer,
    authMode: options.fromTap ? "password" : cardState.authMode,
    inlineError: error,
    cooldownUntilMs: retryAfter,
  };
}

export function getCooldownRemainingSeconds(
  cooldownUntilMs: number | null,
  nowMs: number = Date.now(),
): number {
  if (cooldownUntilMs === null || !Number.isFinite(cooldownUntilMs)) {
    return 0;
  }
  const diffMs = cooldownUntilMs - nowMs;
  if (diffMs <= 0) {
    return 0;
  }
  return Math.ceil(diffMs / 1000);
}

export interface AddServiceFormValues {
  service: string;
  type: ServiceType;
  description: string;
  ttlPreset: string;
  customTtl: string;
  envVar: string;
  baseUrl: string;
  authHeader: string;
  authPrefix: string;
  keyPath: string;
  sshHost: string;
  unlockCommand: string;
  secretValue: string;
  vaultPassword: string;
  unlockImmediately: boolean;
  lockOnSleep?: boolean;
  confirmEachUse?: boolean;
  allowedCommandsRaw?: string;
  allowShell?: boolean;
  sshManagedInVault?: boolean;
  overwrite?: boolean;
}

export {
  findRiskyInterpreterCommands,
  parseAllowedCommandsInput,
  RISKY_INTERPRETER_COMMANDS,
};

export type FormValidationResult<T> =
  | { ok: true; payload: T }
  | { ok: false; fieldErrors: Record<string, string>; summary: string };

export interface VaultInitFormValues {
  masterPassword: string;
  confirmMasterPassword: string;
  sessionMode: SessionMode;
  enrollSlotType?: TapSlotType | "" | null;
  slotLabel?: string;
  autoLockOnSystemSleep?: boolean;
}

export function validateVaultInitForm(
  values: VaultInitFormValues,
): FormValidationResult<VaultInitInput> {
  const fieldErrors: Record<string, string> = {};

  if (!values.masterPassword) {
    fieldErrors.masterPassword = "Master Password is required.";
  }
  if (!values.confirmMasterPassword) {
    fieldErrors.confirmMasterPassword = "Please confirm your Master Password.";
  } else if (
    values.masterPassword &&
    values.masterPassword !== values.confirmMasterPassword
  ) {
    fieldErrors.confirmMasterPassword = "Master Passwords do not match.";
  }

  if (
    values.sessionMode !== "keychain_plus_tap" &&
    values.sessionMode !== "password_session_plus_tap"
  ) {
    fieldErrors.sessionMode = "Select a valid session unlock mode.";
  }

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  const payload: VaultInitInput = {
    master_password: values.masterPassword,
    session_mode: values.sessionMode,
  };

  if (values.enrollSlotType) {
    payload.enroll_slot_type = values.enrollSlotType;
    const trimmedLabel = (values.slotLabel ?? "").trim();
    if (trimmedLabel) {
      payload.slot_label = trimmedLabel;
    }
  }
  if (values.autoLockOnSystemSleep !== undefined) {
    payload.auto_lock_on_system_sleep = values.autoLockOnSystemSleep;
  }

  return { ok: true, payload };
}

export interface VaultMigrateFormValues {
  masterPassword: string;
  confirmMasterPassword?: string;
  vaultVersion?: VaultSecuritySummary["vault_version"];
  defaultV1Password: string;
  perServicePasswords?: Record<string, string>;
  legacyV1Services?: readonly string[];
  enrollSlotType?: TapSlotType | "" | null;
  slotLabel?: string;
  sessionMode?: SessionMode;
}

export function validateVaultMigrateForm(
  values: VaultMigrateFormValues,
): FormValidationResult<VaultMigrateInput> {
  const fieldErrors: Record<string, string> = {};
  const isAlreadyV2 = values.vaultVersion === "v2";

  if (!values.masterPassword) {
    fieldErrors.masterPassword = "Master Password is required.";
  }
  if (!isAlreadyV2) {
    if (!values.confirmMasterPassword) {
      fieldErrors.confirmMasterPassword =
        "Please confirm your new Master Password.";
    } else if (
      values.masterPassword &&
      values.masterPassword !== values.confirmMasterPassword
    ) {
      fieldErrors.confirmMasterPassword = "Master Passwords do not match.";
    }
  }

  const cleanedOverrides: Record<string, string> = {};
  if (values.perServicePasswords) {
    for (const [svc, pw] of Object.entries(values.perServicePasswords)) {
      if (pw && pw.length > 0) {
        cleanedOverrides[svc] = pw;
      }
    }
  }

  const hasShared = values.defaultV1Password.length > 0;
  const legacyList = values.legacyV1Services ?? [];
  if (legacyList.length > 0) {
    if (!hasShared) {
      const missing = legacyList.filter((svc) => !cleanedOverrides[svc]);
      if (missing.length > 0) {
        fieldErrors.defaultV1Password =
          missing.length === legacyList.length
            ? "Enter a shared legacy v1 password or per-service passwords."
            : `Provide a shared v1 password or overrides for: ${missing.join(", ")}.`;
      }
    }
  } else if (!hasShared && Object.keys(cleanedOverrides).length === 0) {
    fieldErrors.defaultV1Password =
      "Enter a shared legacy v1 password or at least one per-service password.";
  }

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  const payload: VaultMigrateInput = {
    master_password: values.masterPassword,
  };
  if (hasShared) {
    payload.default_v1_password = values.defaultV1Password;
  }
  if (Object.keys(cleanedOverrides).length > 0) {
    payload.per_service_passwords = cleanedOverrides;
  }
  if (!isAlreadyV2 && values.sessionMode) {
    payload.session_mode = values.sessionMode;
  }
  if (values.enrollSlotType) {
    payload.enroll_slot_type = values.enrollSlotType;
    const trimmedLabel = (values.slotLabel ?? "").trim();
    if (trimmedLabel) {
      payload.slot_label = trimmedLabel;
    }
  }

  return { ok: true, payload };
}

export interface ChangeMasterPasswordFormValues {
  currentPassword: string;
  newPassword: string;
  confirmNewPassword: string;
}

export function validateChangeMasterPasswordForm(
  values: ChangeMasterPasswordFormValues,
): FormValidationResult<ChangeMasterPasswordInput> {
  const fieldErrors: Record<string, string> = {};

  if (!values.currentPassword) {
    fieldErrors.currentPassword = "Current Master Password is required.";
  }
  if (!values.newPassword) {
    fieldErrors.newPassword = "New Master Password is required.";
  } else if (
    values.currentPassword &&
    values.newPassword === values.currentPassword
  ) {
    fieldErrors.newPassword =
      "New Master Password must differ from the current Master Password.";
  }
  if (!values.confirmNewPassword) {
    fieldErrors.confirmNewPassword = "Please confirm the new Master Password.";
  } else if (
    values.newPassword &&
    values.newPassword !== values.confirmNewPassword
  ) {
    fieldErrors.confirmNewPassword = "New Master Passwords do not match.";
  }

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  return {
    ok: true,
    payload: {
      current_password: values.currentPassword,
      new_password: values.newPassword,
    },
  };
}

function isValidHttpBaseUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (!parsed.host || parsed.username || parsed.password) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function validateAddServiceForm(
  values: AddServiceFormValues,
  v2Context?: V2AuthContext,
): FormValidationResult<AddServiceInput> {
  const fieldErrors: Record<string, string> = {};
  const service = values.service.trim();
  const isV2 = Boolean(v2Context?.isV2);
  const useV2Tap = isV2 && v2Context?.authMode === "tap";

  if (!service) {
    fieldErrors.service = "Service name is required.";
  } else if (!isValidServiceName(service)) {
    fieldErrors.service =
      "Use 1-64 letters, digits, '.', '_', or '-', starting with a letter or digit.";
  }

  const ttlResult = resolveEffectiveTtl(values.ttlPreset, values.customTtl);
  if (!ttlResult.valid) {
    fieldErrors.ttl = ttlResult.error;
  }

  const baseUrl = values.baseUrl.trim();
  if (values.type === "secret" && baseUrl && !isValidHttpBaseUrl(baseUrl)) {
    fieldErrors.baseUrl =
      "Base URL must be a valid http:// or https:// URL without embedded credentials.";
  }

  const supportsInlineSecret =
    values.type === "secret" ||
    (values.type === "ssh" && Boolean(values.sshManagedInVault));
  const hasSecret = supportsInlineSecret && values.secretValue.length > 0;
  const hasPassword = values.vaultPassword.length > 0;
  const pwName = isV2 ? "Master Password" : "Vault password";

  if (supportsInlineSecret) {
    if (useV2Tap) {
      if (values.unlockImmediately && !hasSecret) {
        fieldErrors.secretValue =
          "Secret value is required when Unlock immediately is checked.";
      }
    } else if (isV2) {
      if (values.unlockImmediately && !hasSecret) {
        fieldErrors.secretValue =
          "Secret value is required when Unlock immediately is checked.";
      }
      if (!hasPassword) {
        fieldErrors.vaultPassword =
          "Master Password is required to sign manifest changes.";
      }
    } else if (values.unlockImmediately && (!hasSecret || !hasPassword)) {
      if (!hasSecret) {
        fieldErrors.secretValue =
          "Secret value is required when Unlock immediately is checked.";
      }
      if (!hasPassword) {
        fieldErrors.vaultPassword = `${pwName} is required when Unlock immediately is checked.`;
      }
    } else if (hasSecret && !hasPassword) {
      fieldErrors.vaultPassword = `${pwName} is required to encrypt the secret value.`;
    } else if (hasPassword && !hasSecret) {
      fieldErrors.secretValue =
        "Secret value is required when providing a vault password.";
    }
  } else if (isV2 && !useV2Tap && !hasPassword) {
    fieldErrors.vaultPassword =
      "Master Password is required to sign manifest changes.";
  }

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  const ttl = ttlResult.valid ? ttlResult.ttl : "4h";
  const payload: AddServiceInput = {
    service,
    type: values.type,
    description: values.description.trim(),
    ttl,
  };

  if (values.overwrite) {
    payload.overwrite = true;
  }

  if (values.type === "secret") {
    payload.env_var = values.envVar.trim();
    payload.base_url = baseUrl;
    if (baseUrl) {
      payload.auth_header = values.authHeader.trim() || "Authorization";
      payload.auth_prefix = values.authPrefix;
    }
    if (values.secretValue.length > 0) {
      payload.secret_value = values.secretValue;
      payload.unlock_immediately = values.unlockImmediately;
    }
    const parsedCommands = values.allowedCommandsRaw
      ? parseAllowedCommandsInput(values.allowedCommandsRaw)
      : [];
    if (parsedCommands.length > 0) {
      payload.allowed_commands = parsedCommands;
    } else if (values.allowShell) {
      payload.allow_shell = true;
    }
  } else if (values.type === "ssh") {
    payload.key_path = values.keyPath.trim();
    payload.ssh_host = values.sshHost.trim();
    if (values.sshManagedInVault !== undefined) {
      payload.ssh_managed_in_vault = values.sshManagedInVault;
    }
    if (values.sshManagedInVault && values.secretValue.length > 0) {
      payload.secret_value = values.secretValue;
      payload.unlock_immediately = values.unlockImmediately;
    }
  } else if (values.type === "oauth") {
    payload.unlock_command = values.unlockCommand.trim();
  }

  // Vault v2 requires tap or Master Password authorization for all manifest writes.
  if (isV2) {
    if (useV2Tap) {
      payload.auth_method = "tap";
      if (v2Context?.slotId) {
        payload.slot_id = v2Context.slotId;
      }
    } else {
      payload.auth_method = "password";
      payload.vault_password = values.vaultPassword;
    }
  } else if (hasSecret) {
    payload.vault_password = values.vaultPassword;
  }

  if (values.lockOnSleep !== undefined) {
    payload.lock_on_sleep = values.lockOnSleep;
  }
  if (values.confirmEachUse !== undefined) {
    payload.confirm_each_use = values.confirmEachUse;
  }

  return { ok: true, payload };
}

export interface ImportSecretFormValues {
  service: string;
  secretValue: string;
  vaultPassword: string;
  ttlPreset: string;
  customTtl: string;
  unlockImmediately: boolean;
}

export function validateImportSecretForm(
  values: ImportSecretFormValues,
  v2Context?: V2AuthContext,
): FormValidationResult<ImportSecretInput> {
  const fieldErrors: Record<string, string> = {};
  const isV2 = Boolean(v2Context?.isV2);
  const useV2Tap = isV2 && v2Context?.authMode === "tap";

  if (values.secretValue.length === 0) {
    fieldErrors.secretValue = "Secret value is required.";
  }
  if (!useV2Tap && values.vaultPassword.length === 0) {
    fieldErrors.vaultPassword = isV2
      ? "Master Password is required."
      : "Vault password is required.";
  }

  const ttlResult = resolveEffectiveTtl(values.ttlPreset, values.customTtl);
  if (!ttlResult.valid) {
    fieldErrors.ttl = ttlResult.error;
  }

  const errorKeys = Object.keys(fieldErrors);
  if (errorKeys.length > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: fieldErrors[errorKeys[0]],
    };
  }

  const payload: ImportSecretInput = {
    service: values.service,
    secret_value: values.secretValue,
    unlock_immediately: values.unlockImmediately,
    ttl: ttlResult.valid ? ttlResult.ttl : "4h",
  };

  if (useV2Tap) {
    payload.auth_method = "tap";
    if (v2Context?.slotId) {
      payload.slot_id = v2Context.slotId;
    }
  } else {
    payload.vault_password = values.vaultPassword;
    if (isV2) {
      payload.auth_method = "password";
    }
  }

  return {
    ok: true,
    payload,
  };
}

export function buildCliUnlockCommand(
  service: ServiceSummary,
  ttl?: string,
): string {
  const effectiveTtl = (ttl ?? "").trim();
  if (effectiveTtl && effectiveTtl !== service.default_ttl) {
    return `key-manager unlock ${service.service} ${effectiveTtl}`;
  }
  return (
    service.cli_unlock_command ??
    `key-manager unlock ${service.service} ${service.default_ttl || "4h"}`
  );
}

/**
 * Build a strictly non-secret summary for `app.updateModelContext()` ("Pin to prompt").
 */
export function buildPinContextText(
  service: ServiceSummary,
  nowMs: number = Date.now(),
): string {
  const parts: string[] = [
    `Key Manager credential '${service.service}' (${service.type})`,
  ];

  if (service.status === "unlocked") {
    const remaining = computeRemainingSeconds(service.expires_at, nowMs);
    const label =
      remaining > 0 ? formatCountdown(remaining) : service.ttl_remaining ?? "active";
    parts.push(`status=unlocked (${label} remaining)`);
  } else if (service.type === "secret" && !service.has_vault_file) {
    parts.push("status=not_imported");
  } else {
    parts.push("status=locked");
  }

  if (service.env_var) {
    parts.push(`env_var=${service.env_var}`);
  }
  if (service.base_url) {
    parts.push(`base_url=${service.base_url}`);
  }
  if (service.ssh_host) {
    parts.push(`ssh_host=${service.ssh_host}`);
  }
  if (service.description) {
    parts.push(`description=${service.description}`);
  }

  return parts.join(" | ");
}

/**
 * Build a strictly non-secret status message for `app.sendMessage()` ("Notify agent").
 */
export function buildNotifyAgentMessage(
  service: ServiceSummary,
  nowMs: number = Date.now(),
): string {
  const metaParts: string[] = [];
  if (service.env_var) metaParts.push(`env_var=${service.env_var}`);
  if (service.base_url) metaParts.push(`base_url=${service.base_url}`);
  if (service.ssh_host) metaParts.push(`ssh_host=${service.ssh_host}`);
  const metaSuffix = metaParts.length > 0 ? ` (${metaParts.join(", ")})` : "";

  if (service.status === "unlocked") {
    const remaining = computeRemainingSeconds(service.expires_at, nowMs);
    const label =
      remaining > 0 ? formatCountdown(remaining) : service.ttl_remaining ?? "active";
    return `Key Manager status: '${service.service}' (${service.type}) is unlocked (${label} remaining)${metaSuffix}.`;
  }

  if (service.type === "secret" && !service.has_vault_file) {
    return `Key Manager status: '${service.service}' is configured${metaSuffix} but has no imported vault secret yet.`;
  }

  if (service.type === "oauth" && service.unlock_command) {
    return `Key Manager status: '${service.service}' (oauth) uses external auth command: \`${service.unlock_command}\`.`;
  }

  return `Key Manager status: '${service.service}' (${service.type}) is currently locked${metaSuffix}.`;
}
