import "../styles/tokens.css";
import "../styles/vault.css";
import {
  createKeyManagerClient,
  extractToolPayload,
  type ToolResultLike,
} from "../shared/app-client";
import { copyToClipboard, el } from "../shared/dom";
import {
  OpenVaultPayloadSchema,
  type AddServiceInput,
  type ImportSecretInput,
  type ServiceSummary,
} from "../shared/types";
import { createAuditLogView } from "./audit-table";
import {
  renderServiceCardsGrid,
  tickServiceCards,
  type VaultCapabilities,
} from "./cards";
import { createVaultDialogs, type VaultDialogsController } from "./dialogs";
import {
  buildNotifyAgentMessage,
  buildPinContextText,
  createInitialVaultState,
  FILTER_PILLS,
  filterServices,
  mergeVaultPayload,
  resolveFilterInitialization,
  type DrawerKind,
  type FilterPill,
  type VaultState,
  type VaultTab,
} from "./state";

const RESYNC_INTERVAL_MS = 30_000;
const TTL_TICK_INTERVAL_MS = 1_000;

async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) {
    return;
  }

  let dialogHost = document.getElementById("vault-dialogs");
  if (!dialogHost) {
    dialogHost = el("div", { id: "vault-dialogs" });
    document.body.appendChild(dialogHost);
  }

  let state: VaultState = createInitialVaultState();
  let receivedToolResult = false;
  let lockAllBusy = false;
  let refreshInFlight: Promise<void> | null = null;
  let lastScrolledFocusTarget: string | null = null;
  const feedbackTimers = new Map<string, number>();

  const client = createKeyManagerClient({
    name: "key-manager-vault",
    version: "0.1.0",
  });

  // -------------------------------------------------------------------------
  // Persistent Shell DOM
  // -------------------------------------------------------------------------
  const unlockedBadge = el(
    "span",
    {
      className: "badge",
      dataset: { unlockedBadge: "true" },
    },
    "0 / 0 unlocked",
  );

  const loadingPill = el(
    "span",
    {
      className: "vault-loading-pill",
      dataset: { loadingPill: "true" },
    },
    "Syncing...",
  );

  const refreshBtn = el(
    "button",
    { type: "button", className: "btn btn-sm" },
    "Refresh",
  );
  const addServiceBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-primary" },
    "+ Add Service",
  );
  const openManifestBtn = el(
    "button",
    { type: "button", className: "btn btn-sm", hidden: true },
    "Open manifest.yaml",
  );
  const lockAllBtn = el(
    "button",
    { type: "button", className: "btn btn-sm btn-danger", disabled: true },
    "Lock All",
  );

  const header = el(
    "header",
    { className: "vault-header" },
    el(
      "div",
      { className: "vault-title-group" },
      el("h1", { className: "vault-title" }, "Key Manager Vault"),
      unlockedBadge,
      loadingPill,
    ),
    el(
      "div",
      { className: "vault-header-actions" },
      refreshBtn,
      addServiceBtn,
      openManifestBtn,
      lockAllBtn,
    ),
  );

  const bannerText = el("span", null, "");
  const bannerDismissBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-sm",
      ariaLabel: "Dismiss message",
    },
    "Dismiss",
  );
  const globalBannerEl = el(
    "div",
    {
      className: "km-banner",
      role: "status",
      hidden: true,
    },
    bannerText,
    bannerDismissBtn,
  );

  const liveStatusEl = el("div", {
    id: "vault-live-status",
    className: "visually-hidden",
    ariaLive: "polite",
    ariaAtomic: "true",
  });

  // Accessible Tabs
  const vaultTabCount = el("span", { className: "vault-tab-count" }, "0");
  const auditTabCount = el("span", { className: "vault-tab-count" }, "0");

  const tabVaultBtn = el(
    "button",
    {
      type: "button",
      role: "tab",
      id: "tab-vault",
      className: "vault-tab",
      ariaSelected: "true",
      tabIndex: 0,
    },
    "Vault",
    vaultTabCount,
  );

  const tabAuditBtn = el(
    "button",
    {
      type: "button",
      role: "tab",
      id: "tab-audit",
      className: "vault-tab",
      ariaSelected: "false",
      tabIndex: -1,
    },
    "Audit Log",
    auditTabCount,
  );

  const tabList = el(
    "div",
    {
      role: "tablist",
      className: "vault-tablist",
      ariaLabel: "Vault Console sections",
    },
    tabVaultBtn,
    tabAuditBtn,
  );

  // Vault Tab Search & Filter Pills
  const searchInput = el("input", {
    id: "vault-search-input",
    name: "vault_search",
    type: "search",
    className: "km-input vault-search-field",
    placeholder: "Search services, descriptions, env vars, URLs, or SSH hosts...",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: "false",
  });

  const pillButtons = new Map<FilterPill, HTMLButtonElement>();
  const pillsContainer = el(
    "div",
    { className: "vault-pills", role: "group", ariaLabel: "Filter by status or type" },
    ...FILTER_PILLS.map((pill) => {
      const btn = el(
        "button",
        {
          type: "button",
          className: "vault-pill",
          ariaPressed: pill.id === "all" ? "true" : "false",
          dataset: { filterPill: pill.id },
        },
        pill.label,
      );
      pillButtons.set(pill.id, btn);
      return btn;
    }),
  );

  const searchToolbar = el(
    "search",
    { className: "vault-toolbar", ariaLabel: "Filter credentials" },
    el(
      "div",
      { className: "vault-search-row" },
      el(
        "label",
        { className: "visually-hidden", htmlFor: "vault-search-input" },
        "Search credentials",
      ),
      searchInput,
    ),
    pillsContainer,
  );

  const cardsContainer = el("div", { className: "vault-grid" });

  const vaultPanel = el(
    "section",
    {
      role: "tabpanel",
      id: "panel-vault",
      className: "vault-panel",
      ariaLabelledby: "tab-vault",
    },
    searchToolbar,
    cardsContainer,
  );

  const auditView = createAuditLogView({
    onServiceFilterChange: (svcFilter) => {
      state = { ...state, auditServiceFilter: svcFilter };
      render();
    },
    onSearchChange: (query) => {
      state = { ...state, auditSearchQuery: query };
      render();
    },
  });

  const auditPanel = el(
    "section",
    {
      role: "tabpanel",
      id: "panel-audit",
      className: "vault-panel",
      ariaLabelledby: "tab-audit",
      hidden: true,
    },
    auditView.element,
  );

  const shell = el(
    "div",
    { className: "vault-shell" },
    header,
    globalBannerEl,
    tabList,
    vaultPanel,
    auditPanel,
    liveStatusEl,
  );

  root.replaceChildren(shell);

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------
  function announce(message: string): void {
    // Do not update live regions while a modal dialog makes the main DOM inert.
    if (document.querySelector("dialog[open]")) {
      return;
    }
    liveStatusEl.textContent = "";
    window.setTimeout(() => {
      if (!document.querySelector("dialog[open]")) {
        liveStatusEl.textContent = message;
      }
    }, 20);
  }

  function setGlobalBanner(
    tone: "info" | "success" | "warning" | "danger",
    message: string,
  ): void {
    state = { ...state, globalBanner: { tone, message } };
    render();
  }

  function clearGlobalBanner(): void {
    if (state.globalBanner !== null) {
      state = { ...state, globalBanner: null };
      render();
    }
  }

  function setTransientCardFeedback(service: string, text: string): void {
    const existingTimer = feedbackTimers.get(service);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
    }
    const cardState = state.cardStates[service];
    if (!cardState) return;
    state = {
      ...state,
      cardStates: {
        ...state.cardStates,
        [service]: { ...cardState, feedbackText: text },
      },
    };
    tickServiceCards(cardsContainer, state, Date.now());
    announce(`${service}: ${text}`);

    const timerId = window.setTimeout(() => {
      feedbackTimers.delete(service);
      const current = state.cardStates[service];
      if (!current) return;
      state = {
        ...state,
        cardStates: {
          ...state.cardStates,
          [service]: { ...current, feedbackText: null },
        },
      };
      tickServiceCards(cardsContainer, state, Date.now());
    }, 2500);
    feedbackTimers.set(service, timerId);
  }

  function scrollFocusedCardIntoView(serviceName: string): void {
    if (!serviceName) return;
    if (lastScrolledFocusTarget === serviceName) return;
    const card = cardsContainer.querySelector<HTMLElement>(
      `[data-service="${CSS.escape(serviceName)}"]`,
    );
    if (!card) return;
    lastScrolledFocusTarget = serviceName;
    const reduceMotion =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    window.requestAnimationFrame(() => {
      card.scrollIntoView({
        block: "nearest",
        behavior: reduceMotion ? "auto" : "smooth",
      });
    });
  }

  function getCapabilities(): VaultCapabilities {
    if (!state.isConnected) {
      return { canUpdateModelContext: false, canSendMessage: false };
    }
    return {
      canUpdateModelContext: client.hasUpdateModelContextCapability(),
      canSendMessage: client.hasMessageCapability(),
    };
  }

  async function refreshVaultState(
    options: { silent?: boolean } = {},
  ): Promise<void> {
    if (refreshInFlight) {
      return refreshInFlight;
    }

    if (!options.silent) {
      state = { ...state, isLoading: true };
      render();
    }

    refreshInFlight = (async () => {
      try {
        const payload = await client.fetchVaultState();
        state = mergeVaultPayload(state, payload, { applyOpenParams: false });
        if (!options.silent && state.globalBanner?.tone === "danger") {
          state = { ...state, globalBanner: null };
        }
      } catch (err) {
        state = {
          ...state,
          isLoading: false,
          globalBanner: options.silent
            ? state.globalBanner
            : {
                tone: "danger",
                message:
                  err instanceof Error
                    ? err.message
                    : "Failed to refresh vault state.",
              },
        };
      } finally {
        refreshInFlight = null;
        render();
        if (state.focusService && state.activeTab === "vault") {
          scrollFocusedCardIntoView(state.focusService);
        }
      }
    })();

    return refreshInFlight;
  }

  // -------------------------------------------------------------------------
  // Modal Dialogs
  // -------------------------------------------------------------------------
  const dialogs: VaultDialogsController = createVaultDialogs(dialogHost, {
    onAddService: async (payload: AddServiceInput) => {
      const res = await client.addService(payload);
      if (res.ok) {
        state = {
          ...state,
          focusService: res.entry.service,
          activeTab: "vault",
        };
        lastScrolledFocusTarget = null;
        await refreshVaultState({ silent: true });
        setGlobalBanner(
          "success",
          `Saved service '${res.entry.service}' (${res.entry.type}).`,
        );
        announce(`Saved service ${res.entry.service}`);
      }
      return res;
    },
    onImportSecret: async (payload: ImportSecretInput) => {
      const res = await client.importSecret(payload);
      if (res.ok) {
        await refreshVaultState({ silent: true });
        setGlobalBanner(
          "success",
          `Encrypted secret for '${res.entry.service}'.`,
        );
        announce(`Encrypted secret for ${res.entry.service}`);
      }
      return res;
    },
    onRemoveService: async (service: string, deleteVaultFile: boolean) => {
      const res = await client.removeService(service, deleteVaultFile);
      if (res.ok) {
        if (state.focusService === service) {
          state = { ...state, focusService: null };
        }
        await refreshVaultState({ silent: true });
        setGlobalBanner(
          "info",
          res.deleted_vault_file
            ? `Removed '${service}' and deleted its vault file.`
            : `Removed '${service}' from manifest.`,
        );
        announce(`Removed service ${service}`);
      }
      return res;
    },
  });

  // -------------------------------------------------------------------------
  // Render Coordinator
  // -------------------------------------------------------------------------
  function render(): void {
    // Header controls
    unlockedBadge.textContent = `${state.unlockedCount} / ${state.totalCount} unlocked`;
    unlockedBadge.className =
      state.unlockedCount > 0 ? "badge badge-unlocked" : "badge";

    loadingPill.hidden = !state.isLoading;
    refreshBtn.disabled = state.isLoading || !state.isConnected;
    addServiceBtn.disabled = !state.isConnected;
    openManifestBtn.hidden =
      !state.manifestPath || state.auxPaneFileUnsupported || !state.isConnected;
    lockAllBtn.disabled =
      state.unlockedCount === 0 || lockAllBusy || !state.isConnected;
    lockAllBtn.textContent = lockAllBusy ? "Locking..." : "Lock All";

    // Global banner
    if (state.globalBanner) {
      globalBannerEl.hidden = false;
      globalBannerEl.className = `km-banner km-banner--${state.globalBanner.tone}`;
      globalBannerEl.setAttribute(
        "role",
        state.globalBanner.tone === "danger" ? "alert" : "status",
      );
      bannerText.textContent = state.globalBanner.message;
    } else {
      globalBannerEl.hidden = true;
      bannerText.textContent = "";
    }

    // Tabs
    const isVaultTab = state.activeTab === "vault";
    vaultTabCount.textContent = String(state.totalCount);
    auditTabCount.textContent = String(state.auditLog.length);

    tabVaultBtn.setAttribute("aria-selected", isVaultTab ? "true" : "false");
    tabVaultBtn.tabIndex = isVaultTab ? 0 : -1;
    vaultPanel.hidden = !isVaultTab;

    tabAuditBtn.setAttribute("aria-selected", !isVaultTab ? "true" : "false");
    tabAuditBtn.tabIndex = !isVaultTab ? 0 : -1;
    auditPanel.hidden = isVaultTab;

    // Search & filter pills
    if (
      searchInput.value !== state.searchQuery &&
      document.activeElement !== searchInput
    ) {
      searchInput.value = state.searchQuery;
    }
    for (const [pillId, btn] of pillButtons.entries()) {
      btn.setAttribute(
        "aria-pressed",
        state.activePill === pillId ? "true" : "false",
      );
    }

    // Cards or Audit Log
    const filtered = filterServices(
      state.services,
      state.activePill,
      state.searchQuery,
    );

    renderServiceCardsGrid(
      cardsContainer,
      filtered,
      state,
      getCapabilities(),
      {
        onToggleDrawer: (service, kind: DrawerKind) => {
          const prev = state.cardStates[service];
          if (!prev) return;
          state = {
            ...state,
            cardStates: {
              ...state.cardStates,
              [service]: {
                ...prev,
                openDrawer: kind,
                inlineError: kind === null ? null : prev.inlineError,
              },
            },
          };
          render();
        },
        onTtlSelectionChanged: (service, ttlPreset, customTtl) => {
          const prev = state.cardStates[service];
          if (!prev) return;
          state = {
            ...state,
            cardStates: {
              ...state.cardStates,
              [service]: { ...prev, ttlPreset, customTtl },
            },
          };
        },
        onSubmitUnlock: async (service, password, ttl, mode) => {
          const prev = state.cardStates[service];
          if (!prev) return;
          state = {
            ...state,
            cardStates: {
              ...state.cardStates,
              [service]: { ...prev, busy: true, inlineError: null },
            },
          };
          render();

          try {
            const res = await client.unlockService(service, password, ttl);
            const curr = state.cardStates[service] ?? prev;

            if (res.ok) {
              const nextServices = state.services.map((s) =>
                s.service === service ? res.entry : s,
              );
              const unlockedCount = nextServices.filter(
                (s) => s.status === "unlocked",
              ).length;
              const nextZero = { ...state.zeroCrossRefreshed };
              delete nextZero[service];

              state = {
                ...state,
                services: nextServices,
                unlockedCount,
                zeroCrossRefreshed: nextZero,
                cardStates: {
                  ...state.cardStates,
                  [service]: {
                    ...curr,
                    busy: false,
                    openDrawer: null,
                    inlineError: null,
                    cooldownUntilMs: null,
                  },
                },
              };
              render();
              setTransientCardFeedback(
                service,
                mode === "extend" ? `Extended TTL (${ttl}).` : `Unlocked (${ttl}).`,
              );
              void refreshVaultState({ silent: true });
            } else {
              const retryAfter =
                res.retry_after_seconds !== undefined &&
                res.retry_after_seconds > 0
                  ? Date.now() + res.retry_after_seconds * 1000
                  : null;
              state = {
                ...state,
                cardStates: {
                  ...state.cardStates,
                  [service]: {
                    ...curr,
                    busy: false,
                    inlineError: res.error,
                    cooldownUntilMs: retryAfter,
                  },
                },
              };
              render();
            }
          } catch (err) {
            const curr = state.cardStates[service] ?? prev;
            state = {
              ...state,
              cardStates: {
                ...state.cardStates,
                [service]: {
                  ...curr,
                  busy: false,
                  inlineError:
                    err instanceof Error ? err.message : String(err),
                },
              },
            };
            render();
          }
        },
        onLockService: async (service) => {
          const prev = state.cardStates[service];
          if (!prev) return;
          state = {
            ...state,
            cardStates: {
              ...state.cardStates,
              [service]: { ...prev, busy: true, inlineError: null },
            },
          };
          render();

          try {
            const res = await client.lockService({ service });
            const curr = state.cardStates[service] ?? prev;
            state = {
              ...state,
              cardStates: {
                ...state.cardStates,
                [service]: {
                  ...curr,
                  busy: false,
                  openDrawer: null,
                  inlineError: res.ok ? null : res.error,
                },
              },
            };
            if (res.ok) {
              await refreshVaultState({ silent: true });
              announce(`Locked ${service}`);
            } else {
              setGlobalBanner("danger", res.error);
            }
          } catch (err) {
            const curr = state.cardStates[service] ?? prev;
            state = {
              ...state,
              cardStates: {
                ...state.cardStates,
                [service]: { ...curr, busy: false },
              },
            };
            setGlobalBanner(
              "danger",
              err instanceof Error ? err.message : String(err),
            );
          }
        },
        onOpenImportDialog: (svc: ServiceSummary) => {
          dialogs.openImportDialog(svc);
        },
        onOpenDeleteDialog: (svc: ServiceSummary) => {
          dialogs.openDeleteDialog(svc);
        },
        onCopyCommand: async (service, command, label) => {
          const copied = await copyToClipboard(command);
          if (copied) {
            setTransientCardFeedback(service, label);
          } else {
            setGlobalBanner(
              "warning",
              `Clipboard unavailable. Run: ${command}`,
            );
          }
        },
        onPinToPrompt: async (svc: ServiceSummary) => {
          const text = buildPinContextText(svc, Date.now());
          const res = await client.updateModelContext(text);
          if (res.ok) {
            setTransientCardFeedback(svc.service, "Pinned to prompt");
          } else {
            setGlobalBanner(
              "warning",
              res.error ?? "Unable to update model context.",
            );
          }
        },
        onNotifyAgent: async (svc: ServiceSummary) => {
          const msg = buildNotifyAgentMessage(svc, Date.now());
          const res = await client.sendMessage(msg);
          if (res.ok) {
            setTransientCardFeedback(svc.service, "Notified agent");
          } else {
            setGlobalBanner(
              "warning",
              res.error ?? "Unable to notify conversation.",
            );
          }
        },
        onClearFilters: () => {
          state = { ...state, activePill: "all", searchQuery: "" };
          render();
        },
        onOpenAddDialog: () => {
          dialogs.openAddDialog();
        },
      },
      Date.now(),
    );

    auditView.update(state);
  }

  // -------------------------------------------------------------------------
  // Header, Tabs, and Filter Event Listeners
  // -------------------------------------------------------------------------
  function selectTab(nextTab: VaultTab, moveFocus: boolean): void {
    state = { ...state, activeTab: nextTab };
    render();
    if (moveFocus) {
      (nextTab === "vault" ? tabVaultBtn : tabAuditBtn).focus();
    }
  }

  tabVaultBtn.addEventListener("click", () => selectTab("vault", false));
  tabAuditBtn.addEventListener("click", () => selectTab("audit", false));

  tabList.addEventListener("keydown", (event) => {
    const key = event.key;
    if (
      key !== "ArrowLeft" &&
      key !== "ArrowRight" &&
      key !== "Home" &&
      key !== "End"
    ) {
      return;
    }
    event.preventDefault();
    if (key === "Home") {
      selectTab("vault", true);
    } else if (key === "End") {
      selectTab("audit", true);
    } else {
      const next: VaultTab = state.activeTab === "vault" ? "audit" : "vault";
      selectTab(next, true);
    }
  });

  searchInput.addEventListener("input", () => {
    state = { ...state, searchQuery: searchInput.value };
    render();
  });

  for (const [pillId, btn] of pillButtons.entries()) {
    btn.addEventListener("click", () => {
      state = { ...state, activePill: pillId };
      render();
    });
  }

  refreshBtn.addEventListener("click", () => {
    void refreshVaultState();
  });

  addServiceBtn.addEventListener("click", () => {
    dialogs.openAddDialog();
  });

  openManifestBtn.addEventListener("click", async () => {
    if (!state.manifestPath) return;
    const res = await client.toggleAuxPaneFile(state.manifestPath);
    if (!res.ok) {
      if (res.unsupported || res.isError) {
        state = { ...state, auxPaneFileUnsupported: true };
        render();
        return;
      }
      if (res.error) {
        setGlobalBanner("warning", res.error);
      }
    }
  });

  lockAllBtn.addEventListener("click", async () => {
    if (state.unlockedCount === 0 || lockAllBusy) return;
    lockAllBusy = true;
    render();
    try {
      const res = await client.lockService({ all: true });
      lockAllBusy = false;
      if (res.ok) {
        await refreshVaultState({ silent: true });
        setGlobalBanner(
          "info",
          `Locked all credentials (${res.count} unloaded).`,
        );
        announce(`Locked all credentials`);
      } else {
        setGlobalBanner("danger", res.error);
      }
    } catch (err) {
      lockAllBusy = false;
      setGlobalBanner(
        "danger",
        err instanceof Error ? err.message : String(err),
      );
    }
  });

  bannerDismissBtn.addEventListener("click", clearGlobalBanner);

  // Initial pre-connect render
  render();

  // -------------------------------------------------------------------------
  // MCP Apps SDK Connection (Register all handlers BEFORE connect())
  // -------------------------------------------------------------------------
  try {
    await client.connect({
      onToolInput: (params) => {
        const args = params.arguments as Record<string, unknown> | undefined;
        let activePill = state.activePill;
        let searchQuery = state.searchQuery;
        let focusService = state.focusService;
        let activeTab = state.activeTab;

        if (typeof args?.filter === "string" && args.filter.trim() !== "") {
          const resolved = resolveFilterInitialization(args.filter);
          activePill = resolved.pill;
          searchQuery = resolved.searchQuery;
        }
        if (
          typeof args?.focus_service === "string" &&
          args.focus_service.trim() !== ""
        ) {
          focusService = args.focus_service.trim();
          activeTab = "vault";
          lastScrolledFocusTarget = null;
        }

        state = {
          ...state,
          activePill,
          searchQuery,
          focusService,
          activeTab,
          isLoading: true,
        };
        render();
      },
      onToolResult: (result) => {
        if (result.isError) {
          let errMsg = "Tool execution failed.";
          try {
            const payload = extractToolPayload(result as ToolResultLike);
            if (
              typeof payload === "object" &&
              payload !== null &&
              "error" in payload &&
              typeof (payload as { error?: unknown }).error === "string"
            ) {
              errMsg = (payload as { error: string }).error;
            }
          } catch {
            // Keep generic message
          }
          state = {
            ...state,
            isLoading: false,
            globalBanner: { tone: "danger", message: errMsg },
          };
          render();
          return;
        }

        let raw: unknown = result.structuredContent;
        if (raw === undefined || raw === null) {
          try {
            raw = extractToolPayload(result as ToolResultLike);
          } catch {
            raw = null;
          }
        }

        const parsed = OpenVaultPayloadSchema.safeParse(raw);
        if (parsed.success) {
          receivedToolResult = true;
          lastScrolledFocusTarget = null;
          state = mergeVaultPayload(state, parsed.data, {
            applyOpenParams: true,
          });
          render();
          if (state.focusService && state.activeTab === "vault") {
            scrollFocusedCardIntoView(state.focusService);
          }
        } else if (!state.hasInitialHydration) {
          void refreshVaultState();
        } else {
          state = { ...state, isLoading: false };
          render();
        }
      },
      onToolCancelled: (params) => {
        state = {
          ...state,
          isLoading: false,
          globalBanner: {
            tone: "warning",
            message: params.reason
              ? `Operation cancelled: ${params.reason}`
              : "Operation cancelled.",
          },
        };
        render();
      },
      onHostContextChanged: () => {
        // Host theme & style variables are applied by KeyManagerAppClient.
      },
    });

    state = { ...state, isConnected: true };
    render();

    // Entrypoints (aux_pane "+" menu, global sidebar) may launch with {} or
    // without prior tool result delivery; hydrate directly via km_app_state.
    if (!receivedToolResult) {
      await refreshVaultState();
    }

    // 1-second live TTL countdown & rate-limit cooldown ticker
    window.setInterval(() => {
      const nowMs = Date.now();
      const crossed = tickServiceCards(cardsContainer, state, nowMs);
      if (crossed.length > 0) {
        const nextZero = { ...state.zeroCrossRefreshed };
        for (const name of crossed) {
          const svc = state.services.find((s) => s.service === name);
          if (svc?.expires_at) {
            nextZero[name] = svc.expires_at;
          }
        }
        state = { ...state, zeroCrossRefreshed: nextZero };
        void refreshVaultState({ silent: true });
      }
    }, TTL_TICK_INTERVAL_MS);

    // 30-second background resync with server
    window.setInterval(() => {
      if (client.isConnected()) {
        void refreshVaultState({ silent: true });
      }
    }, RESYNC_INTERVAL_MS);
  } catch (err) {
    state = {
      ...state,
      isLoading: false,
      globalBanner: {
        tone: "danger",
        message:
          err instanceof Error
            ? err.message
            : "Failed to connect to Key Manager host.",
      },
    };
    render();
  }
}

void main();
