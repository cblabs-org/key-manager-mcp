/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/unlock-card/main.ts
 * Description: Entrypoint for the compact inline Unlock Card (`unlock-card.html`),
 *              wiring MCP App tool lifecycle events and live 1s TTL ticking.
 * Exported API: Bundle entrypoint (auto-initializes on DOM root `#app`).
 */

import "../styles/tokens.css";
import "../styles/unlock-card.css";
import {
  createKeyManagerClient,
  type ToolResultLike,
} from "../shared/app-client";
import type { AddServiceInput, ImportSecretInput } from "../shared/types";
import {
  applyServiceCreated,
  applyUnlockFailure,
  applyUnlockSuccess,
  applyVaultStateRefresh,
  buildContinueInChatMessage,
  createLoadingState,
  getCooldownRemainingSeconds,
  parseToolResultToState,
  type UnknownServiceDraft,
  type UnlockCardState,
} from "./state";
import {
  renderUnlockCard,
  tickUnlockCardDom,
  type UnlockCardCallbacks,
} from "./views";

const TICK_INTERVAL_MS = 1_000;

async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) {
    return;
  }

  const client = createKeyManagerClient({
    name: "key-manager-unlock-card",
    version: "1.0.0",
  });

  let state: UnlockCardState = createLoadingState();
  let canSendMessage = false;
  let tickTimerId: number | null = null;
  let zeroCheckInFlight = false;

  const syncTicker = (): void => {
    const needsTick =
      state.kind === "unlocked" ||
      (state.kind === "locked" &&
        getCooldownRemainingSeconds(state.cooldownUntilMs) > 0);

    if (needsTick && tickTimerId === null) {
      tickTimerId = window.setInterval(() => {
        const nowMs = Date.now();
        const crossedZero = tickUnlockCardDom(root, state, nowMs);

        if (
          state.kind === "locked" &&
          state.cooldownUntilMs !== null &&
          getCooldownRemainingSeconds(state.cooldownUntilMs, nowMs) <= 0
        ) {
          state = { ...state, cooldownUntilMs: null };
          syncTicker();
        }

        if (crossedZero && state.kind === "unlocked" && !zeroCheckInFlight) {
          const targetService = state.entry.service;
          state = { ...state, zeroCrossChecked: true };
          zeroCheckInFlight = true;
          void client
            .fetchVaultState()
            .then((vaultState) => {
              if (
                state.kind === "unlocked" &&
                state.entry.service === targetService
              ) {
                setState(applyVaultStateRefresh(state, vaultState));
              }
            })
            .catch(() => {
              // Keep local expired display if background resync fails
            })
            .finally(() => {
              zeroCheckInFlight = false;
            });
        }
      }, TICK_INTERVAL_MS);
    } else if (!needsTick && tickTimerId !== null) {
      window.clearInterval(tickTimerId);
      tickTimerId = null;
    }
  };

  const render = (): void => {
    renderUnlockCard(root, state, canSendMessage, callbacks, Date.now());
    syncTicker();
  };

  const setState = (next: UnlockCardState): void => {
    state = next;
    render();
  };

  const callbacks: UnlockCardCallbacks = {
    onTtlChange: (ttlPreset, customTtl) => {
      if (state.kind === "locked") {
        state = { ...state, ttlPreset, customTtl };
      }
    },

    onAuthModeChange: (authMode) => {
      if (
        (state.kind === "locked" ||
          state.kind === "unlocked" ||
          state.kind === "unknown") &&
        !state.busy
      ) {
        setState({
          ...state,
          authMode,
          inlineError: null,
        });
      }
    },

    onSlotChange: (slotId) => {
      if (
        state.kind === "locked" ||
        state.kind === "unlocked" ||
        state.kind === "unknown"
      ) {
        state = { ...state, selectedSlotId: slotId };
      }
    },

    onUnlock: async (password, ttl) => {
      if (state.kind !== "locked" || state.busy) return;
      const service = state.entry.service;
      setState({
        ...state,
        busy: true,
        inlineError: null,
        statusNotice: null,
      });

      try {
        const res = await client.unlockService(service, {
          password,
          ttl,
          authMethod: "password",
        });
        if (state.kind !== "locked" || state.entry.service !== service) return;
        if (res.ok) {
          setState(applyUnlockSuccess(state, res.entry));
        } else {
          setState(
            applyUnlockFailure(state, res.error, res.retry_after_seconds),
          );
        }
      } catch (err) {
        if (state.kind !== "locked" || state.entry.service !== service) return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to unlock credential.",
          ),
        );
      }
    },

    onUnlockTap: async (ttl, slotId) => {
      if (state.kind !== "locked" || state.busy) return;
      const service = state.entry.service;
      setState({
        ...state,
        busy: true,
        inlineError: null,
        statusNotice: null,
      });

      try {
        const res = await client.unlockService(service, {
          ttl,
          authMethod: "tap",
          slotId,
        });
        if (state.kind !== "locked" || state.entry.service !== service) return;
        if (res.ok) {
          setState(applyUnlockSuccess(state, res.entry));
        } else {
          setState(
            applyUnlockFailure(
              state,
              res.error,
              res.retry_after_seconds,
              Date.now(),
              { fromTap: true, sessionSealed: res.session_sealed },
            ),
          );
        }
      } catch (err) {
        if (state.kind !== "locked" || state.entry.service !== service) return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to unlock credential.",
            undefined,
            Date.now(),
            { fromTap: true },
          ),
        );
      }
    },

    onImportAndUnlock: async (input: ImportSecretInput) => {
      if (state.kind !== "locked" || state.busy) return;
      const service = state.entry.service;
      const fromTap = input.auth_method === "tap";
      setState({
        ...state,
        busy: true,
        inlineError: null,
        statusNotice: null,
      });

      try {
        const res = await client.importSecret(input);
        if (state.kind !== "locked" || state.entry.service !== service) return;
        if (res.ok) {
          setState(applyUnlockSuccess(state, res.entry));
        } else {
          setState(
            applyUnlockFailure(state, res.error, undefined, Date.now(), {
              fromTap,
            }),
          );
        }
      } catch (err) {
        if (state.kind !== "locked" || state.entry.service !== service) return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to import secret.",
            undefined,
            Date.now(),
            { fromTap },
          ),
        );
      }
    },

    onRefreshStatus: async () => {
      if (state.kind !== "locked" || state.busy) return;
      const service = state.entry.service;
      setState({
        ...state,
        busy: true,
        inlineError: null,
        statusNotice: null,
      });

      try {
        const vaultState = await client.fetchVaultState();
        if (state.kind !== "locked" || state.entry.service !== service) return;
        setState(applyVaultStateRefresh(state, vaultState));
      } catch (err) {
        if (state.kind !== "locked" || state.entry.service !== service) return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to refresh status.",
          ),
        );
      }
    },

    onContinueInChat: async () => {
      if (state.kind !== "unlocked" || state.sendBusy) return;
      const service = state.entry.service;
      setState({
        ...state,
        sendBusy: true,
        inlineError: null,
        statusNotice: null,
      });

      const res = await client.sendMessage(
        buildContinueInChatMessage(service),
      );
      if (state.kind !== "unlocked" || state.entry.service !== service) return;
      if (res.ok) {
        setState({
          ...state,
          sendBusy: false,
          statusNotice: "Sent continuation message to chat.",
        });
      } else {
        setState({
          ...state,
          sendBusy: false,
          inlineError: res.error ?? "Failed to send message to chat.",
        });
      }
    },

    onToggleExtend: () => {
      if (state.kind !== "unlocked" || state.busy) return;
      setState({
        ...state,
        extendOpen: !state.extendOpen,
        inlineError: null,
      });
    },

    onExtendTtlChange: (extendTtlPreset, extendCustomTtl) => {
      if (state.kind === "unlocked") {
        state = { ...state, extendTtlPreset, extendCustomTtl };
      }
    },

    onExtendTtl: async (password, ttl) => {
      if (state.kind !== "unlocked" || state.busy) return;
      const service = state.entry.service;
      setState({
        ...state,
        busy: true,
        inlineError: null,
        statusNotice: null,
      });

      try {
        const res = await client.unlockService(service, {
          password,
          ttl,
          authMethod: "password",
        });
        if (state.kind !== "unlocked" || state.entry.service !== service) return;
        if (res.ok) {
          setState(applyUnlockSuccess(state, res.entry));
        } else {
          setState(
            applyUnlockFailure(state, res.error, res.retry_after_seconds),
          );
        }
      } catch (err) {
        if (state.kind !== "unlocked" || state.entry.service !== service) return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to extend TTL.",
          ),
        );
      }
    },

    onExtendTtlTap: async (ttl, slotId) => {
      if (state.kind !== "unlocked" || state.busy) return;
      const service = state.entry.service;
      setState({
        ...state,
        busy: true,
        inlineError: null,
        statusNotice: null,
      });

      try {
        const res = await client.unlockService(service, {
          ttl,
          authMethod: "tap",
          slotId,
        });
        if (state.kind !== "unlocked" || state.entry.service !== service) return;
        if (res.ok) {
          setState(applyUnlockSuccess(state, res.entry));
        } else {
          setState(
            applyUnlockFailure(
              state,
              res.error,
              res.retry_after_seconds,
              Date.now(),
              { fromTap: true, sessionSealed: res.session_sealed },
            ),
          );
        }
      } catch (err) {
        if (state.kind !== "unlocked" || state.entry.service !== service) return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to extend TTL.",
            undefined,
            Date.now(),
            { fromTap: true },
          ),
        );
      }
    },

    onDraftChange: (patch: Partial<UnknownServiceDraft>) => {
      if (state.kind === "unknown") {
        state = {
          ...state,
          draft: { ...state.draft, ...patch },
        };
      }
    },

    onRegisterService: async (input: AddServiceInput) => {
      if (state.kind !== "unknown" || state.busy) return;
      const fromTap = input.auth_method === "tap";
      setState({
        ...state,
        busy: true,
        inlineError: null,
      });

      try {
        const res = await client.addService(input);
        if (state.kind !== "unknown") return;
        if (res.ok) {
          setState(
            applyServiceCreated(state, res.entry, { requestedTtl: input.ttl }),
          );
        } else {
          setState(
            applyUnlockFailure(state, res.error, undefined, Date.now(), {
              fromTap,
            }),
          );
        }
      } catch (err) {
        if (state.kind !== "unknown") return;
        setState(
          applyUnlockFailure(
            state,
            err instanceof Error ? err.message : "Failed to register service.",
            undefined,
            Date.now(),
            { fromTap },
          ),
        );
      }
    },
  };

  render();

  try {
    await client.connect({
      onToolInput: ({ arguments: args }) => {
        const svc = typeof args?.service === "string" ? args.service : "";
        const ttl = typeof args?.ttl === "string" ? args.ttl : "";
        setState(createLoadingState(svc, ttl));
      },
      onToolResult: (result) => {
        canSendMessage = client.hasMessageCapability();
        setState(parseToolResultToState(result as ToolResultLike));
      },
      onToolCancelled: (params) => {
        const reason =
          typeof params?.reason === "string" ? params.reason.trim() : "";
        setState({ kind: "cancelled", reason });
      },
      onHostContextChanged: () => {
        const nextCanSend = client.hasMessageCapability();
        if (nextCanSend !== canSendMessage) {
          canSendMessage = nextCanSend;
          if (state.kind === "unlocked") {
            render();
          }
        }
      },
    });

    const connectedCanSend = client.hasMessageCapability();
    if (connectedCanSend !== canSendMessage) {
      canSendMessage = connectedCanSend;
      if (state.kind === "unlocked") {
        render();
      }
    }
  } catch (err) {
    setState({
      kind: "error",
      error:
        err instanceof Error ? err.message : "Failed to connect to host.",
    });
  }
}

void main();
