import "../styles/tokens.css";
import { createKeyManagerClient } from "../shared/app-client";
import { clearElement, el } from "../shared/dom";
import {
  RequestUnlockPayloadSchema,
  type RequestUnlockPayload,
} from "../shared/types";

function renderPlaceholder(
  root: HTMLElement,
  statusText: string,
  payload?: RequestUnlockPayload,
): void {
  clearElement(root);
  let detail = statusText;
  if (payload) {
    detail =
      payload.state === "error"
        ? payload.error
        : `${payload.service}: ${payload.state}`;
  }

  root.appendChild(
    el(
      "section",
      { className: "km-card", "aria-live": "polite" },
      el("h1", { className: "km-dialog-title" }, "Key Manager Unlock"),
      el("p", { className: "km-hint" }, detail),
    ),
  );
}

async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) {
    return;
  }

  renderPlaceholder(root, "Waiting for unlock request...");

  const client = createKeyManagerClient({
    name: "key-manager-unlock-card",
    version: "0.1.0",
  });

  try {
    await client.connect({
      onToolInput: ({ arguments: args }) => {
        const svc = typeof args?.service === "string" ? args.service : "";
        renderPlaceholder(
          root,
          svc ? `Preparing unlock for '${svc}'...` : "Loading unlock card...",
        );
      },
      onToolResult: (result) => {
        const parsed = RequestUnlockPayloadSchema.safeParse(
          result.structuredContent,
        );
        if (parsed.success) {
          renderPlaceholder(root, "Ready", parsed.data);
        } else {
          renderPlaceholder(root, "Unlock card ready");
        }
      },
      onToolCancelled: (params) => {
        renderPlaceholder(
          root,
          params.reason ? `Cancelled: ${params.reason}` : "Cancelled",
        );
      },
    });
  } catch (err) {
    renderPlaceholder(
      root,
      err instanceof Error ? err.message : "Failed to connect to host.",
    );
  }
}

void main();
