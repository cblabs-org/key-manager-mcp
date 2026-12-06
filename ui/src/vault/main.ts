import "../styles/tokens.css";
import { createKeyManagerClient } from "../shared/app-client";
import { clearElement, el } from "../shared/dom";
import { OpenVaultPayloadSchema, type OpenVaultPayload } from "../shared/types";

function renderPlaceholder(
  root: HTMLElement,
  statusText: string,
  payload?: OpenVaultPayload,
): void {
  clearElement(root);
  const summary = payload
    ? `${payload.unlocked_count} / ${payload.total_count} credentials unlocked`
    : statusText;

  root.appendChild(
    el(
      "section",
      { className: "km-card", "aria-live": "polite" },
      el("h1", { className: "km-dialog-title" }, "Key Manager Vault"),
      el("p", { className: "km-hint" }, summary),
    ),
  );
}

async function main(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) {
    return;
  }

  renderPlaceholder(root, "Connecting to Key Manager host...");

  const client = createKeyManagerClient({
    name: "key-manager-vault",
    version: "0.1.0",
  });

  try {
    await client.connect({
      onToolInput: () => {
        renderPlaceholder(root, "Loading vault state...");
      },
      onToolResult: (result) => {
        const raw = result.structuredContent;
        const parsed = OpenVaultPayloadSchema.safeParse(raw);
        if (parsed.success) {
          renderPlaceholder(root, "Vault ready", parsed.data);
        } else {
          renderPlaceholder(root, "Vault loaded");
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
