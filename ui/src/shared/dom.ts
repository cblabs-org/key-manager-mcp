/*
 * Key Manager MCP (c) 2026 CB Labs
 * https://github.com/matthewmcneill/key-manager-mcp
 * SPDX-License-Identifier: Apache-2.0
 * Module: ui/src/shared/dom.ts
 * Description: Zero-innerHTML declarative DOM builders and clipboard helpers.
 * Exported API: el, clearElement, copyToClipboard, ElChild, ElAttrs
 */

export type ElChild =
  | Node
  | string
  | number
  | boolean
  | null
  | undefined
  | ElChild[];

export type ElAttrs<E extends HTMLElement = HTMLElement> = {
  className?: string;
  htmlFor?: string;
  textContent?: string;
  dataset?: Record<string, string | undefined>;
  style?: Partial<CSSStyleDeclaration>;
  value?: string;
  checked?: boolean;
  disabled?: boolean;
  required?: boolean;
  readOnly?: boolean;
  hidden?: boolean;
  open?: boolean;
  autofocus?: boolean;
  selected?: boolean;
  multiple?: boolean;
  tabIndex?: number;
  [key: string]: unknown;
} & {
  [K in keyof E]?: K extends `on${string}` ? E[K] : unknown;
};

const BOOLEAN_ATTRS = new Set([
  "checked",
  "disabled",
  "required",
  "readonly",
  "readOnly",
  "hidden",
  "open",
  "autofocus",
  "selected",
  "multiple",
]);

function normalizeAttrName(key: string): string {
  if (key === "htmlFor") {
    return "for";
  }
  if (/^aria[A-Z]/.test(key)) {
    return `aria-${key.slice(4).toLowerCase()}`;
  }
  return key;
}

function appendChildSafe(parent: HTMLElement, child: ElChild): void {
  if (
    child === null ||
    child === undefined ||
    child === false ||
    child === true
  ) {
    return;
  }
  if (Array.isArray(child)) {
    for (const item of child) {
      appendChildSafe(parent, item);
    }
    return;
  }
  if (typeof child === "string" || typeof child === "number") {
    parent.appendChild(document.createTextNode(String(child)));
    return;
  }
  parent.appendChild(child);
}

/**
 * Safely construct an HTML element without using `innerHTML`.
 * Untrusted strings passed as children or `textContent` are always escaped as text nodes.
 */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: ElAttrs<HTMLElementTagNameMap[K]> | null,
  ...children: ElChild[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);

  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null) {
        continue;
      }

      if (key === "className" || key === "class") {
        element.className = String(val);
      } else if (key === "textContent") {
        element.textContent = String(val);
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dataKey, dataVal] of Object.entries(
          val as Record<string, string | undefined>,
        )) {
          if (dataVal !== undefined) {
            element.dataset[dataKey] = dataVal;
          }
        }
      } else if (key === "style" && typeof val === "object") {
        Object.assign(element.style, val);
      } else if (key === "value" && "value" in element) {
        (element as HTMLInputElement).value = String(val);
      } else if (key === "tabIndex" && typeof val === "number") {
        element.tabIndex = val;
      } else if (key.startsWith("on") && typeof val === "function") {
        const eventName = key.slice(2).toLowerCase();
        element.addEventListener(eventName, val as EventListener);
      } else if (BOOLEAN_ATTRS.has(key)) {
        const attrName = key === "readOnly" ? "readonly" : key;
        const boolVal = Boolean(val);
        if (key in element) {
          (element as unknown as Record<string, unknown>)[key] = boolVal;
        }
        if (boolVal) {
          element.setAttribute(attrName, "");
        } else {
          element.removeAttribute(attrName);
        }
      } else if (val !== false) {
        element.setAttribute(normalizeAttrName(key), String(val));
      }
    }
  }

  for (const child of children) {
    appendChildSafe(element, child);
  }

  return element;
}

/** Remove all child nodes from `node` safely. */
export function clearElement(node: Element): void {
  node.replaceChildren();
}

/**
 * Copy `text` to the clipboard using `navigator.clipboard` when permitted,
 * falling back to a temporary off-screen textarea for sandboxed iframes.
 */
export async function copyToClipboard(text: string): Promise<boolean> {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback inside sandboxed iframes
    }
  }

  if (typeof document === "undefined" || !document.body) {
    return false;
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "-9999px";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";

  const activeBefore = document.activeElement as HTMLElement | null;
  document.body.appendChild(textarea);

  let copied = false;
  try {
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    copied = document.execCommand("copy");
  } catch {
    copied = false;
  } finally {
    document.body.removeChild(textarea);
    if (activeBefore && typeof activeBefore.focus === "function") {
      activeBefore.focus({ preventScroll: true });
    }
  }

  return copied;
}
