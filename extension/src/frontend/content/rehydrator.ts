import { sendVeilGuardMessage } from "./runtime-client";

export const USER_MESSAGE_SELECTORS = {
  chatgpt: [
    '[data-message-author-role="user"]',
    'div.whitespace-pre-wrap[dir="auto"]',
    "[data-d-stream-run]",
  ].join(","),
  claude: [
    '[data-testid="user-message"]',
    '[data-testid="assistant-message"]',
    'div.whitespace-pre-wrap[dir="auto"]',
  ].join(","),
} as const;

const TOKEN = /\[TOKEN_[1-9]\d*\]/g;
const BLOCK_ELEMENTS = new Set([
  "ADDRESS",
  "ARTICLE",
  "BLOCKQUOTE",
  "DIV",
  "LI",
  "OL",
  "P",
  "PRE",
  "SECTION",
  "UL",
]);

type Rehydrate = (text: string) => Promise<string | null>;

interface TextRun {
  nodes: Text[];
  text: string;
}

interface ShadowOverlay {
  source: string;
  root: ShadowRoot;
}

const viaBackground: Rehydrate = async (text) => {
  const response = await sendVeilGuardMessage({
    type: "VG_REHYDRATE_TEXT",
    payload: { text },
  });
  return response?.type === "VG_REHYDRATE_RESULT"
    ? response.payload.text
    : null;
};

function collectTextRuns(
  message: Element,
  overlays: WeakMap<Element, ShadowOverlay>,
): TextRun[] {
  const runs: TextRun[] = [];
  let nodes: Text[] = [];
  let text = "";

  const flush = (): void => {
    if (nodes.length > 0) runs.push({ nodes, text });
    nodes = [];
    text = "";
  };

  const visit = (node: Node): void => {
    if (node.nodeType === 3) {
      const textNode = node as Text;
      nodes.push(textNode);
      text += textNode.data;
      return;
    }

    if (node.nodeType !== 1) return;

    const element = node as Element;

    const overlay = overlays.get(element);

    if (overlay) {
      if (element.textContent !== overlay.source && element.parentNode) {
        element.parentNode.replaceChild(
          document.createTextNode(element.textContent ?? ""),
          element,
        );
        overlays.delete(element);
      } else {
        flush();
        return;
      }
    }

    if (element.tagName === "BR") {
      flush();
      return;
    }

    const isBlock = BLOCK_ELEMENTS.has(element.tagName);
    if (isBlock) flush();

    for (const child of element.childNodes) visit(child);

    if (isBlock) flush();
  };

  for (const child of message.childNodes) visit(child);
  flush();

  return runs;
}

function createOverlay(
  source: string,
  displayText: string,
  overlays: WeakMap<Element, ShadowOverlay>,
): HTMLSpanElement | null {
  const host = document.createElement("span");
  host.appendChild(document.createTextNode(source));

  try {
    const root = host.attachShadow({ mode: "closed" });
    root.textContent = displayText;
    overlays.set(host, { source, root });
    return host;
  } catch {
    console.error("[VG] Rehydration overlay could not be attached.");
    return null;
  }
}

function replaceRun(
  run: TextRun,
  tokenValues: ReadonlyMap<string, string>,
  overlays: WeakMap<Element, ShadowOverlay>,
): void {
  let nodeOffset = 0;
  const matches = [...run.text.matchAll(TOKEN)].flatMap((match) => {
    const token = match[0];
    const start = match.index;
    const value = tokenValues.get(token);

    return value && value !== token
      ? [{ token, start, end: start + token.length, value }]
      : [];
  });

  if (matches.length === 0) return;

  for (const textNode of run.nodes) {
    const source = textNode.data;
    const start = nodeOffset;
    const end = start + source.length;
    nodeOffset = end;

    const overlapping = matches.filter(
      (match) => match.start < end && match.end > start,
    );

    if (overlapping.length === 0) continue;

    const parent = textNode.parentNode;
    if (!parent || textNode.data !== source) return;

    const replacements: Node[] = [];
    let cursor = 0;

    const addText = (value: string): void => {
      if (value) replacements.push(document.createTextNode(value));
    };

    for (const match of overlapping) {
      const localStart = Math.max(match.start, start) - start;
      const localEnd = Math.min(match.end, end) - start;

      addText(source.slice(cursor, localStart));

      const tokenPart = source.slice(localStart, localEnd);
      const displayText = match.start >= start && match.start < end
        ? match.value
        : "";
      const overlay = createOverlay(tokenPart, displayText, overlays);

      if (overlay) {
        replacements.push(overlay);
      } else {
        addText(tokenPart);
      }

      cursor = localEnd;
    }

    addText(source.slice(cursor));

    for (const replacement of replacements) {
      parent.insertBefore(replacement, textNode);
    }
    parent.removeChild(textNode);
  }
}

export function initializeRehydrator(
  selector: string,
  rehydrate: Rehydrate = viaBackground,
): () => void {
  const overlays = new WeakMap<Element, ShadowOverlay>();

  async function restoreRun(message: Element, run: TextRun): Promise<void> {
    const tokens = [...new Set([...run.text.matchAll(TOKEN)].map((m) => m[0]))];
    if (tokens.length === 0) return;

    const values = new Map<string, string>();

    await Promise.all(
      tokens.map(async (token) => {
        try {
          const value = await rehydrate(token);
          if (typeof value === "string") values.set(token, value);
        } catch {
          values.set(token, token);
        }
      }),
    );

    if (
      run.nodes.map((node) => node.data).join("") !== run.text ||
      run.nodes.some((node) => !message.contains(node))
    ) {
      return;
    }

    replaceRun(run, values, overlays);
  }

  function scan(): void {
    for (const message of document.querySelectorAll(selector)) {
      if (message.closest('[contenteditable="true"],form,textarea')) continue;

      for (const run of collectTextRuns(message, overlays)) {
        void restoreRun(message, run);
      }
    }
  }

  const observer = new MutationObserver(scan);
  observer.observe(document, {
    childList: true,
    subtree: true,
    characterData: true,
  });
  scan();

  return () => observer.disconnect();
}
