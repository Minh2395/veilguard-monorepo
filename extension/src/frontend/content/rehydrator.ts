import { sendVeilGuardMessage } from "./runtime-client";

// Only the user's own message bubbles. Verify these against the live DOM.
export const USER_MESSAGE_SELECTORS = {
  chatgpt: [
    '[data-message-author-role="user"]', // older layout
    'div.whitespace-pre-wrap[dir="auto"]', // user bubble
    "[data-d-stream-run]", // text runs of the assistant's reply
  ].join(","),
  claude: [
    '[data-testid="user-message"]',
    '[data-testid="assistant-message"]',
  ].join(","),
} as const;

const TOKEN = /\[TOKEN_[1-9]\d*\]/;
// Elements that accept attachShadow().
const HOSTS = "p,div,span,blockquote";

type Rehydrate = (text: string) => Promise<string | null>;

const viaBackground: Rehydrate = async (text) => {
  const response = await sendVeilGuardMessage({
    type: "VG_REHYDRATE_TEXT",
    payload: { text },
  });
  return response?.type === "VG_REHYDRATE_RESULT"
    ? response.payload.text
    : null;
};

/**
 * Shows original values on screen without writing them into the page's DOM.
 * The host keeps its tokenized light DOM (what React and page scripts read);
 * a closed shadow root paints the restored text over it.
 */
export function initializeRehydrator(
  selector: string,
  rehydrate: Rehydrate = viaBackground,
): () => void {
  const roots = new WeakMap<Element, ShadowRoot>();
  const rendered = new WeakMap<Element, string>();

  async function paint(host: Element): Promise<void> {
    const source = host.textContent ?? "";
    if (rendered.get(host) === source) return;
    if (!roots.has(host) && !TOKEN.test(source)) return;
    rendered.set(host, source);

    const restored = await rehydrate(source).catch(() => null);
    console.info("[VG] paint", host.tagName, source, "->", restored);

    if ((host.textContent ?? "") !== source) return; // stale response
    if (restored === null) {
      rendered.delete(host); // retry on the next mutation
    }

    let root = roots.get(host);
    if (!root) {
      if (restored === null || restored === source) return;
      try {
        root = host.attachShadow({ mode: "closed" });
      } catch (e) {
        console.error("[VG] attachShadow failed", e);
        return;
      }
      roots.set(host, root);
    }
    // Once attached, the shadow root must always mirror the current text.
    root.textContent = restored ?? source;
  }

  function scan(): void {
    for (const message of document.querySelectorAll(selector)) {
      // Never touch the composer or anything the user is typing into.
      if (message.closest('[contenteditable="true"],form,textarea')) continue;

      for (const host of [message, ...message.querySelectorAll(HOSTS)]) {
        if (!host.matches(HOSTS)) continue;
        // Only the element that directly holds text, so layout stays intact.
        const holdsText = [...host.childNodes].some(
          (node) => node.nodeType === 3 && node.textContent?.trim(),
        );
        const onlyText = [...host.children].every((c) => c.tagName === "BR");
        if (holdsText && onlyText) {
          if (host.querySelector("br")) continue; // would lose line breaks
          void paint(host);
        }
      }
    }
  }

  console.info(
    "[VG] rehydrator started:",
    selector,
    document.querySelectorAll(selector).length,
  );

  const observer = new MutationObserver(scan);
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    characterData: true,
  });
  scan();

  return () => observer.disconnect();
}
