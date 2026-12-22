import type { SupportedSite } from "../../shared/types";

export interface SiteAdapter {
  site: SupportedSite;
  editorSelector: string;
  sendButtonSelector: string;

  getEditor(target?: EventTarget | null): HTMLElement | null;
  getEditorFromForm(form: HTMLFormElement): HTMLElement | null;
  getForm(editor: HTMLElement): HTMLFormElement | null;
  getSendButton(editor: HTMLElement): HTMLButtonElement | null;
  readText(editor: HTMLElement): string;
  verifyText(editor: HTMLElement, text: string): boolean;
  writeText(editor: HTMLElement, text: string): boolean;
  waitForEditorSync(editor: HTMLElement, text: string): Promise<boolean>;
}

function writeProseMirrorText(editor: HTMLElement, text: string): boolean {
  try {
    if (!editor.isConnected || editor.contentEditable !== "true") {
      return false;
    }

    editor.focus();

    const selection = window.getSelection();
    if (!selection) return false;

    const range = document.createRange();
    range.selectNodeContents(editor);

    selection.removeAllRanges();
    selection.addRange(range);

    if (typeof InputEvent !== "undefined") {
      const beforeInput = new InputEvent("beforeinput", {
        bubbles: true,
        cancelable: true,
        composed: true,
        inputType: "insertText",
        data: text,
      });

      const accepted = editor.dispatchEvent(beforeInput);

      // A canceled beforeinput means the editor handled the insertion itself
      // (Claude's editor does, and applies it asynchronously). Do not insert
      // a second time; waitForEditorSync() verifies the result.
      if (!accepted || beforeInput.defaultPrevented) {
        return true;
      }
    }

    const inserted = document.execCommand("insertText", false, text);

    if (!inserted) return false;

    if (typeof InputEvent !== "undefined") {
      editor.dispatchEvent(
        new InputEvent("input", {
          bubbles: true,
          composed: true,
          inputType: "insertText",
          data: text,
        }),
      );
    }

    return verifyVisibleAndContentText(editor, text);
  } catch {
    return false;
  }
}

function normalizeText(text: string): string {
  return text
    .replace(/\r\n?/g, "\n")
    .replace(/\u00a0/g, " ")
    .trim();
}

function verifyVisibleAndContentText(
  editor: HTMLElement,
  expectedText: string,
): boolean {
  if (!editor.isConnected) return false;

  const normalizedExpected = normalizeText(expectedText);
  const innerText =
    typeof editor.innerText === "string" ? normalizeText(editor.innerText) : "";
  const textContent =
    typeof editor.textContent === "string"
      ? normalizeText(editor.textContent)
      : "";

  if (innerText !== normalizedExpected) return false;

  if (textContent.length === 0) return innerText.length === 0;

  const flatten = (value: string): string => value.replace(/[\s\u200b]/gu, "");

  return flatten(textContent) === flatten(normalizedExpected);
}

function createAdapter(config: {
  site: SupportedSite;
  editorSelector: string;
  sendButtonSelector: string;
}): SiteAdapter {
  return {
    ...config,

    getEditor(target) {
      if (target != null) {
        if (!(target instanceof Element)) return null;

        const matching = target.closest(config.editorSelector);

        return matching instanceof HTMLElement ? matching : null;
      }

      return document.querySelector<HTMLElement>(config.editorSelector);
    },

    getEditorFromForm(form) {
      return form.querySelector<HTMLElement>(config.editorSelector);
    },

    getForm(editor) {
      return editor.closest("form");
    },

    getSendButton(editor) {
      const form = this.getForm(editor);

      return (
        form?.querySelector<HTMLButtonElement>(config.sendButtonSelector) ??
        null
      );
    },

    readText(editor) {
      if (typeof editor.innerText === "string") {
        const innerText = normalizeText(editor.innerText);
        if (
          innerText.length > 0 ||
          normalizeText(editor.textContent ?? "").length === 0
        ) {
          return innerText;
        }
      }

      return normalizeText(editor.textContent ?? "");
    },

    verifyText(editor, text) {
      return verifyVisibleAndContentText(editor, text);
    },

    writeText(editor, text) {
      if (this.readText(editor) === text) return true;

      // Verification is done by waitForEditorSync(), because some editors
      // apply the update asynchronously.
      return writeProseMirrorText(editor, text);
    },

    async waitForEditorSync(editor, text) {
      const deadline = Date.now() + 1000;

      do {
        await new Promise<void>((resolve) => window.setTimeout(resolve, 25));

        if (!editor.isConnected) return false;

        if (
          this.readText(editor) === normalizeText(text) &&
          this.verifyText(editor, text)
        ) {
          return true;
        }
      } while (Date.now() < deadline);

      return false;
    },
  };
}

export const CHATGPT_ADAPTER = createAdapter({
  site: "chatgpt",
  editorSelector: '[contenteditable="true"][aria-label="Ask ChatGPT"]',
  sendButtonSelector: 'button[aria-label="Send"]',
});

export const CLAUDE_ADAPTER = createAdapter({
  site: "claude",
  editorSelector:
    '[contenteditable="true"][aria-label="Write your prompt to Claude"]',
  sendButtonSelector: 'button[data-testid="chat-input-send"]',
});

export function getSiteAdapter(): SiteAdapter | null {
  const hostname = location.hostname;

  if (hostname === "chatgpt.com" || hostname.endsWith(".chatgpt.com")) {
    return CHATGPT_ADAPTER;
  }

  if (hostname === "claude.ai" || hostname.endsWith(".claude.ai")) {
    return CLAUDE_ADAPTER;
  }

  return null;
}
