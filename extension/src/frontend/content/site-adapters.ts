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

    text = normalizeText(text);

    editor.focus();

    const selection = window.getSelection();
    if (!selection) return false;

    const range = document.createRange();
    range.selectNodeContents(editor);

    selection.removeAllRanges();
    selection.addRange(range);

    if (typeof InputEvent !== "undefined") {
      const textBeforeInput = readLogicalText(editor);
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

      if (readLogicalText(editor) !== textBeforeInput) {
        return true;
      }
    }

    const lines = text.split("\n");

    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index]!;

      if (line.length > 0 && !document.execCommand("insertText", false, line)) {
        return false;
      }

      if (
        index < lines.length - 1 &&
        !document.execCommand("insertParagraph", false)
      ) {
        return false;
      }
    }

    return verifyVisibleAndContentText(editor, text);
  } catch {
    return false;
  }
}

function normalizeText(text: string): string {
  return text.replace(/\r\n?/g, "\n");
}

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

function serializeEditorNodes(nodes: NodeListOf<ChildNode> | ChildNode[]): string {
  let text = "";
  let hasPreviousNode = false;
  let previousWasBlock = false;

  for (const node of nodes) {
    if (node.nodeType === 3) {
      const value = normalizeText(node.textContent ?? "");

      if (value.length > 0) {
        if (previousWasBlock) text += "\n";
        text += value;
        hasPreviousNode = true;
        previousWasBlock = false;
      }

      continue;
    }

    if (node.nodeType !== 1) continue;

    const element = node as Element;

    if (element.tagName === "BR") {
      if (!element.classList.contains("ProseMirror-trailingBreak")) {
        text += "\n";
        hasPreviousNode = true;
        previousWasBlock = false;
      }
      continue;
    }

    if (BLOCK_ELEMENTS.has(element.tagName)) {
      if (hasPreviousNode) text += "\n";
      text += serializeEditorNodes(element.childNodes);
      hasPreviousNode = true;
      previousWasBlock = true;
      continue;
    }

    const inlineText = serializeEditorNodes(element.childNodes);

    if (inlineText.length > 0) {
      if (previousWasBlock) text += "\n";
      text += inlineText;
      hasPreviousNode = true;
      previousWasBlock = false;
    }
  }

  return text;
}

function readLogicalText(editor: HTMLElement): string {
  const nodes = (editor as { childNodes?: NodeListOf<ChildNode> }).childNodes;

  if (nodes) return normalizeText(serializeEditorNodes(nodes));

  return normalizeText(editor.innerText ?? editor.textContent ?? "");
}

function verifyVisibleAndContentText(
  editor: HTMLElement,
  expectedText: string,
): boolean {
  if (!editor.isConnected) return false;

  const normalizedExpected = normalizeText(expectedText);
  return readLogicalText(editor) === normalizedExpected;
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
      return readLogicalText(editor);
    },

    verifyText(editor, text) {
      return verifyVisibleAndContentText(editor, text);
    },

    writeText(editor, text) {
      const logicalText = normalizeText(text);

      if (this.readText(editor) === logicalText) return true;

      // Verification is done by waitForEditorSync(), because some editors
      // apply the update asynchronously.
      return writeProseMirrorText(editor, logicalText);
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
  editorSelector:
    '[contenteditable="true"][aria-label="Ask ChatGPT"], [contenteditable="true"].ProseMirror',
  sendButtonSelector: 'button[aria-label="Send"]',
});

export const CLAUDE_ADAPTER = createAdapter({
  site: "claude",
  editorSelector:
    '[contenteditable="true"][aria-label="Write your prompt to Claude"], [contenteditable="true"].ProseMirror',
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
