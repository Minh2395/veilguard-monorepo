import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  CHATGPT_ADAPTER,
  CLAUDE_ADAPTER,
  getSiteAdapter,
} from "./site-adapters";

describe("Site adapters", () => {
  beforeEach(() => {
    vi.stubGlobal("location", {
      hostname: "chatgpt.com",
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("configures the ChatGPT adapter", () => {
    expect(CHATGPT_ADAPTER.site).toBe("chatgpt");
    expect(CHATGPT_ADAPTER.editorSelector).toContain("Ask ChatGPT");
    expect(CHATGPT_ADAPTER.sendButtonSelector).toBe('button[aria-label="Send"]');
  });

  it("detects ChatGPT", () => {
    expect(getSiteAdapter()).toBe(CHATGPT_ADAPTER);
  });

  it("configures the Claude adapter", () => {
    expect(CLAUDE_ADAPTER.site).toBe("claude");
    expect(CLAUDE_ADAPTER.editorSelector).toContain("Write your prompt");
    expect(CLAUDE_ADAPTER.sendButtonSelector).toBe(
      'button[data-testid="chat-input-send"]',
    );
  });

  it.each([CHATGPT_ADAPTER, CLAUDE_ADAPTER])(
    "supports the observed ProseMirror composer for %s",
    (adapter) => {
      expect(adapter.editorSelector).toContain(
        '[contenteditable="true"].ProseMirror',
      );
    },
  );

  it("detects Claude", () => {
    vi.stubGlobal("location", { hostname: "claude.ai" });
    expect(getSiteAdapter()).toBe(CLAUDE_ADAPTER);
  });

  it("returns no adapter for unsupported hosts", () => {
    vi.stubGlobal("location", { hostname: "example.com" });
    expect(getSiteAdapter()).toBeNull();
  });

  it("verifies visible and content text for host synchronization", () => {
    const editor = {
      isConnected: true,
      innerText: "[TOKEN_1]",
      textContent: "[TOKEN_1]",
    } as unknown as HTMLElement;

    expect(CHATGPT_ADAPTER.verifyText(editor, "[TOKEN_1]")).toBe(true);
  });

  it("rejects host synchronization mismatch", () => {
    const editor = {
      isConnected: true,
      innerText: "original@example.com",
      textContent: "original@example.com",
    } as unknown as HTMLElement;

    expect(CHATGPT_ADAPTER.verifyText(editor, "[TOKEN_1]")).toBe(false);
  });

  it.each([CHATGPT_ADAPTER, CLAUDE_ADAPTER])(
    "preserves multiline logical text for the %s adapter",
    (adapter) => {
      const expected = "first line\n\nthird line\n";
      const editor = {
        isConnected: true,
        innerText: "first line\r\n\r\nthird line\r\n",
        textContent: "first linethird line",
      } as unknown as HTMLElement;

      expect(adapter.readText(editor)).toBe(expected);
      expect(adapter.verifyText(editor, expected)).toBe(true);
      expect(adapter.verifyText(editor, "first line\nthird line\n")).toBe(
        false,
      );
    },
  );

  it.each([CHATGPT_ADAPTER, CLAUDE_ADAPTER])(
    "reads paragraph boundaries instead of serialized innerText spacing for the %s adapter",
    (adapter) => {
      const paragraph = (text: string) => ({
        nodeType: 1,
        tagName: "P",
        childNodes:
          text.length > 0
            ? [{ nodeType: 3, textContent: text }]
            : [
                {
                  nodeType: 1,
                  tagName: "BR",
                  className: "ProseMirror-trailingBreak",
                  classList: {
                    contains: (name: string) =>
                      name === "ProseMirror-trailingBreak",
                  },
                  childNodes: [],
                  textContent: "",
                },
              ],
        textContent: text,
      });
      const editor = {
        isConnected: true,
        innerText: "first line\n\n\nthird line",
        textContent: "first linethird line",
        childNodes: [
          paragraph("first line"),
          paragraph(""),
          paragraph("third line"),
        ],
      } as unknown as HTMLElement;

      expect(adapter.readText(editor)).toBe("first line\n\nthird line");
    },
  );

  it.each([CHATGPT_ADAPTER, CLAUDE_ADAPTER])(
    "keeps inline links, code, and hard breaks in the editor text for %s",
    (adapter) => {
      const inlineElement = (tagName: string, text: string) => ({
        nodeType: 1,
        tagName,
        childNodes: [{ nodeType: 3, textContent: text }],
      });
      const editor = {
        isConnected: true,
        innerText: "See link and code\nnext line",
        textContent: "See link and code\nnext line",
        childNodes: [
          {
            nodeType: 1,
            tagName: "P",
            childNodes: [
              { nodeType: 3, textContent: "See " },
              inlineElement("A", "link"),
              { nodeType: 3, textContent: " and " },
              inlineElement("CODE", "code"),
              {
                nodeType: 1,
                tagName: "BR",
                classList: { contains: () => false },
                childNodes: [],
              },
              { nodeType: 3, textContent: "next line" },
            ],
          },
        ],
      } as unknown as HTMLElement;

      expect(adapter.readText(editor)).toBe("See link and code\nnext line");
    },
  );

  it.each([CHATGPT_ADAPTER, CLAUDE_ADAPTER])(
    "preserves multiline paragraphs across repeated rewrites for the %s adapter",
    (adapter) => {
      let paragraphs = ["old text"];
      let selectionCleared = false;
      const paragraphNode = (text: string) => ({
        nodeType: 1,
        tagName: "P",
        childNodes:
          text.length > 0
            ? [{ nodeType: 3, textContent: text }]
            : [
                {
                  nodeType: 1,
                  tagName: "BR",
                  classList: {
                    contains: (name: string) =>
                      name === "ProseMirror-trailingBreak",
                  },
                  childNodes: [],
                  textContent: "",
                },
              ],
      });
      const editor = {
        isConnected: true,
        contentEditable: "true",
        get innerText() {
          return paragraphs.join("\n\n");
        },
        get textContent() {
          return paragraphs.join("");
        },
        get childNodes() {
          return paragraphs.map(paragraphNode);
        },
        focus: vi.fn(),
      } as unknown as HTMLElement;
      const commands: Array<[string, boolean | string | undefined]> = [];
      const range = {
        selectNodeContents: vi.fn(() => {
          selectionCleared = false;
        }),
      };
      const selection = {
        removeAllRanges: vi.fn(),
        addRange: vi.fn(),
      };

      vi.stubGlobal("InputEvent", undefined);
      vi.stubGlobal("window", {
        getSelection: () => selection,
      });
      vi.stubGlobal("document", {
        createRange: () => range,
        execCommand: vi.fn(
          (command: string, _showUI?: boolean, value?: string) => {
            commands.push([command, value]);

            if (!selectionCleared) {
              paragraphs = [""];
              selectionCleared = true;
            }

            if (command === "insertText") {
              const last = paragraphs.length - 1;
              paragraphs[last] = paragraphs[last]! + (value ?? "");
            }
            if (command === "insertParagraph") paragraphs.push("");

            return true;
          },
        ),
      });

      for (const prompt of [
        "one line",
        "first line\nsecond line",
        "first line\n\nthird line",
        "first line\r\n\r\nthird line",
      ]) {
        const logicalText = prompt.replace(/\r\n?/g, "\n");

        expect(adapter.writeText(editor, prompt)).toBe(true);
        expect(adapter.readText(editor)).toBe(logicalText);
        expect(adapter.verifyText(editor, logicalText)).toBe(true);

        const paragraphCount = paragraphs.length;
        const commandCount = commands.length;

        expect(adapter.writeText(editor, logicalText)).toBe(true);
        expect(paragraphs).toHaveLength(paragraphCount);
        expect(commands).toHaveLength(commandCount);
      }
    },
  );

  it.each([CHATGPT_ADAPTER, CLAUDE_ADAPTER])(
    "does not fall back to execCommand when beforeinput already synchronized the %s editor",
    (adapter) => {
      const expected = "first line\nsecond line";
      let visibleText = "old text";
      const editor = {
        isConnected: true,
        contentEditable: "true",
        get innerText() {
          return visibleText;
        },
        get textContent() {
          return visibleText;
        },
        focus: vi.fn(),
        dispatchEvent: vi.fn(() => {
          visibleText = expected;
          return true;
        }),
      } as unknown as HTMLElement;
      const selection = {
        removeAllRanges: vi.fn(),
        addRange: vi.fn(),
      };
      const execCommand = vi.fn(() => true);

      vi.stubGlobal(
        "InputEvent",
        class {
          defaultPrevented = false;
        },
      );
      vi.stubGlobal("window", {
        getSelection: () => selection,
      });
      vi.stubGlobal("document", {
        createRange: () => ({ selectNodeContents: vi.fn() }),
        execCommand,
      });

      expect(adapter.writeText(editor, expected)).toBe(true);
      expect(editor.dispatchEvent).toHaveBeenCalledOnce();
      expect(execCommand).not.toHaveBeenCalled();
      expect(adapter.readText(editor)).toBe(expected);
    },
  );
});
