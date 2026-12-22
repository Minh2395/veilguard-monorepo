import { beforeEach, describe, expect, it, vi } from "vitest";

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
});
