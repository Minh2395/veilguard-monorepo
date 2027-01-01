import { describe, expect, it, vi } from "vitest";
import { MemoryVault } from "./memory-vault";
import { createBackgroundEngine } from "./background-engine";
import { createBackgroundMessageHandler } from "./background-message-handler";
import type { RuntimeRequest } from "../../shared/types";
import type { SessionStorageAdapter } from "./session-storage";

const EXTENSION_ID = "veilguard-test-extension";
const CHATGPT_URL = "https://chatgpt.com/";
const CLAUDE_URL = "https://claude.ai/";

function createFakeStorage(): SessionStorageAdapter {
  const data = new Map<string, unknown>();

  return {
    async get(key) {
      return data.get(key);
    },

    async getAll() {
      return Object.fromEntries(data.entries());
    },

    async set(key, value) {
      data.set(key, structuredClone(value));
    },

    async remove(key) {
      data.delete(key);
    },
  };
}

function createSender(
  tabId = 10,
  url = CHATGPT_URL,
  overrides: Record<string, unknown> = {},
): chrome.runtime.MessageSender {
  return {
    id: EXTENSION_ID,
    frameId: 0,
    url,
    tab: { id: tabId },
    ...overrides,
  } as chrome.runtime.MessageSender;
}

function createSetup(storage = createFakeStorage()) {
  let sessionCounter = 0;

  const memoryVault = new MemoryVault(
    storage,
    () => `handler-session-${++sessionCounter}`,
  );

  const backgroundEngine = createBackgroundEngine({
    memoryVault,
  });

  const handler = createBackgroundMessageHandler({
    extensionId: EXTENSION_ID,
    memoryVault,
    backgroundEngine,
  });

  return {
    handler,
    memoryVault,
    backgroundEngine,
    storage,
  };
}

function hello(
  url = CHATGPT_URL,
  site: "chatgpt" | "claude" = "chatgpt",
): RuntimeRequest {
  return {
    type: "VG_HELLO",
    payload: {
      site,
      url,
    },
  };
}

function sanitize(text: string): RuntimeRequest {
  return {
    type: "VG_SANITIZE_PROMPT",
    payload: { text },
  };
}

function rehydrate(text: string): RuntimeRequest {
  return {
    type: "VG_REHYDRATE_TEXT",
    payload: { text },
  };
}

describe("Background Message Handler", () => {
  describe("Sender authorization", () => {
    it("rejects messages from an unauthorized extension ID", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        { type: "VG_GET_STATUS" },
        createSender(10, CHATGPT_URL, {
          id: "malicious-extension",
        }),
      );

      expect(response).toEqual({
        type: "VG_ERROR",
        payload: {
          code: "UNAUTHORIZED_SENDER",
          message: "Sender is not authorized.",
        },
      });
    });

    it("rejects messages without an extension ID", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        { type: "VG_GET_STATUS" },
        createSender(10, CHATGPT_URL, {
          id: undefined,
        }),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
    });

    it("rejects messages from unsupported websites", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        hello("https://example.com/", "chatgpt"),
        createSender(10, "https://example.com/"),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
    });

    it("rejects messages from non-main frames", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        hello(),
        createSender(10, CHATGPT_URL, {
          frameId: 2,
        }),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
    });

    it("rejects senders without a valid tab ID", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        hello(),
        createSender(10, CHATGPT_URL, {
          tab: {},
        }),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
    });
  });

  describe("Request validation", () => {
    it("rejects null messages", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(null, createSender());

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("INVALID_REQUEST");
    });

    it("rejects array messages", async () => {
      const { handler } = createSetup();

      const response = await handler.handle([], createSender());

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("INVALID_REQUEST");
    });

    it("rejects unknown message types", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        { type: "VG_UNKNOWN" },
        createSender(),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("INVALID_REQUEST");
    });

    it("rejects malformed sanitize payloads", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        {
          type: "VG_SANITIZE_PROMPT",
          payload: {
            text: 123,
          },
        },
        createSender(),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("INVALID_REQUEST");
    });

    it("rejects prompts exceeding the maximum length", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        sanitize("a".repeat(100_001)),
        createSender(),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("INVALID_REQUEST");
    });

    it("accepts a prompt at the maximum length", async () => {
      const { handler } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      const response = await handler.handle(
        sanitize("a".repeat(100_000)),
        sender,
      );

      expect(response.type).toBe("VG_SANITIZE_RESULT");
    });

    it("rejects oversized handshake URLs", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        hello(`https://chatgpt.com/${"a".repeat(2_100)}`),
        createSender(),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("INVALID_REQUEST");
    });
  });

  describe("Handshake validation", () => {
    it("creates a ChatGPT session", async () => {
      const { handler, memoryVault } = createSetup();

      const response = await handler.handle(hello(), createSender());

      expect(response).toEqual({
        type: "VG_HELLO_ACK",
        payload: {
          ok: true,
          site: "chatgpt",
          service: "veilguard-background",
        },
      });

      expect(await memoryVault.getActiveSessionCount()).toBe(1);

      const session = await memoryVault.getSessionInfo(10);

      expect(session?.context).toBe("chatgpt");
    });

    it("creates a Claude session", async () => {
      const { handler, memoryVault } = createSetup();

      const response = await handler.handle(
        hello(CLAUDE_URL, "claude"),
        createSender(20, CLAUDE_URL),
      );

      expect(response).toEqual({
        type: "VG_HELLO_ACK",
        payload: {
          ok: true,
          site: "claude",
          service: "veilguard-background",
        },
      });

      expect(await memoryVault.getActiveSessionCount()).toBe(1);

      const session = await memoryVault.getSessionInfo(20);

      expect(session?.context).toBe("claude");
    });

    it("rejects a declared site that does not match the sender", async () => {
      const { handler, memoryVault } = createSetup();

      const response = await handler.handle(
        hello(CHATGPT_URL, "claude"),
        createSender(10, CHATGPT_URL),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
      expect(await memoryVault.getActiveSessionCount()).toBe(0);
    });

    it("rejects a URL origin that does not match the sender", async () => {
      const { handler, memoryVault } = createSetup();

      const response = await handler.handle(
        hello("https://chatgpt.com.attacker.example/", "chatgpt"),
        createSender(10, CHATGPT_URL),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
      expect(await memoryVault.getActiveSessionCount()).toBe(0);
    });

    it("rejects HTTP handshake URLs", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        hello("http://chatgpt.com/", "chatgpt"),
        createSender(10, CHATGPT_URL),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("UNAUTHORIZED_SENDER");
    });

    it("keeps the tab mappings across a new handshake", async () => {
      const { handler, memoryVault } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      const firstSession = await handler.handle(
        sanitize("alice@example.com"),
        sender,
      );

      expect(firstSession.type).toBe("VG_SANITIZE_RESULT");

      await handler.handle(hello(), sender);

      expect(await memoryVault.getActiveSessionCount()).toBe(1);

      const restored = await handler.handle(rehydrate("[TOKEN_1]"), sender);

      expect(restored).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "alice@example.com",
        },
      });
    });

    it("restores a session through a newly created handler", async () => {
      const storage = createFakeStorage();

      const firstSetup = createSetup(storage);
      const sender = createSender();

      await firstSetup.handler.handle(hello(), sender);

      const sanitized = await firstSetup.handler.handle(
        sanitize("alice@example.com"),
        sender,
      );

      expect(sanitized.type).toBe("VG_SANITIZE_RESULT");

      // Simulate a Service Worker restart:
      // a new vault and handler use the same chrome.storage.session adapter.
      const secondVault = new MemoryVault(storage, () => "new-worker-session");

      const secondEngine = createBackgroundEngine({
        memoryVault: secondVault,
      });

      const secondHandler = createBackgroundMessageHandler({
        extensionId: EXTENSION_ID,
        memoryVault: secondVault,
        backgroundEngine: secondEngine,
      });

      const restored = await secondHandler.handle(
        rehydrate("[TOKEN_1]"),
        sender,
      );

      expect(restored).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "alice@example.com",
        },
      });
    });
  });

  describe("Session enforcement", () => {
    it("rejects sanitize before handshake", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        sanitize("alice@example.com"),
        createSender(),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("SESSION_UNAVAILABLE");
    });

    it("rejects rehydration before handshake", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        rehydrate("[TOKEN_1]"),
        createSender(),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("SESSION_UNAVAILABLE");
    });

    it("isolates sessions between tabs", async () => {
      const { handler } = createSetup();

      await handler.handle(hello(), createSender(10));
      await handler.handle(hello(), createSender(20));

      const first = await handler.handle(
        sanitize("alice@example.com"),
        createSender(10),
      );

      const second = await handler.handle(
        sanitize("bob@example.com"),
        createSender(20),
      );

      expect(first.type).toBe("VG_SANITIZE_RESULT");
      expect(second.type).toBe("VG_SANITIZE_RESULT");

      if (
        first.type !== "VG_SANITIZE_RESULT" ||
        second.type !== "VG_SANITIZE_RESULT"
      ) {
        return;
      }

      expect(first.payload.sanitizedText).toBe("[TOKEN_1]");
      expect(second.payload.sanitizedText).toBe("[TOKEN_1]");

      const firstRestored = await handler.handle(
        rehydrate("[TOKEN_1]"),
        createSender(10),
      );

      const secondRestored = await handler.handle(
        rehydrate("[TOKEN_1]"),
        createSender(20),
      );

      expect(firstRestored).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "alice@example.com",
        },
      });

      expect(secondRestored).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "bob@example.com",
        },
      });
    });

    it("isolates concurrent sends across same-site and different-site tabs", async () => {
      const { handler } = createSetup();
      const chatgptSender = createSender(10);
      const secondChatgptSender = createSender(11);
      const claudeSender = createSender(20, CLAUDE_URL);

      await Promise.all([
        handler.handle(hello(), chatgptSender),
        handler.handle(hello(), secondChatgptSender),
        handler.handle(hello(CLAUDE_URL, "claude"), claudeSender),
      ]);

      const [chatgptResult, secondChatgptResult, claudeResult] =
        await Promise.all([
        handler.handle(sanitize("alice@example.com"), chatgptSender),
        handler.handle(sanitize("carol@example.com"), secondChatgptSender),
        handler.handle(sanitize("bob@example.com"), claudeSender),
      ]);

      expect(chatgptResult.type).toBe("VG_SANITIZE_RESULT");
      expect(secondChatgptResult.type).toBe("VG_SANITIZE_RESULT");
      expect(claudeResult.type).toBe("VG_SANITIZE_RESULT");

      if (
        chatgptResult.type !== "VG_SANITIZE_RESULT" ||
        secondChatgptResult.type !== "VG_SANITIZE_RESULT" ||
        claudeResult.type !== "VG_SANITIZE_RESULT"
      ) {
        return;
      }

      expect(chatgptResult.payload.sanitizedText).toBe("[TOKEN_1]");
      expect(secondChatgptResult.payload.sanitizedText).toBe("[TOKEN_1]");
      expect(claudeResult.payload.sanitizedText).toBe("[TOKEN_1]");

      const [chatgptRestored, secondChatgptRestored, claudeRestored] =
        await Promise.all([
        handler.handle(rehydrate("[TOKEN_1]"), chatgptSender),
        handler.handle(rehydrate("[TOKEN_1]"), secondChatgptSender),
        handler.handle(rehydrate("[TOKEN_1]"), claudeSender),
      ]);

      expect(chatgptRestored).toMatchObject({
        type: "VG_REHYDRATE_RESULT",
        payload: { text: "alice@example.com" },
      });
      expect(secondChatgptRestored).toMatchObject({
        type: "VG_REHYDRATE_RESULT",
        payload: { text: "carol@example.com" },
      });
      expect(claudeRestored).toMatchObject({
        type: "VG_REHYDRATE_RESULT",
        payload: { text: "bob@example.com" },
      });

      await handler.clearTabSession(10);

      expect(
        await handler.handle(rehydrate("[TOKEN_1]"), claudeSender),
      ).toMatchObject({
        type: "VG_REHYDRATE_RESULT",
        payload: { text: "bob@example.com" },
      });
    });

    it("replaces only the navigating tab session when its site changes", async () => {
      const { handler } = createSetup();
      const navigatingSender = createSender(10);
      const otherSender = createSender(20);

      await handler.handle(hello(), navigatingSender);
      await handler.handle(sanitize("alice@example.com"), navigatingSender);
      await handler.handle(hello(), otherSender);
      await handler.handle(sanitize("bob@example.com"), otherSender);

      const claudeSender = createSender(10, CLAUDE_URL);
      await handler.handle(hello(CLAUDE_URL, "claude"), claudeSender);

      expect(
        await handler.handle(rehydrate("[TOKEN_1]"), claudeSender),
      ).toMatchObject({
        type: "VG_REHYDRATE_RESULT",
        payload: { text: "[TOKEN_1]" },
      });
      expect(
        await handler.handle(rehydrate("[TOKEN_1]"), otherSender),
      ).toMatchObject({
        type: "VG_REHYDRATE_RESULT",
        payload: { text: "bob@example.com" },
      });
    });

    it("rejects a session when the tab changes to another supported site", async () => {
      const { handler } = createSetup();

      await handler.handle(hello(), createSender(10));

      const response = await handler.handle(
        sanitize("alice@example.com"),
        createSender(10, CLAUDE_URL),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("SESSION_UNAVAILABLE");
    });

    it("clears the vault session when clearTabSession is called", async () => {
      const { handler, memoryVault } = createSetup();

      await handler.handle(hello(), createSender(10));

      expect(await memoryVault.getActiveSessionCount()).toBe(1);

      await handler.clearTabSession(10);

      expect(await memoryVault.getActiveSessionCount()).toBe(0);

      const response = await handler.handle(
        sanitize("alice@example.com"),
        createSender(10),
      );

      expect(response.type).toBe("VG_ERROR");

      if (response.type !== "VG_ERROR") return;

      expect(response.payload.code).toBe("SESSION_UNAVAILABLE");
    });

    it("does not clear another tab session when one tab is removed", async () => {
      const { handler, memoryVault } = createSetup();

      await handler.handle(hello(), createSender(10));
      await handler.handle(hello(), createSender(20));

      await handler.clearTabSession(10);

      expect(await memoryVault.getActiveSessionCount()).toBe(1);

      const response = await handler.handle(
        sanitize("bob@example.com"),
        createSender(20),
      );

      expect(response.type).toBe("VG_SANITIZE_RESULT");
    });
  });

  describe("Sanitize and rehydrate", () => {
    it("sanitizes secrets and does not expose them in the response", async () => {
      const { handler } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      const response = await handler.handle(
        sanitize("Contact alice@example.com"),
        sender,
      );

      expect(response.type).toBe("VG_SANITIZE_RESULT");

      if (response.type !== "VG_SANITIZE_RESULT") return;

      expect(response.payload.sanitizedText).toBe("Contact [TOKEN_1]");
      expect(JSON.stringify(response)).not.toContain("alice@example.com");
    });

    it("rehydrates tokens using the same session", async () => {
      const { handler } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      await handler.handle(sanitize("Contact alice@example.com"), sender);

      const response = await handler.handle(
        rehydrate("Hello [TOKEN_1]"),
        sender,
      );

      expect(response).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "Hello alice@example.com",
        },
      });
    });

    it("preserves unknown tokens during rehydration", async () => {
      const { handler } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      const response = await handler.handle(
        rehydrate("Unknown [TOKEN_999]"),
        sender,
      );

      expect(response).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "Unknown [TOKEN_999]",
        },
      });
    });

    it("does not expose raw secrets in public detection metadata", async () => {
      const { handler } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      const response = await handler.handle(
        sanitize("alice@example.com"),
        sender,
      );

      expect(response.type).toBe("VG_SANITIZE_RESULT");

      if (response.type !== "VG_SANITIZE_RESULT") return;

      expect(JSON.stringify(response)).not.toContain("alice@example.com");

      expect(response.payload.detections[0]).toEqual({
        type: "EMAIL",
        start: 0,
        end: 17,
        token: "[TOKEN_1]",
      });
    });
  });

  describe("Error handling", () => {
    it("returns a generic error when the engine rejects", async () => {
      const { handler, memoryVault } = createSetup();

      const failingEngine = {
        sanitize: vi.fn(async () => {
          throw new Error("Sensitive internal error");
        }),

        rehydrate: vi.fn(async () => {
          throw new Error("Sensitive internal error");
        }),
      };

      const failingHandler = createBackgroundMessageHandler({
        extensionId: EXTENSION_ID,
        memoryVault,
        backgroundEngine: failingEngine,
      });

      const sender = createSender();

      await failingHandler.handle(hello(), sender);

      const response = await failingHandler.handle(
        sanitize("alice@example.com"),
        sender,
      );

      expect(response).toEqual({
        type: "VG_ERROR",
        payload: {
          code: "PROCESSING_FAILED",
          message: "Request could not be processed.",
        },
      });

      expect(JSON.stringify(response)).not.toContain(
        "Sensitive internal error",
      );
    });

    it("returns session unavailable when the vault session expires", async () => {
      const { handler, memoryVault } = createSetup();
      const sender = createSender();

      await handler.handle(hello(), sender);

      await memoryVault.clearTab(10);

      const response = await handler.handle(rehydrate("[TOKEN_1]"), sender);

      expect(response).toEqual({
        type: "VG_ERROR",
        payload: {
          code: "SESSION_UNAVAILABLE",
          message: "Session is unavailable.",
        },
      });
    });
  });

  describe("Status", () => {
    it("returns Layer 1 ready status to an authorized extension sender", async () => {
      const { handler } = createSetup();

      const response = await handler.handle(
        { type: "VG_GET_STATUS" },
        createSender(),
      );

      expect(response).toEqual({
        type: "VG_STATUS",
        payload: {
          ready: true,
          layer1: "ready",
          layer2: "not-initialized",
        },
      });
    });

    it("allows status requests without a tab context", async () => {
      const { handler } = createSetup();

      const response = await handler.handle({ type: "VG_GET_STATUS" }, {
        id: EXTENSION_ID,
      } as chrome.runtime.MessageSender);

      expect(response.type).toBe("VG_STATUS");
    });
  });
});
