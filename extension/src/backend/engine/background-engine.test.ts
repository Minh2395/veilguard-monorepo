// File: extension/src/backend/engine/background-engine.test.ts

import { describe, expect, it, vi } from "vitest";
import { createBackgroundEngine } from "./background-engine";
import type { MemoryVault } from "./memory-vault";
import type { PublicDetection } from "../../shared/types";

describe("Background Engine", () => {
  const createVaultMock = () => {
    const mappings = new Map<string, string>();

    const storeMapping = vi.fn(
      (_tabId: number, _sessionId: string, secret: string) => {
        const token = `[TOKEN_${mappings.size + 1}]`;
        mappings.set(token, secret);
        return token;
      },
    );

    const rehydrate = vi.fn(
      (_tabId: number, _sessionId: string, text: string) =>
        text.replace(
          /\[TOKEN_\d+\]/gi,
          (token) => mappings.get(token) ?? token,
        ),
    );

    return {
      vault: {
        storeMapping,
        rehydrate,
      } as Pick<MemoryVault, "storeMapping" | "rehydrate">,
      storeMapping,
      rehydrate,
    };
  };

  it("replaces detected secrets with session tokens", () => {
    const { vault, storeMapping } = createVaultMock();

    const scanner = vi.fn(() => ({
      originalText: "Contact alice@example.com now",
      sanitizedText: "unused",
      detections: [
        {
          type: "EMAIL" as const,
          value: "alice@example.com",
          start: 8,
          end: 25,
          token: "[TOKEN_1]",
        },
      ],
      durationMs: 1,
    }));

    const engine = createBackgroundEngine({
      memoryVault: vault,
      scanner,
    });

    const result = engine.sanitize(
      10,
      "session-a",
      "Contact alice@example.com now",
    );

    expect(result.type).toBe("VG_SANITIZE_RESULT");

    if (result.type !== "VG_SANITIZE_RESULT") {
      throw new Error("Unexpected response type");
    }

    expect(result.payload.sanitizedText).toBe("Contact [TOKEN_1] now");

    expect(result.payload.detections).toEqual([
      {
        type: "EMAIL",
        start: 8,
        end: 25,
        token: "[TOKEN_1]",
      },
    ]);

    expect(storeMapping).toHaveBeenCalledWith(
      10,
      "session-a",
      "alice@example.com",
    );

    expect(result.payload.sanitizedText).not.toContain("alice@example.com");
  });

  it("preserves text when scanner finds no secrets", () => {
    const { vault } = createVaultMock();

    const scanner = vi.fn(() => ({
      originalText: "Hello VeilGuard",
      sanitizedText: "Hello VeilGuard",
      detections: [],
      durationMs: 0,
    }));

    const engine = createBackgroundEngine({
      memoryVault: vault,
      scanner,
    });

    const result = engine.sanitize(10, "session-a", "Hello VeilGuard");

    expect(result).toEqual({
      type: "VG_SANITIZE_RESULT",
      payload: {
        sanitizedText: "Hello VeilGuard",
        detections: [],
        durationMs: 0,
      },
    });
  });

  it("applies replacements from right to left", () => {
    const { vault } = createVaultMock();

    const scanner = vi.fn(() => ({
      originalText: "alice@example.com and 192.168.1.10",
      sanitizedText: "unused",
      detections: [
        {
          type: "EMAIL" as const,
          value: "alice@example.com",
          start: 0,
          end: 17,
          token: "[TOKEN_1]",
        },
        {
          type: "IP_ADDRESS" as const,
          value: "192.168.1.10",
          start: 22,
          end: 34,
          token: "[TOKEN_2]",
        },
      ],
      durationMs: 2,
    }));

    const engine = createBackgroundEngine({
      memoryVault: vault,
      scanner,
    });

    const result = engine.sanitize(
      10,
      "session-a",
      "alice@example.com and 192.168.1.10",
    );

    expect(result.type).toBe("VG_SANITIZE_RESULT");

    if (result.type !== "VG_SANITIZE_RESULT") {
      throw new Error("Unexpected response type");
    }

    expect(result.payload.sanitizedText).toBe("[TOKEN_1] and [TOKEN_2]");
  });

  it("rehydrates tokens through the Memory Vault", () => {
    const { vault, rehydrate } = createVaultMock();

    const engine = createBackgroundEngine({
      memoryVault: vault,
    });

    const result = engine.rehydrate(10, "session-a", "Hello [TOKEN_1]");

    expect(result).toEqual({
      type: "VG_REHYDRATE_RESULT",
      payload: {
        text: "Hello [TOKEN_1]",
      },
    });

    expect(rehydrate).toHaveBeenCalledWith(10, "session-a", "Hello [TOKEN_1]");
  });

  it("passes the original prompt to the scanner", () => {
    const { vault } = createVaultMock();
    const scanner = vi.fn(() => ({
      originalText: "Test prompt",
      sanitizedText: "Test prompt",
      detections: [],
      durationMs: 0,
    }));

    const engine = createBackgroundEngine({
      memoryVault: vault,
      scanner,
    });

    engine.sanitize(10, "session-a", "Test prompt");

    expect(scanner).toHaveBeenCalledOnce();
    expect(scanner).toHaveBeenCalledWith("Test prompt");
  });

  it("fails closed when the Memory Vault session has expired", async () => {
    const { MemoryVault } = await import("./memory-vault");

    const memoryVault = new MemoryVault(() => "session-a");

    const sessionId = memoryVault.createSession(10);

    const engine = createBackgroundEngine({
      memoryVault,
    });

    memoryVault.storeMapping(10, sessionId, "alice@example.com");

    memoryVault.clearTab(10);

    expect(() => engine.rehydrate(10, sessionId, "Contact [TOKEN_1]")).toThrow(
      "Memory Vault session is missing or expired.",
    );
  });

  it("does not restore secrets from a previous session", async () => {
    const { MemoryVault } = await import("./memory-vault");

    let sessionCounter = 0;

    const memoryVault = new MemoryVault(() => `session-${++sessionCounter}`);

    const oldSession = memoryVault.createSession(10);

    memoryVault.storeMapping(10, oldSession, "alice@example.com");

    memoryVault.clearTab(10);

    const newSession = memoryVault.createSession(10);

    const engine = createBackgroundEngine({
      memoryVault,
    });

    expect(newSession).not.toBe(oldSession);

    expect(() => engine.rehydrate(10, oldSession, "[TOKEN_1]")).toThrow(
      "Memory Vault session is missing or expired.",
    );

    expect(engine.rehydrate(10, newSession, "[TOKEN_1]")).toEqual({
      type: "VG_REHYDRATE_RESULT",
      payload: {
        text: "[TOKEN_1]",
      },
    });
  });
});
