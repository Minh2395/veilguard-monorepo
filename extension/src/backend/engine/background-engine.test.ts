import { describe, expect, it, vi } from "vitest";
import { createBackgroundEngine } from "./background-engine";
import { MemoryVault } from "./memory-vault";
import type { SessionStorageAdapter } from "./session-storage";
import type { scanAndSanitize, ScanResult } from "./regex-scanner";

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

function createVaultMock() {
  const mappings = new Map<string, string>();
  let nextToken = 1;

  const storeMapping = vi.fn(
    (_tabId: number, _sessionId: string, secret: string): string => {
      const existing = [...mappings.entries()].find(
        ([, value]) => value === secret,
      );

      if (existing) return existing[0];

      const token = `[TOKEN_${nextToken++}]`;
      mappings.set(token, secret);
      return token;
    },
  );

  const rehydrate = vi.fn(
    async (_tabId: number, _sessionId: string, text: string) =>
      text.replace(/\[TOKEN_\d+\]/g, (token) => mappings.get(token) ?? token),
  );

  const beginMappingTransaction = vi.fn(
    async (tabId: number, sessionId: string, secrets: readonly string[]) => {
      const inserted: string[] = [];

      const tokens = secrets.map((secret) => {
        const existing = [...mappings.entries()].find(
          ([, value]) => value === secret,
        );

        if (existing) return existing[0];

        const token = storeMapping(tabId, sessionId, secret);
        inserted.push(token);
        return token;
      });

      let completed = false;

      return {
        tokens,

        commit: vi.fn(async () => {
          completed = true;
        }),

        rollback: vi.fn(async () => {
          if (completed) return;

          for (const token of inserted) {
            mappings.delete(token);
          }

          completed = true;
        }),
      };
    },
  );

  return {
    vault: {
      beginMappingTransaction,
      rehydrate,
    } as unknown as Pick<MemoryVault, "beginMappingTransaction" | "rehydrate">,
    mappings,
    beginMappingTransaction,
    rehydrate,
  };
}

function createScanResult(
  input: string,
  detections: ScanResult["detections"],
): ScanResult {
  return {
    originalText: input,
    sanitizedText: "unused",
    detections,
    durationMs: 1,
  };
}

async function createIntegrationSetup() {
  let sessionCounter = 0;

  const vault = new MemoryVault(
    createFakeStorage(),
    () => `integration-session-${++sessionCounter}`,
  );

  const sessionId = await vault.createSession(10);

  const engine = createBackgroundEngine({
    memoryVault: vault,
  });

  return { vault, sessionId, engine };
}

describe("Background Engine", () => {
  it("replaces detected secrets with session tokens", async () => {
    const mock = createVaultMock();
    const input = "Contact alice@example.com now";

    const scanner = vi.fn(() =>
      createScanResult(input, [
        {
          type: "EMAIL",
          value: "alice@example.com",
          start: 8,
          end: 25,
          token: "[TOKEN_1]",
        },
      ]),
    );

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner,
    });

    const result = await engine.sanitize(10, "session-a", input);

    expect(result.type).toBe("VG_SANITIZE_RESULT");

    if (result.type !== "VG_SANITIZE_RESULT") return;

    expect(result.payload.sanitizedText).toBe("Contact [TOKEN_1] now");
    expect(result.payload.detections).toEqual([
      {
        type: "EMAIL",
        start: 8,
        end: 25,
        token: "[TOKEN_1]",
      },
    ]);

    expect(result.payload.sanitizedText).not.toContain("alice@example.com");
    expect(JSON.stringify(result)).not.toContain("alice@example.com");

    expect(mock.beginMappingTransaction).toHaveBeenCalledWith(10, "session-a", [
      "alice@example.com",
    ]);
  });

  it("preserves text when there are no detections", async () => {
    const mock = createVaultMock();
    const input = "Hello VeilGuard";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() => createScanResult(input, [])),
    });

    await expect(engine.sanitize(10, "session-a", input)).resolves.toEqual({
      type: "VG_SANITIZE_RESULT",
      payload: {
        sanitizedText: input,
        detections: [],
        durationMs: 1,
      },
    });

    expect(mock.beginMappingTransaction).not.toHaveBeenCalled();
  });

  it("replaces multiple detections in source order", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com and 192.168.1.10";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: "alice@example.com",
            start: 0,
            end: 17,
            token: "[TOKEN_1]",
          },
          {
            type: "IP_ADDRESS",
            value: "192.168.1.10",
            start: 22,
            end: 34,
            token: "[TOKEN_2]",
          },
        ]),
      ),
    });

    const result = await engine.sanitize(10, "session-a", input);

    expect(result.type).toBe("VG_SANITIZE_RESULT");

    if (result.type !== "VG_SANITIZE_RESULT") return;

    expect(result.payload.sanitizedText).toBe("[TOKEN_1] and [TOKEN_2]");
  });

  it("rejects scanner results for a different input", async () => {
    const mock = createVaultMock();

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() => createScanResult("different input", [])),
    });

    await expect(
      engine.sanitize(10, "session-a", "original input"),
    ).rejects.toThrow("Invalid scanner result.");

    expect(mock.beginMappingTransaction).not.toHaveBeenCalled();
  });

  it("rejects negative offsets", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: input,
            start: -1,
            end: input.length,
            token: "[TOKEN_1]",
          },
        ]),
      ),
    });

    await expect(engine.sanitize(10, "session-a", input)).rejects.toThrow(
      "Invalid scanner detection.",
    );

    expect(mock.beginMappingTransaction).not.toHaveBeenCalled();
  });

  it("rejects out-of-range offsets", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: input,
            start: 0,
            end: input.length + 1,
            token: "[TOKEN_1]",
          },
        ]),
      ),
    });

    await expect(engine.sanitize(10, "session-a", input)).rejects.toThrow(
      "Invalid scanner detection.",
    );
  });

  it("rejects mismatched detection values", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: "bob@example.com",
            start: 0,
            end: input.length,
            token: "[TOKEN_1]",
          },
        ]),
      ),
    });

    await expect(engine.sanitize(10, "session-a", input)).rejects.toThrow(
      "Invalid scanner detection.",
    );

    expect(mock.beginMappingTransaction).not.toHaveBeenCalled();
  });

  it("rejects overlapping detections", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: input,
            start: 0,
            end: input.length,
            token: "[TOKEN_1]",
          },
          {
            type: "API_KEY",
            value: "alice",
            start: 0,
            end: 5,
            token: "[TOKEN_2]",
          },
        ]),
      ),
    });

    await expect(engine.sanitize(10, "session-a", input)).rejects.toThrow(
      "Invalid scanner detection.",
    );

    expect(mock.beginMappingTransaction).not.toHaveBeenCalled();
  });

  it("rejects invalid entity types", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "UNKNOWN" as never,
            value: input,
            start: 0,
            end: input.length,
            token: "[TOKEN_1]",
          },
        ]),
      ),
    });

    await expect(engine.sanitize(10, "session-a", input)).rejects.toThrow(
      "Invalid scanner detection.",
    );

    expect(mock.beginMappingTransaction).not.toHaveBeenCalled();
  });

  it("rolls back mapping if transaction processing fails", async () => {
    const mock = createVaultMock();

    const rollback = vi.fn(async () => undefined);

    mock.beginMappingTransaction.mockResolvedValueOnce({
      tokens: ["[TOKEN_1]"],
      commit: vi.fn(async () => {
        throw new Error("Commit failure");
      }),
      rollback,
    });

    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: input,
            start: 0,
            end: input.length,
            token: "[TOKEN_1]",
          },
        ]),
      ),
    });

    await expect(engine.sanitize(10, "session-a", input)).rejects.toThrow(
      "Commit failure",
    );

    expect(rollback).toHaveBeenCalledOnce();
  });

  it("rehydrates through the vault", async () => {
    const mock = createVaultMock();

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
    });

    await expect(
      engine.rehydrate(10, "session-a", "Hello [TOKEN_1]"),
    ).resolves.toEqual({
      type: "VG_REHYDRATE_RESULT",
      payload: {
        text: "Hello [TOKEN_1]",
      },
    });

    expect(mock.rehydrate).toHaveBeenCalledWith(
      10,
      "session-a",
      "Hello [TOKEN_1]",
    );
  });

  it("does not expose raw secrets in public detections", async () => {
    const mock = createVaultMock();
    const input = "alice@example.com";

    const engine = createBackgroundEngine({
      memoryVault: mock.vault,
      scanner: vi.fn(() =>
        createScanResult(input, [
          {
            type: "EMAIL",
            value: input,
            start: 0,
            end: input.length,
            token: "[TOKEN_1]",
          },
        ]),
      ),
    });

    const result = await engine.sanitize(10, "session-a", input);

    expect(JSON.stringify(result)).not.toContain(input);
  });

  describe("Background Engine + Memory Vault Integration", () => {
    it("sanitizes and rehydrates using the real vault", async () => {
      const { engine, sessionId } = await createIntegrationSetup();
      const input = "Contact alice@example.com";

      const sanitized = await engine.sanitize(10, sessionId, input);

      expect(sanitized.type).toBe("VG_SANITIZE_RESULT");

      if (sanitized.type !== "VG_SANITIZE_RESULT") return;

      expect(sanitized.payload.sanitizedText).toBe("Contact [TOKEN_1]");

      expect(sanitized.payload.sanitizedText).not.toContain(
        "alice@example.com",
      );

      const restored = await engine.rehydrate(
        10,
        sessionId,
        sanitized.payload.sanitizedText,
      );

      expect(restored).toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: input,
        },
      });
    });

    it("reuses mappings for repeated secrets", async () => {
      const { engine, sessionId, vault } = await createIntegrationSetup();

      const input = "alice@example.com and alice@example.com";

      const result = await engine.sanitize(10, sessionId, input);

      expect(result.type).toBe("VG_SANITIZE_RESULT");

      if (result.type !== "VG_SANITIZE_RESULT") return;

      expect(result.payload.sanitizedText).toBe("[TOKEN_1] and [TOKEN_1]");

      await expect(
        vault.rehydrate(10, sessionId, result.payload.sanitizedText),
      ).resolves.toBe(input);
    });

    it.each(["\n", "\r\n"])(
      "preserves multiline secret replacements and rehydration (%s)",
      async (lineEnding) => {
        const { engine, sessionId } = await createIntegrationSetup();
        const input = [
          "Email alice@example.com.",
          "IP 192.168.1.10.",
          "",
          "Repeat alice@example.com.",
        ].join(lineEnding);
        const expected = [
          "Email [TOKEN_1].",
          "IP [TOKEN_2].",
          "",
          "Repeat [TOKEN_1].",
        ].join(lineEnding);

        const sanitized = await engine.sanitize(10, sessionId, input);

        expect(sanitized.type).toBe("VG_SANITIZE_RESULT");
        if (sanitized.type !== "VG_SANITIZE_RESULT") return;
        expect(sanitized.payload.sanitizedText).toBe(expected);

        const restored = await engine.rehydrate(
          10,
          sessionId,
          sanitized.payload.sanitizedText,
        );

        expect(restored).toEqual({
          type: "VG_REHYDRATE_RESULT",
          payload: { text: input },
        });
      },
    );

    it("does not rehydrate mappings from another tab", async () => {
      const { engine, sessionId, vault } = await createIntegrationSetup();

      const otherSession = await vault.createSession(20);

      await engine.sanitize(10, sessionId, "alice@example.com");

      await expect(
        engine.rehydrate(20, otherSession, "[TOKEN_1]"),
      ).resolves.toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "[TOKEN_1]",
        },
      });
    });

    it("rejects rehydration after session expiration", async () => {
      const { engine, sessionId, vault } = await createIntegrationSetup();

      await engine.sanitize(10, sessionId, "alice@example.com");

      await vault.clearTab(10);

      await expect(
        engine.rehydrate(10, sessionId, "[TOKEN_1]"),
      ).rejects.toThrow("Memory Vault session is missing or expired.");
    });

    it("does not restore previous session mappings", async () => {
      const { engine, sessionId, vault } = await createIntegrationSetup();

      await engine.sanitize(10, sessionId, "alice@example.com");

      const newSession = await vault.createSession(10);

      await expect(
        engine.rehydrate(10, sessionId, "[TOKEN_1]"),
      ).rejects.toThrow("Memory Vault session is missing or expired.");

      await expect(
        engine.rehydrate(10, newSession, "[TOKEN_1]"),
      ).resolves.toEqual({
        type: "VG_REHYDRATE_RESULT",
        payload: {
          text: "[TOKEN_1]",
        },
      });
    });

    it("keeps existing mappings when a transaction is rolled back", async () => {
      const { vault, sessionId } = await createIntegrationSetup();

      const existingToken = await vault.storeMapping(
        10,
        sessionId,
        "existing-secret",
      );

      const transaction = await vault.beginMappingTransaction(10, sessionId, [
        "existing-secret",
        "new-secret",
      ]);

      await transaction.rollback();

      await expect(vault.rehydrate(10, sessionId, existingToken)).resolves.toBe(
        "existing-secret",
      );

      // A rolled-back token was never committed and may be reused.
      await expect(vault.rehydrate(10, sessionId, "[TOKEN_2]")).resolves.toBe(
        "[TOKEN_2]",
      );

      const nextToken = await vault.storeMapping(
        10,
        sessionId,
        "another-secret",
      );

      expect(nextToken).toBe("[TOKEN_2]");
    });
  });

  describe("Background Engine Token Security", () => {
    it("rejects tokens already present in original prompt", async () => {
      const mock = createVaultMock();

      const engine = createBackgroundEngine({
        memoryVault: mock.vault,
        scanner: (() => ({
          originalText: "Literal [TOKEN_1] alice@example.com",
          sanitizedText: "Literal [TOKEN_1] [TOKEN_1]",
          durationMs: 0.1,
          detections: [
            {
              type: "EMAIL",
              value: "alice@example.com",
              start: 18,
              end: 35,
              token: "[TOKEN_1]",
            },
          ],
        })) as typeof scanAndSanitize,
      });

      await expect(
        engine.sanitize(
          1,
          "test-session",
          "Literal [TOKEN_1] alice@example.com",
        ),
      ).rejects.toThrow("Mapping token collision detected.");
    });

    it("rejects duplicate transaction tokens", async () => {
      const mock = createVaultMock();

      vi.spyOn(mock, "beginMappingTransaction").mockResolvedValue({
        tokens: ["[TOKEN_1]", "[TOKEN_1]"],
        commit: vi.fn(async () => undefined),
        rollback: vi.fn(async () => undefined),
      });

      const engine = createBackgroundEngine({
        memoryVault: mock.vault,
        scanner: (() => ({
          originalText: "alice@example.com bob@example.com",
          sanitizedText: "[TOKEN_1] [TOKEN_2]",
          durationMs: 0.1,
          detections: [
            {
              type: "EMAIL",
              value: "alice@example.com",
              start: 0,
              end: 17,
              token: "[TOKEN_1]",
            },
            {
              type: "EMAIL",
              value: "bob@example.com",
              start: 18,
              end: 33,
              token: "[TOKEN_2]",
            },
          ],
        })) as typeof scanAndSanitize,
      });

      await expect(
        engine.sanitize(1, "test-session", "alice@example.com bob@example.com"),
      ).rejects.toThrow("Duplicate mapping transaction token.");
    });
  });
});
