import { beforeEach, describe, expect, it } from "vitest";
import { MemoryVault } from "./memory-vault";
import type { SessionStorageAdapter } from "./session-storage";

class FakeSessionStorage implements SessionStorageAdapter {
  private readonly records = new Map<string, unknown>();

  failNextSet = false;

  async get(key: string): Promise<unknown> {
    return this.records.get(key);
  }

  async getAll(): Promise<Record<string, unknown>> {
    return Object.fromEntries(this.records);
  }

  async set(key: string, value: unknown): Promise<void> {
    if (this.failNextSet) {
      this.failNextSet = false;
      throw new Error("Simulated storage failure.");
    }

    this.records.set(key, structuredClone(value));
  }

  async remove(key: string): Promise<void> {
    this.records.delete(key);
  }

  seed(key: string, value: unknown): void {
    this.records.set(key, structuredClone(value));
  }
}

function createTestStorage(): FakeSessionStorage {
  return new FakeSessionStorage();
}

function createTestVault(
  storage: FakeSessionStorage,
  maxMappings = 5_000,
): MemoryVault {
  let counter = 0;

  return new MemoryVault(
    storage,
    () => `test-session-${++counter}`,
    maxMappings,
  );
}

describe("Memory Vault", () => {
  let storage: FakeSessionStorage;
  let vault: MemoryVault;

  beforeEach(() => {
    storage = createTestStorage();
    vault = createTestVault(storage);
  });

  it("creates unique sessions for different tabs", async () => {
    const sessionA = await vault.createSession(1);
    const sessionB = await vault.createSession(2);

    expect(sessionA).not.toBe(sessionB);
    expect(await vault.getActiveSessionCount()).toBe(2);
  });

  it("rejects duplicate session IDs", async () => {
    const duplicateVault = new MemoryVault(storage, () => "duplicate-session");

    await duplicateVault.createSession(1);

    await expect(duplicateVault.createSession(2)).rejects.toThrow(
      "Duplicate session ID.",
    );

    expect(await duplicateVault.getActiveSessionCount()).toBe(1);
  });

  it("rejects invalid session IDs", async () => {
    const invalidVault = new MemoryVault(storage, () => " ");

    await expect(invalidVault.createSession(1)).rejects.toThrow(
      "Session ID generator returned an invalid value.",
    );
  });

  it("replaces old sessions and destroys old mappings", async () => {
    const oldSession = await vault.createSession(1);

    await vault.storeMapping(1, oldSession, "alice@example.com");

    const newSession = await vault.createSession(1);

    expect(newSession).not.toBe(oldSession);
    expect(await vault.getActiveSessionCount()).toBe(1);

    await expect(vault.rehydrate(1, oldSession, "[TOKEN_1]")).rejects.toThrow(
      "Memory Vault session is missing or expired.",
    );
  });

  it("stores and rehydrates a secret", async () => {
    const session = await vault.createSession(1);

    const token = await vault.storeMapping(1, session, "alice@example.com");

    expect(token).toBe("[TOKEN_1]");

    await expect(vault.rehydrate(1, session, token)).resolves.toBe(
      "alice@example.com",
    );
  });

  it("reuses tokens for duplicate secrets", async () => {
    const session = await vault.createSession(1);

    const first = await vault.storeMapping(1, session, "same-secret");
    const second = await vault.storeMapping(1, session, "same-secret");

    expect(first).toBe(second);
  });

  it("generates unique tokens for different secrets", async () => {
    const session = await vault.createSession(1);

    expect(await vault.storeMapping(1, session, "secret-A")).toBe("[TOKEN_1]");

    expect(await vault.storeMapping(1, session, "secret-B")).toBe("[TOKEN_2]");
  });

  it("isolates mappings between tabs", async () => {
    const sessionA = await vault.createSession(1);
    const sessionB = await vault.createSession(2);

    await vault.storeMapping(1, sessionA, "alice@example.com");
    await vault.storeMapping(2, sessionB, "bob@example.com");

    await expect(vault.rehydrate(1, sessionA, "[TOKEN_1]")).resolves.toBe(
      "alice@example.com",
    );

    await expect(vault.rehydrate(2, sessionB, "[TOKEN_1]")).resolves.toBe(
      "bob@example.com",
    );
  });

  it("preserves unknown tokens", async () => {
    const session = await vault.createSession(1);

    await vault.storeMapping(1, session, "known-secret");

    await expect(
      vault.rehydrate(1, session, "[TOKEN_1] [TOKEN_99]"),
    ).resolves.toBe("known-secret [TOKEN_99]");
  });

  it("rehydrates in a single pass without cascading", async () => {
    const session = await vault.createSession(1);

    await vault.storeMapping(1, session, "[TOKEN_2]");
    await vault.storeMapping(1, session, "actual-secret");

    await expect(vault.rehydrate(1, session, "[TOKEN_1]")).resolves.toBe(
      "[TOKEN_2]",
    );
  });

  it("rejects empty secrets", async () => {
    const session = await vault.createSession(1);

    await expect(vault.storeMapping(1, session, "")).rejects.toThrow(
      "Cannot store an empty secret.",
    );
  });

  it("enforces the per-session mapping limit", async () => {
    const limitedVault = createTestVault(storage, 2);
    const session = await limitedVault.createSession(1);

    await limitedVault.storeMapping(1, session, "secret-A");
    await limitedVault.storeMapping(1, session, "secret-B");

    await expect(
      limitedVault.storeMapping(1, session, "secret-C"),
    ).rejects.toThrow("Memory Vault session mapping capacity exceeded.");

    await expect(
      limitedVault.rehydrate(1, session, "[TOKEN_1] [TOKEN_2]"),
    ).resolves.toBe("secret-A secret-B");
  });

  it("does not count duplicate secrets against capacity", async () => {
    const limitedVault = createTestVault(storage, 1);
    const session = await limitedVault.createSession(1);

    const first = await limitedVault.storeMapping(1, session, "same-secret");

    const second = await limitedVault.storeMapping(1, session, "same-secret");

    expect(first).toBe(second);
  });

  it("rolls back staged mappings", async () => {
    const session = await vault.createSession(1);

    const transaction = await vault.beginMappingTransaction(1, session, [
      "secret-A",
      "secret-B",
    ]);

    expect(transaction.tokens).toEqual(["[TOKEN_1]", "[TOKEN_2]"]);

    await transaction.rollback();

    await expect(
      vault.rehydrate(1, session, "[TOKEN_1] [TOKEN_2]"),
    ).resolves.toBe("[TOKEN_1] [TOKEN_2]");
  });

  it("preserves pre-existing mappings when rolling back", async () => {
    const session = await vault.createSession(1);

    const existing = await vault.storeMapping(1, session, "secret-A");

    const transaction = await vault.beginMappingTransaction(1, session, [
      "secret-A",
      "secret-B",
    ]);

    await transaction.rollback();

    expect(transaction.tokens[0]).toBe(existing);

    await expect(vault.rehydrate(1, session, existing)).resolves.toBe(
      "secret-A",
    );

    await expect(vault.rehydrate(1, session, "[TOKEN_2]")).resolves.toBe(
      "[TOKEN_2]",
    );
  });

  it("commits mappings permanently", async () => {
    const session = await vault.createSession(1);

    const transaction = await vault.beginMappingTransaction(1, session, [
      "secret-A",
    ]);

    await transaction.commit();
    await transaction.rollback();

    await expect(
      vault.rehydrate(1, session, transaction.tokens[0]!),
    ).resolves.toBe("secret-A");
  });

  it("rejects a transaction exceeding capacity without partial writes", async () => {
    const limitedVault = createTestVault(storage, 1);
    const session = await limitedVault.createSession(1);

    await expect(
      limitedVault.beginMappingTransaction(1, session, [
        "secret-A",
        "secret-B",
      ]),
    ).rejects.toThrow("Memory Vault session mapping capacity exceeded.");

    await expect(limitedVault.rehydrate(1, session, "[TOKEN_1]")).resolves.toBe(
      "[TOKEN_1]",
    );
  });

  it("clears sessions when tabs close", async () => {
    const session = await vault.createSession(1);

    await vault.storeMapping(1, session, "secret");

    expect(await vault.clearTab(1)).toBe(true);
    expect(await vault.getActiveSessionCount()).toBe(0);

    await expect(vault.rehydrate(1, session, "[TOKEN_1]")).rejects.toThrow(
      "Memory Vault session is missing or expired.",
    );
  });

  it("does not allow stale cleanup to delete newer sessions", async () => {
    const oldSession = await vault.createSession(1);
    const newSession = await vault.createSession(1);

    expect(await vault.clearSession(1, oldSession)).toBe(false);

    expect(await vault.storeMapping(1, newSession, "current-secret")).toBe(
      "[TOKEN_1]",
    );
  });

  it("rejects invalid tab IDs", async () => {
    for (const tabId of [-1, 1.5, Number.NaN, Infinity]) {
      await expect(vault.createSession(tabId)).rejects.toThrow(
        "Invalid tab ID.",
      );
    }
  });

  it("clears all sessions", async () => {
    await vault.createSession(1);
    await vault.createSession(2);

    await vault.clearAll();

    expect(await vault.getActiveSessionCount()).toBe(0);
  });

  it("restores mappings after creating a new Vault instance", async () => {
    const session = await vault.createSession(1);

    await vault.storeMapping(1, session, "persistent-secret");

    // Simulate Service Worker restart: new JS instance, same session storage.
    const restartedVault = createTestVault(storage);

    await expect(
      restartedVault.rehydrate(1, session, "[TOKEN_1]"),
    ).resolves.toBe("persistent-secret");

    await expect(restartedVault.getSessionInfo(1)).resolves.toEqual({
      sessionId: session,
      context: null,
    });
  });

  it("does not expose staged mappings before commit", async () => {
    const session = await vault.createSession(1);

    const transaction = await vault.beginMappingTransaction(1, session, [
      "uncommitted-secret",
    ]);

    // The transaction holds the tab lock, so verify persisted storage
    // directly rather than calling rehydrate while the lock is held.
    const record = await storage.get("veilguard:v1:tab:1");

    expect(record).toMatchObject({
      sessionId: session,
      mappings: [],
    });

    await transaction.rollback();
  });

  it("serializes concurrent transactions for the same tab", async () => {
    const session = await vault.createSession(1);

    const first = await vault.beginMappingTransaction(1, session, ["secret-A"]);

    let secondResolved = false;

    const secondPromise = vault
      .beginMappingTransaction(1, session, ["secret-B"])
      .then((transaction) => {
        secondResolved = true;
        return transaction;
      });

    await Promise.resolve();

    expect(secondResolved).toBe(false);

    await first.commit();

    const second = await secondPromise;

    expect(second.tokens).toEqual(["[TOKEN_2]"]);

    await second.commit();

    await expect(
      vault.rehydrate(1, session, "[TOKEN_1] [TOKEN_2]"),
    ).resolves.toBe("secret-A secret-B");
  });

  it("does not persist mappings when storage commit fails", async () => {
    const session = await vault.createSession(1);

    const transaction = await vault.beginMappingTransaction(1, session, [
      "secret-A",
    ]);

    storage.failNextSet = true;

    await expect(transaction.commit()).rejects.toThrow(
      "Simulated storage failure.",
    );

    await expect(vault.rehydrate(1, session, "[TOKEN_1]")).resolves.toBe(
      "[TOKEN_1]",
    );
  });

  it("rejects corrupted storage records", async () => {
    storage.seed("veilguard:v1:tab:1", {
      version: 1,
      tabId: 1,
      sessionId: "corrupted-session",
      context: null,
      nextTokenIndex: 1,
      mappings: [
        {
          token: "[TOKEN_1]",
          secret: "secret-A",
        },
        {
          token: "[TOKEN_1]",
          secret: "secret-B",
        },
      ],
    });

    await expect(vault.getSessionInfo(1)).rejects.toThrow(
      "Memory Vault storage record is invalid.",
    );
  });

  it("rejects a session context that exceeds its limit", async () => {
    await expect(vault.createSession(1, "x".repeat(129))).rejects.toThrow(
      "Invalid session context.",
    );
  });

  it("does not release a transaction lock more than once", async () => {
    const session = await vault.createSession(1);

    const transaction = await vault.beginMappingTransaction(1, session, [
      "secret-A",
    ]);

    await transaction.rollback();
    await transaction.rollback();

    const next = await vault.beginMappingTransaction(1, session, ["secret-B"]);

    expect(next.tokens).toEqual(["[TOKEN_1]"]);

    await next.commit();

    await expect(vault.rehydrate(1, session, "[TOKEN_1]")).resolves.toBe(
      "secret-B",
    );
  });
});
