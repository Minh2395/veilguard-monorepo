// File: extension/src/backend/engine/memory-vault.test.ts

import { describe, expect, it } from "vitest";
import { MemoryVault } from "./memory-vault";

function createTestVault(): MemoryVault {
  let counter = 0;

  return new MemoryVault(() => {
    counter += 1;
    return `test-session-${counter}`;
  });
}

describe("Memory Vault", () => {
  it("creates a unique session for each tab", () => {
    const vault = createTestVault();

    const sessionA = vault.createSession(1);
    const sessionB = vault.createSession(2);

    expect(sessionA).not.toBe(sessionB);
    expect(vault.activeSessionCount).toBe(2);
  });

  it("creates a fresh session when a tab session is replaced", () => {
    const vault = createTestVault();

    const oldSession = vault.createSession(1);
    vault.storeMapping(1, oldSession, "john@example.com");

    const newSession = vault.createSession(1);

    expect(newSession).not.toBe(oldSession);
    expect(vault.activeSessionCount).toBe(1);

    expect(() => vault.rehydrate(1, oldSession, "[TOKEN_1]")).toThrow(
      "Memory Vault session is missing or expired.",
    );
  });

  it("stores a secret and returns a token", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    const token = vault.storeMapping(1, session, "john@example.com");

    expect(token).toBe("[TOKEN_1]");
    expect(vault.rehydrate(1, session, token)).toBe("john@example.com");
  });

  it("reuses a token for a repeated secret", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    const first = vault.storeMapping(1, session, "john@example.com");

    const second = vault.storeMapping(1, session, "john@example.com");

    expect(first).toBe(second);
  });

  it("generates unique tokens within a session", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    const first = vault.storeMapping(1, session, "secret-A");
    const second = vault.storeMapping(1, session, "secret-B");

    expect(first).toBe("[TOKEN_1]");
    expect(second).toBe("[TOKEN_2]");
  });

  it("isolates mappings between tabs", () => {
    const vault = createTestVault();

    const sessionA = vault.createSession(1);
    const sessionB = vault.createSession(2);

    vault.storeMapping(1, sessionA, "alice@example.com");
    vault.storeMapping(2, sessionB, "bob@example.com");

    expect(vault.rehydrate(1, sessionA, "[TOKEN_1]")).toBe("alice@example.com");

    expect(vault.rehydrate(2, sessionB, "[TOKEN_1]")).toBe("bob@example.com");
  });

  it("preserves unknown tokens", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    vault.storeMapping(1, session, "john@example.com");

    expect(vault.rehydrate(1, session, "[TOKEN_1] [TOKEN_99]")).toBe(
      "john@example.com [TOKEN_99]",
    );
  });

  it("rehydrates without cascading replacements", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    vault.storeMapping(1, session, "[TOKEN_2]");
    vault.storeMapping(1, session, "actual-secret");

    expect(vault.rehydrate(1, session, "[TOKEN_1]")).toBe("[TOKEN_2]");
  });

  it("clears a session when its tab closes", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    vault.storeMapping(1, session, "john@example.com");

    expect(vault.clearTab(1)).toBe(true);
    expect(vault.activeSessionCount).toBe(0);

    expect(() => vault.rehydrate(1, session, "[TOKEN_1]")).toThrow(
      "Memory Vault session is missing or expired.",
    );
  });

  it("does not let stale cleanup delete a newer session", () => {
    const vault = createTestVault();

    const oldSession = vault.createSession(1);
    const newSession = vault.createSession(1);

    expect(vault.clearSession(1, oldSession)).toBe(false);
    expect(vault.activeSessionCount).toBe(1);

    expect(vault.storeMapping(1, newSession, "current-secret")).toBe(
      "[TOKEN_1]",
    );
  });

  it("rejects empty secrets", () => {
    const vault = createTestVault();
    const session = vault.createSession(1);

    expect(() => vault.storeMapping(1, session, "")).toThrow(
      "Cannot store an empty secret.",
    );
  });

  it("rejects expired or invalid sessions", () => {
    const vault = createTestVault();

    expect(() => vault.storeMapping(1, "unknown-session", "secret")).toThrow(
      "Memory Vault session is missing or expired.",
    );
  });

  it("clears all sessions", () => {
    const vault = createTestVault();

    vault.createSession(1);
    vault.createSession(2);

    vault.clearAll();

    expect(vault.activeSessionCount).toBe(0);
  });
});
