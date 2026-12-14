// File: extension/src/backend/engine/memory-vault.ts

interface SessionRecord {
  sessionId: string;
  nextTokenIndex: number;
  tokenToSecret: Map<string, string>;
  secretToToken: Map<string, string>;
}

export class MemoryVault {
  private readonly sessions = new Map<number, SessionRecord>();

  constructor(
    private readonly generateSessionId: () => string = () =>
      crypto.randomUUID(),
  ) {}

  /**
   * Creates a fresh RAM-only session for a tab.
   * Replacing an existing session destroys its previous mappings.
   */
  createSession(tabId: number): string {
    this.validateTabId(tabId);

    const sessionId = this.generateSessionId();

    if (!sessionId) {
      throw new Error("Session ID generator returned an empty value.");
    }

    this.sessions.set(tabId, {
      sessionId,
      nextTokenIndex: 1,
      tokenToSecret: new Map<string, string>(),
      secretToToken: new Map<string, string>(),
    });

    return sessionId;
  }

  /**
   * Stores a secret in the session and returns a unique placeholder.
   * Repeated occurrences of the same secret reuse its existing token.
   */
  storeMapping(tabId: number, sessionId: string, secret: string): string {
    const session = this.getSession(tabId, sessionId);

    if (secret.length === 0) {
      throw new Error("Cannot store an empty secret.");
    }

    const existingToken = session.secretToToken.get(secret);

    if (existingToken) {
      return existingToken;
    }

    const token = `[TOKEN_${session.nextTokenIndex}]`;
    session.nextTokenIndex += 1;

    session.tokenToSecret.set(token, secret);
    session.secretToToken.set(secret, token);

    return token;
  }

  /**
   * Replaces known tokens using a single-pass operation.
   * Unknown tokens are preserved.
   */
  rehydrate(tabId: number, sessionId: string, text: string): string {
    const session = this.getSession(tabId, sessionId);

    return text.replace(/\[TOKEN_\d+\]/g, (token) => {
      return session.tokenToSecret.get(token) ?? token;
    });
  }

  /**
   * Clears a session only if its ID still matches the tab.
   * This prevents stale cleanup from deleting a newer session.
   */
  clearSession(tabId: number, sessionId: string): boolean {
    this.validateTabId(tabId);

    const session = this.sessions.get(tabId);

    if (!session || session.sessionId !== sessionId) {
      return false;
    }

    session.tokenToSecret.clear();
    session.secretToToken.clear();

    return this.sessions.delete(tabId);
  }

  /**
   * Clears the current session for a closed tab.
   */
  clearTab(tabId: number): boolean {
    this.validateTabId(tabId);

    const session = this.sessions.get(tabId);

    if (!session) {
      return false;
    }

    session.tokenToSecret.clear();
    session.secretToToken.clear();

    return this.sessions.delete(tabId);
  }

  /**
   * Emergency cleanup for all in-memory sessions.
   */
  clearAll(): void {
    for (const session of this.sessions.values()) {
      session.tokenToSecret.clear();
      session.secretToToken.clear();
    }

    this.sessions.clear();
  }

  /**
   * Returns the number of active sessions.
   * Does not expose secrets or tokens.
   */
  get activeSessionCount(): number {
    return this.sessions.size;
  }

  private getSession(tabId: number, sessionId: string): SessionRecord {
    this.validateTabId(tabId);

    const session = this.sessions.get(tabId);

    if (!session || session.sessionId !== sessionId) {
      throw new Error("Memory Vault session is missing or expired.");
    }

    return session;
  }

  private validateTabId(tabId: number): void {
    if (!Number.isSafeInteger(tabId) || tabId < 0) {
      throw new Error("Invalid tab ID.");
    }
  }
}
