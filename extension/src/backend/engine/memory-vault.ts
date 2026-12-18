import type { SessionStorageAdapter } from "./session-storage";

interface StoredMapping {
  token: string;
  secret: string;
}

interface StoredSession {
  version: 1;
  tabId: number;
  sessionId: string;
  context: string | null;
  nextTokenIndex: number;
  mappings: StoredMapping[];
}

export interface MappingTransaction {
  readonly tokens: readonly string[];
  commit(): Promise<void>;
  rollback(): Promise<void>;
}

export interface MemoryVaultSessionInfo {
  sessionId: string;
  context: string | null;
}

const STORAGE_PREFIX = "veilguard:v1:tab:";
const TOKEN_PATTERN = /^\[TOKEN_[1-9]\d*\]$/;
const MAX_SESSION_ID_LENGTH = 256;
const MAX_CONTEXT_LENGTH = 128;
const DEFAULT_MAX_MAPPINGS_PER_SESSION = 5_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getTokenIndex(token: string): number {
  const match = /^\[TOKEN_([1-9]\d*)\]$/.exec(token);

  if (!match) {
    throw new Error("Invalid stored mapping token.");
  }

  const index = Number(match[1]);

  if (!Number.isSafeInteger(index)) {
    throw new Error("Invalid stored mapping token.");
  }

  return index;
}

export class MemoryVault {
  private readonly locks = new Map<number, Promise<void>>();

  constructor(
    private readonly storage: SessionStorageAdapter,
    private readonly generateSessionId: () => string = () =>
      crypto.randomUUID(),
    private readonly maxMappingsPerSession = DEFAULT_MAX_MAPPINGS_PER_SESSION,
  ) {
    if (
      !Number.isSafeInteger(maxMappingsPerSession) ||
      maxMappingsPerSession < 1
    ) {
      throw new Error("Invalid maximum mappings per session.");
    }
  }

  async createSession(
    tabId: number,
    context: string | null = null,
  ): Promise<string> {
    this.validateTabId(tabId);
    this.validateContext(context);

    const release = await this.acquireTabLock(tabId);

    try {
      const sessionId = this.generateSessionId();

      if (
        typeof sessionId !== "string" ||
        sessionId.trim().length === 0 ||
        sessionId.length > MAX_SESSION_ID_LENGTH
      ) {
        throw new Error("Session ID generator returned an invalid value.");
      }

      const allRecords = await this.storage.getAll();

      for (const [key, value] of Object.entries(allRecords)) {
        if (!key.startsWith(STORAGE_PREFIX)) continue;

        const existing = this.validateStoredSession(value);

        if (existing.sessionId === sessionId) {
          throw new Error("Duplicate session ID.");
        }
      }

      const record: StoredSession = {
        version: 1,
        tabId,
        sessionId,
        context,
        nextTokenIndex: 1,
        mappings: [],
      };

      await this.storage.set(this.getStorageKey(tabId), record);

      return sessionId;
    } finally {
      release();
    }
  }

  async getSessionInfo(tabId: number): Promise<MemoryVaultSessionInfo | null> {
    this.validateTabId(tabId);

    const release = await this.acquireTabLock(tabId);

    try {
      const record = await this.readSession(tabId);

      if (!record) return null;

      return {
        sessionId: record.sessionId,
        context: record.context,
      };
    } finally {
      release();
    }
  }

  async storeMapping(
    tabId: number,
    sessionId: string,
    secret: string,
  ): Promise<string> {
    this.validateSecret(secret);

    const transaction = await this.beginMappingTransaction(tabId, sessionId, [
      secret,
    ]);

    try {
      await transaction.commit();
      return transaction.tokens[0]!;
    } catch (error) {
      await transaction.rollback();
      throw error;
    }
  }

  async beginMappingTransaction(
    tabId: number,
    sessionId: string,
    secrets: readonly string[],
  ): Promise<MappingTransaction> {
    this.validateTabId(tabId);
    this.validateSessionId(sessionId);

    for (const secret of secrets) {
      this.validateSecret(secret);
    }

    const release = await this.acquireTabLock(tabId);

    try {
      const stored = await this.readSession(tabId);

      if (!stored || stored.sessionId !== sessionId) {
        throw new Error("Memory Vault session is missing or expired.");
      }

      const staged: StoredSession = {
        ...stored,
        mappings: stored.mappings.map((mapping) => ({ ...mapping })),
      };

      const secretToToken = new Map<string, string>();

      for (const mapping of staged.mappings) {
        secretToToken.set(mapping.secret, mapping.token);
      }

      const uniqueNewSecrets = new Set(
        secrets.filter((secret) => !secretToToken.has(secret)),
      );

      this.assertCapacity(staged, uniqueNewSecrets.size);

      const tokens: string[] = [];

      for (const secret of secrets) {
        const existing = secretToToken.get(secret);

        if (existing) {
          tokens.push(existing);
          continue;
        }

        const token = `[TOKEN_${staged.nextTokenIndex}]`;

        staged.nextTokenIndex += 1;
        staged.mappings.push({ token, secret });
        secretToToken.set(secret, token);
        tokens.push(token);
      }

      let completed = false;

      const finish = (): void => {
        if (completed) return;
        completed = true;
        release();
      };

      return {
        tokens: Object.freeze([...tokens]),

        commit: async (): Promise<void> => {
          if (completed) return;

          try {
            // Recheck session identity before persisting staged mappings.
            const current = await this.readSession(tabId);

            if (!current || current.sessionId !== sessionId) {
              throw new Error("Memory Vault session is missing or expired.");
            }

            await this.storage.set(this.getStorageKey(tabId), staged);
            finish();
          } catch (error) {
            finish();
            throw error;
          }
        },

        rollback: async (): Promise<void> => {
          finish();
        },
      };
    } catch (error) {
      release();
      throw error;
    }
  }

  async rehydrate(
    tabId: number,
    sessionId: string,
    text: string,
  ): Promise<string> {
    this.validateTabId(tabId);
    this.validateSessionId(sessionId);

    const release = await this.acquireTabLock(tabId);

    try {
      const stored = await this.readSession(tabId);

      if (!stored || stored.sessionId !== sessionId) {
        throw new Error("Memory Vault session is missing or expired.");
      }

      const tokenToSecret = new Map<string, string>();

      for (const mapping of stored.mappings) {
        tokenToSecret.set(mapping.token, mapping.secret);
      }

      return text.replace(/\[TOKEN_\d+\]/g, (token) => {
        return tokenToSecret.get(token) ?? token;
      });
    } finally {
      release();
    }
  }

  async clearSession(tabId: number, sessionId: string): Promise<boolean> {
    this.validateTabId(tabId);
    this.validateSessionId(sessionId);

    const release = await this.acquireTabLock(tabId);

    try {
      const stored = await this.readSession(tabId);

      if (!stored || stored.sessionId !== sessionId) {
        return false;
      }

      await this.storage.remove(this.getStorageKey(tabId));
      return true;
    } finally {
      release();
    }
  }

  async clearTab(tabId: number): Promise<boolean> {
    this.validateTabId(tabId);

    const release = await this.acquireTabLock(tabId);

    try {
      const stored = await this.readSession(tabId);

      if (!stored) return false;

      await this.storage.remove(this.getStorageKey(tabId));
      return true;
    } finally {
      release();
    }
  }

  async clearAll(): Promise<void> {
    const allRecords = await this.storage.getAll();

    const tabIds = Object.keys(allRecords)
      .filter((key) => key.startsWith(STORAGE_PREFIX))
      .map((key) => Number(key.slice(STORAGE_PREFIX.length)))
      .filter((tabId) => Number.isSafeInteger(tabId) && tabId >= 0);

    for (const tabId of tabIds) {
      await this.clearTab(tabId);
    }
  }

  async getActiveSessionCount(): Promise<number> {
    const allRecords = await this.storage.getAll();

    return Object.keys(allRecords).filter((key) =>
      key.startsWith(STORAGE_PREFIX),
    ).length;
  }

  private async readSession(tabId: number): Promise<StoredSession | null> {
    const value = await this.storage.get(this.getStorageKey(tabId));

    if (value === undefined) return null;

    const record = this.validateStoredSession(value);

    if (record.tabId !== tabId) {
      throw new Error("Memory Vault storage record is invalid.");
    }

    return record;
  }

  private validateStoredSession(value: unknown): StoredSession {
    if (
      !isRecord(value) ||
      value.version !== 1 ||
      !Number.isSafeInteger(value.tabId) ||
      (value.tabId as number) < 0 ||
      typeof value.sessionId !== "string" ||
      value.sessionId.length === 0 ||
      value.sessionId.length > MAX_SESSION_ID_LENGTH ||
      !(
        value.context === null ||
        (typeof value.context === "string" &&
          value.context.length <= MAX_CONTEXT_LENGTH)
      ) ||
      !Number.isSafeInteger(value.nextTokenIndex) ||
      (value.nextTokenIndex as number) < 1 ||
      !Array.isArray(value.mappings)
    ) {
      throw new Error("Memory Vault storage record is invalid.");
    }

    const mappings: StoredMapping[] = [];
    const seenTokens = new Set<string>();
    const seenSecrets = new Set<string>();
    let maximumTokenIndex = 0;

    for (const entry of value.mappings) {
      if (
        !isRecord(entry) ||
        typeof entry.token !== "string" ||
        !TOKEN_PATTERN.test(entry.token) ||
        typeof entry.secret !== "string" ||
        entry.secret.length === 0 ||
        seenTokens.has(entry.token) ||
        seenSecrets.has(entry.secret)
      ) {
        throw new Error("Memory Vault storage record is invalid.");
      }

      const tokenIndex = getTokenIndex(entry.token);

      maximumTokenIndex = Math.max(maximumTokenIndex, tokenIndex);
      seenTokens.add(entry.token);
      seenSecrets.add(entry.secret);

      mappings.push({
        token: entry.token,
        secret: entry.secret,
      });
    }

    if (
      mappings.length > this.maxMappingsPerSession ||
      (value.nextTokenIndex as number) <= maximumTokenIndex
    ) {
      throw new Error("Memory Vault storage record is invalid.");
    }

    return {
      version: 1,
      tabId: value.tabId as number,
      sessionId: value.sessionId,
      context: value.context as string | null,
      nextTokenIndex: value.nextTokenIndex as number,
      mappings,
    };
  }

  private assertCapacity(session: StoredSession, additional: number): void {
    if (session.mappings.length + additional > this.maxMappingsPerSession) {
      throw new Error("Memory Vault session mapping capacity exceeded.");
    }
  }

  private getStorageKey(tabId: number): string {
    return `${STORAGE_PREFIX}${tabId}`;
  }

  private async acquireTabLock(tabId: number): Promise<() => void> {
    const previous = this.locks.get(tabId) ?? Promise.resolve();

    let releaseCurrent!: () => void;

    const current = new Promise<void>((resolve) => {
      releaseCurrent = resolve;
    });

    this.locks.set(tabId, current);

    await previous;

    let released = false;

    return () => {
      if (released) return;
      released = true;

      releaseCurrent();

      if (this.locks.get(tabId) === current) {
        this.locks.delete(tabId);
      }
    };
  }

  private validateTabId(tabId: number): void {
    if (!Number.isSafeInteger(tabId) || tabId < 0) {
      throw new Error("Invalid tab ID.");
    }
  }

  private validateSessionId(sessionId: string): void {
    if (
      typeof sessionId !== "string" ||
      sessionId.length === 0 ||
      sessionId.length > MAX_SESSION_ID_LENGTH
    ) {
      throw new Error("Memory Vault session is missing or expired.");
    }
  }

  private validateSecret(secret: string): void {
    if (typeof secret !== "string" || secret.length === 0) {
      throw new Error("Cannot store an empty secret.");
    }
  }

  private validateContext(context: string | null): void {
    if (
      context !== null &&
      (typeof context !== "string" ||
        context.length === 0 ||
        context.length > MAX_CONTEXT_LENGTH)
    ) {
      throw new Error("Invalid session context.");
    }
  }
}
