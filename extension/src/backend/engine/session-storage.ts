export interface SessionStorageAdapter {
  get(key: string): Promise<unknown>;
  getAll(): Promise<Record<string, unknown>>;
  set(key: string, value: unknown): Promise<void>;
  remove(key: string): Promise<void>;
}

export function createChromeSessionStorageAdapter(
  area: chrome.storage.StorageArea,
): SessionStorageAdapter {
  return {
    async get(key: string): Promise<unknown> {
      const result = await area.get(key);
      return result[key];
    },

    async getAll(): Promise<Record<string, unknown>> {
      return area.get(null);
    },

    async set(key: string, value: unknown): Promise<void> {
      await area.set({ [key]: value });
    },

    async remove(key: string): Promise<void> {
      await area.remove(key);
    },
  };
}
