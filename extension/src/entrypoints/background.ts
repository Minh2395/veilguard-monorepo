// File: extension/src/entrypoints/background.ts

import { MemoryVault } from "../backend/engine/memory-vault";
import { createChromeSessionStorageAdapter } from "../backend/engine/session-storage";
import { createBackgroundEngine } from "../backend/engine/background-engine";
import { createBackgroundMessageHandler } from "../backend/engine/background-message-handler";
import type { RuntimeResponse } from "../shared/types";

const PROCESSING_ERROR: RuntimeResponse = {
  type: "VG_ERROR",
  payload: {
    code: "PROCESSING_FAILED",
    message: "Request could not be processed.",
  },
};

/**
 * Serializes asynchronous operations belonging to the same tab.
 *
 * Different tabs can still execute concurrently.
 * A failed operation does not block subsequent operations.
 */
const tabQueues = new Map<number, Promise<void>>();

function enqueueTabOperation<T>(
  tabId: number,
  operation: () => Promise<T>,
): Promise<T> {
  const previous = tabQueues.get(tabId) ?? Promise.resolve();

  const result = previous.then(operation, operation);

  const settled = result.then(
    () => undefined,
    () => undefined,
  );

  tabQueues.set(tabId, settled);

  void settled.then(() => {
    if (tabQueues.get(tabId) === settled) {
      tabQueues.delete(tabId);
    }
  });

  return result;
}

function hasValidTabId(tabId: unknown): tabId is number {
  return typeof tabId === "number" && Number.isSafeInteger(tabId) && tabId >= 0;
}

export default defineBackground(() => {
  console.info("[VeilGuard] Background service worker initialized.");

  const sessionStorage = chrome.storage.session;

  const storageReady = sessionStorage.setAccessLevel({
    accessLevel: "TRUSTED_CONTEXTS",
  });

  const memoryVault = new MemoryVault(
    createChromeSessionStorageAdapter(sessionStorage),
  );

  const backgroundEngine = createBackgroundEngine({
    memoryVault,
  });

  const messageHandler = createBackgroundMessageHandler({
    extensionId: chrome.runtime.id,
    memoryVault,
    backgroundEngine,
  });

  chrome.runtime.onInstalled.addListener(() => {
    console.info("[VeilGuard] Extension installed.");
  });

  /**
   * Tab closure cleanup.
   *
   * Queued after any previously received operation for this tab.
   */
  chrome.tabs.onRemoved.addListener((tabId) => {
    void enqueueTabOperation(tabId, async () => {
      await storageReady;
      await messageHandler.clearTabSession(tabId);
    }).catch(() => {
      console.error("[VeilGuard] Tab session cleanup failed.");
    });
  });

  /**
   * Navigation cleanup.
   *
   * The cleanup is serialized with the new document's VG_HELLO.
   * Therefore, an earlier navigation cleanup cannot delete a
   * session created by a later handshake.
   */
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (typeof changeInfo.url !== "string") return;

    void enqueueTabOperation(tabId, async () => {
      await storageReady;
      await messageHandler.clearTabSession(tabId);
    }).catch(() => {
      console.error("[VeilGuard] Navigation session cleanup failed.");
    });
  });

  chrome.runtime.onMessage.addListener(
    (
      rawMessage: unknown,
      sender: chrome.runtime.MessageSender,
      sendResponse: (response: RuntimeResponse) => void,
    ): boolean => {
      const tabId = sender.tab?.id;

      const operation = async (): Promise<RuntimeResponse> => {
        await storageReady;
        return messageHandler.handle(rawMessage, sender);
      };

      const request = hasValidTabId(tabId)
        ? enqueueTabOperation(tabId, operation)
        : operation();

      void request.then(sendResponse).catch(() => {
        sendResponse(PROCESSING_ERROR);
      });

      // Keep the message channel open until async processing completes.
      return true;
    },
  );
});
