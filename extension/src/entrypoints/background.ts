// File: extension/src/entrypoints/background.ts

import { MemoryVault } from "../backend/engine/memory-vault";

import { scanAndSanitize } from "../backend/engine/regex-scanner";

import type {
  PublicDetection,
  RuntimeRequest,
  RuntimeResponse,
  SupportedSite,
} from "../shared/types";

const memoryVault = new MemoryVault();
const tabSessions = new Map<number, string>();

function getSupportedSite(url: string): SupportedSite | null {
  try {
    const hostname = new URL(url).hostname;

    if (hostname === "chatgpt.com" || hostname.endsWith(".chatgpt.com")) {
      return "chatgpt";
    }

    if (hostname === "claude.ai" || hostname.endsWith(".claude.ai")) {
      return "claude";
    }

    return null;
  } catch {
    return null;
  }
}

function getAuthorizedTabId(
  sender: chrome.runtime.MessageSender,
): number | null {
  // Only allow top-level content scripts.
  if (sender.frameId !== 0) {
    return null;
  }

  const tabId = sender.tab?.id;

  if (
    typeof tabId !== "number" ||
    !Number.isSafeInteger(tabId) ||
    tabId < 0 ||
    typeof sender.url !== "string"
  ) {
    return null;
  }

  return getSupportedSite(sender.url) ? tabId : null;
}

function ensureSession(tabId: number): string {
  const existingSession = tabSessions.get(tabId);

  if (existingSession) {
    return existingSession;
  }

  const sessionId = memoryVault.createSession(tabId);
  tabSessions.set(tabId, sessionId);

  return sessionId;
}

function getExistingSession(tabId: number): string | null {
  return tabSessions.get(tabId) ?? null;
}

function clearTabSession(tabId: number): void {
  const sessionId = tabSessions.get(tabId);

  if (sessionId) {
    memoryVault.clearSession(tabId, sessionId);
    tabSessions.delete(tabId);
    return;
  }

  memoryVault.clearTab(tabId);
}

/**
 * Uses scanner offsets but lets MemoryVault assign session-safe tokens.
 * Replacements are applied from right to left to preserve offsets.
 */
function sanitizePrompt(
  tabId: number,
  sessionId: string,
  text: string,
): RuntimeResponse {
  const scanResult = scanAndSanitize(text);

  const detections: PublicDetection[] = scanResult.detections.map(
    (detection) => ({
      type: detection.type,
      start: detection.start,
      end: detection.end,
      token: memoryVault.storeMapping(tabId, sessionId, detection.value),
    }),
  );

  let sanitizedText = text;

  for (const detection of [...detections].reverse()) {
    sanitizedText =
      sanitizedText.slice(0, detection.start) +
      detection.token +
      sanitizedText.slice(detection.end);
  }

  return {
    type: "VG_SANITIZE_RESULT",
    payload: {
      sanitizedText,
      detections,
      durationMs: scanResult.durationMs,
    },
  };
}

function isRuntimeRequest(value: unknown): value is RuntimeRequest {
  if (typeof value !== "object" || value === null) {
    return false;
  }

  const message = value as Record<string, unknown>;

  if (message.type === "VG_GET_STATUS") {
    return true;
  }

  if (
    message.type !== "VG_HELLO" &&
    message.type !== "VG_SANITIZE_PROMPT" &&
    message.type !== "VG_REHYDRATE_TEXT"
  ) {
    return false;
  }

  if (typeof message.payload !== "object" || message.payload === null) {
    return false;
  }

  const payload = message.payload as Record<string, unknown>;

  if (message.type === "VG_HELLO") {
    return (
      (payload.site === "chatgpt" || payload.site === "claude") &&
      typeof payload.url === "string"
    );
  }

  return typeof payload.text === "string" && payload.text.length <= 100_000;
}

function errorResponse(
  code: Extract<RuntimeResponse, { type: "VG_ERROR" }>["payload"]["code"],
  message: string,
): RuntimeResponse {
  return {
    type: "VG_ERROR",
    payload: {
      code,
      message,
    },
  };
}

export default defineBackground(() => {
  console.info("[VeilGuard] Background service worker initialized.");

  chrome.runtime.onInstalled.addListener(() => {
    console.info("[VeilGuard] Extension installed.");
  });

  chrome.tabs.onRemoved.addListener((tabId) => {
    clearTabSession(tabId);
  });

  chrome.tabs.onUpdated.addListener((_tabId, changeInfo) => {
    if (typeof changeInfo.url === "string") {
      clearTabSession(_tabId);
    }
  });

  chrome.runtime.onMessage.addListener(
    (
      rawMessage: unknown,
      sender,
      sendResponse: (response: RuntimeResponse) => void,
    ): false => {
      if (!isRuntimeRequest(rawMessage)) {
        sendResponse(
          errorResponse(
            "INVALID_REQUEST",
            "Invalid VeilGuard runtime message.",
          ),
        );

        return false;
      }

      if (rawMessage.type === "VG_GET_STATUS") {
        sendResponse({
          type: "VG_STATUS",
          payload: {
            ready: true,
            layer1: "ready",
            layer2: "not-initialized",
          },
        });

        return false;
      }

      const tabId = getAuthorizedTabId(sender);

      if (tabId === null) {
        sendResponse(
          errorResponse(
            "UNAUTHORIZED_SENDER",
            "This operation is only available to supported AI chat tabs.",
          ),
        );

        return false;
      }

      const senderSite = getSupportedSite(sender.url ?? "");

      if (!senderSite) {
        sendResponse(
          errorResponse("UNAUTHORIZED_SENDER", "Unsupported sender origin."),
        );

        return false;
      }

      try {
        switch (rawMessage.type) {
          case "VG_HELLO": {
            const declaredSite = rawMessage.payload.site;

            let declaredOrigin: string;

            try {
              declaredOrigin = new URL(rawMessage.payload.url).origin;
            } catch {
              sendResponse(
                errorResponse("INVALID_REQUEST", "Invalid handshake URL."),
              );

              return false;
            }

            const senderOrigin = new URL(sender.url ?? "").origin;

            if (
              declaredSite !== senderSite ||
              declaredOrigin !== senderOrigin
            ) {
              sendResponse(
                errorResponse(
                  "UNAUTHORIZED_SENDER",
                  "Handshake origin does not match the sender.",
                ),
              );

              return false;
            }

            ensureSession(tabId);

            sendResponse({
              type: "VG_HELLO_ACK",
              payload: {
                ok: true,
                site: senderSite,
                service: "veilguard-background",
              },
            });

            return false;
          }

          case "VG_SANITIZE_PROMPT": {
            const sessionId = getExistingSession(tabId);

            if (!sessionId) {
              sendResponse(
                errorResponse(
                  "SESSION_UNAVAILABLE",
                  "VeilGuard session is unavailable. Reconnect before sanitizing.",
                ),
              );

              return false;
            }

            sendResponse(
              sanitizePrompt(tabId, sessionId, rawMessage.payload.text),
            );

            return false;
          }

          case "VG_REHYDRATE_TEXT": {
            const sessionId = getExistingSession(tabId);

            if (!sessionId) {
              sendResponse(
                errorResponse(
                  "SESSION_UNAVAILABLE",
                  "VeilGuard session expired. Previous secrets cannot be restored.",
                ),
              );

              return false;
            }

            const text = memoryVault.rehydrate(
              tabId,
              sessionId,
              rawMessage.payload.text,
            );

            sendResponse({
              type: "VG_REHYDRATE_RESULT",
              payload: { text },
            });

            return false;
          }

          default: {
            sendResponse(
              errorResponse(
                "UNKNOWN_MESSAGE",
                "Unsupported VeilGuard runtime message.",
              ),
            );

            return false;
          }
        }
      } catch {
        sendResponse(
          errorResponse(
            "PROCESSING_FAILED",
            "VeilGuard could not process this request.",
          ),
        );

        return false;
      }
    },
  );
});
