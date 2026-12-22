import type {
  RuntimeRequest,
  RuntimeResponse,
  SupportedSite,
} from "../../shared/types";

import type { MemoryVault } from "./memory-vault";
import type { createBackgroundEngine } from "./background-engine";

type BackgroundEngine = ReturnType<typeof createBackgroundEngine>;

interface HandlerDependencies {
  extensionId: string;
  memoryVault: Pick<
    MemoryVault,
    "createSession" | "getSessionInfo" | "clearTab"
  >;
  backgroundEngine: Pick<BackgroundEngine, "sanitize" | "rehydrate">;
}

type MessageSender = chrome.runtime.MessageSender;

const MAX_PROMPT_LENGTH = 100_000;
const MAX_URL_LENGTH = 2_048;

const ERROR_MESSAGES = {
  INVALID_REQUEST: "Invalid runtime request.",
  UNKNOWN_MESSAGE: "Unknown runtime message.",
  UNAUTHORIZED_SENDER: "Sender is not authorized.",
  SESSION_UNAVAILABLE: "Session is unavailable.",
  PROCESSING_FAILED: "Request could not be processed.",
} as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getSupportedSite(value: string): SupportedSite | null {
  try {
    const url = new URL(value);

    if (url.protocol !== "https:") return null;

    const hostname = url.hostname.toLowerCase();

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

function createError(code: keyof typeof ERROR_MESSAGES): RuntimeResponse {
  return {
    type: "VG_ERROR",
    payload: {
      code,
      message: ERROR_MESSAGES[code],
    },
  };
}

function isRuntimeRequest(value: unknown): value is RuntimeRequest {
  if (!isRecord(value) || typeof value.type !== "string") {
    return false;
  }

  switch (value.type) {
    case "VG_HELLO":
      return (
        isRecord(value.payload) &&
        (value.payload.site === "chatgpt" || value.payload.site === "claude") &&
        typeof value.payload.url === "string" &&
        value.payload.url.length > 0 &&
        value.payload.url.length <= MAX_URL_LENGTH
      );

    case "VG_GET_STATUS":
      return true;

    case "VG_SANITIZE_PROMPT":
    case "VG_REHYDRATE_TEXT":
      return (
        isRecord(value.payload) &&
        typeof value.payload.text === "string" &&
        value.payload.text.length <= MAX_PROMPT_LENGTH
      );

    default:
      return false;
  }
}

function isAuthorizedExtensionSender(
  sender: MessageSender,
  extensionId: string,
): boolean {
  return sender.id === extensionId;
}

function getAuthorizedTab(
  sender: MessageSender,
): { tabId: number; site: SupportedSite } | null {
  if (sender.frameId !== 0) return null;

  const tabId = sender.tab?.id;

  if (typeof tabId !== "number" || !Number.isSafeInteger(tabId) || tabId < 0) {
    return null;
  }

  if (typeof sender.url !== "string") return null;

  const site = getSupportedSite(sender.url);

  if (!site) return null;

  return { tabId, site };
}

export function createBackgroundMessageHandler(
  dependencies: HandlerDependencies,
) {
  const { extensionId, memoryVault, backgroundEngine } = dependencies;

  async function clearTabSession(tabId: number): Promise<void> {
    await memoryVault.clearTab(tabId);
  }

  async function handle(
    rawMessage: unknown,
    sender: MessageSender,
  ): Promise<RuntimeResponse> {
    if (!isAuthorizedExtensionSender(sender, extensionId)) {
      return createError("UNAUTHORIZED_SENDER");
    }

    if (!isRuntimeRequest(rawMessage)) {
      return createError("INVALID_REQUEST");
    }

    if (rawMessage.type === "VG_GET_STATUS") {
      return {
        type: "VG_STATUS",
        payload: {
          ready: true,
          layer1: "ready",
          layer2: "not-initialized",
        },
      };
    }

    const authorizedTab = getAuthorizedTab(sender);

    if (!authorizedTab) {
      return createError("UNAUTHORIZED_SENDER");
    }

    const { tabId, site } = authorizedTab;

    if (rawMessage.type === "VG_HELLO") {
      const declaredSite = rawMessage.payload.site;
      const declaredUrl = rawMessage.payload.url;
      const declaredSiteFromUrl = getSupportedSite(declaredUrl);

      if (typeof sender.url !== "string") {
        return createError("UNAUTHORIZED_SENDER");
      }

      let senderOrigin: string;
      let declaredOrigin: string;

      try {
        senderOrigin = new URL(sender.url).origin;
        declaredOrigin = new URL(declaredUrl).origin;
      } catch {
        return createError("INVALID_REQUEST");
      }

      if (
        declaredSite !== site ||
        declaredSiteFromUrl !== site ||
        senderOrigin !== declaredOrigin
      ) {
        return createError("UNAUTHORIZED_SENDER");
      }

      try {
        // Keep this tab's mappings across reloads so tokens already in the
        // chat can still be restored. A different site gets a new session.
        const existing = await memoryVault.getSessionInfo(tabId);

        if (existing?.context !== site) {
          await memoryVault.createSession(tabId, site);
        }

        return {
          type: "VG_HELLO_ACK",
          payload: {
            ok: true,
            site,
            service: "veilguard-background",
          },
        };
      } catch {
        try {
          await clearTabSession(tabId);
        } catch {
          // Fail closed. Do not expose internal storage errors.
        }

        return createError("PROCESSING_FAILED");
      }
    }

    try {
      // Resolve session from persistent session storage rather than
      // relying on an in-memory Service Worker Map.
      const session = await memoryVault.getSessionInfo(tabId);

      if (!session || session.context !== site) {
        return createError("SESSION_UNAVAILABLE");
      }

      switch (rawMessage.type) {
        case "VG_SANITIZE_PROMPT":
          return await backgroundEngine.sanitize(
            tabId,
            session.sessionId,
            rawMessage.payload.text,
          );

        case "VG_REHYDRATE_TEXT":
          return await backgroundEngine.rehydrate(
            tabId,
            session.sessionId,
            rawMessage.payload.text,
          );

        default:
          return createError("UNKNOWN_MESSAGE");
      }
    } catch {
      return createError("PROCESSING_FAILED");
    }
  }

  return {
    handle,
    clearTabSession,
  };
}
