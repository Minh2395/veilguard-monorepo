import type {
  RuntimeRequest,
  RuntimeResponse,
  SupportedSite,
} from "../../shared/types";

const MAX_RECONNECT_ATTEMPTS = 1;

function getCurrentSite(): SupportedSite | null {
  const hostname = location.hostname;

  if (hostname === "chatgpt.com" || hostname.endsWith(".chatgpt.com")) {
    return "chatgpt";
  }

  if (hostname === "claude.ai" || hostname.endsWith(".claude.ai")) {
    return "claude";
  }

  return null;
}

export async function connectVeilGuard(): Promise<boolean> {
  const site = getCurrentSite();

  if (!site) {
    return false;
  }

  const request: RuntimeRequest = {
    type: "VG_HELLO",
    payload: {
      site,
      url: location.origin,
    },
  };

  try {
    const response = await chrome.runtime.sendMessage<
      RuntimeRequest,
      RuntimeResponse
    >(request);

    return (
      response?.type === "VG_HELLO_ACK" &&
      response.payload.ok === true &&
      response.payload.site === site
    );
  } catch {
    return false;
  }
}

export async function sendVeilGuardMessage(
  request: Extract<
    RuntimeRequest,
    {
      type: "VG_SANITIZE_PROMPT" | "VG_REHYDRATE_TEXT";
    }
  >,
): Promise<RuntimeResponse> {
  for (let attempt = 0; attempt <= MAX_RECONNECT_ATTEMPTS; attempt += 1) {
    try {
      const response = await chrome.runtime.sendMessage<
        RuntimeRequest,
        RuntimeResponse
      >(request);

      if (
        response?.type !== "VG_ERROR" ||
        response.payload.code !== "SESSION_UNAVAILABLE"
      ) {
        return response;
      }

      if (attempt === MAX_RECONNECT_ATTEMPTS) {
        return response;
      }

      const connected = await connectVeilGuard();

      if (!connected) {
        return response;
      }
    } catch {
      return {
        type: "VG_ERROR",
        payload: {
          code: "PROCESSING_FAILED",
          message: "VeilGuard runtime communication failed.",
        },
      };
    }
  }

  return {
    type: "VG_ERROR",
    payload: {
      code: "PROCESSING_FAILED",
      message: "VeilGuard reconnect attempts exhausted.",
    },
  };
}
