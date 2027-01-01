import { beforeEach, describe, expect, it, vi } from "vitest";

import { connectVeilGuard, sendVeilGuardMessage } from "./runtime-client";

import type {
  RuntimeRequest,
  RuntimeResponse,
  SupportedSite,
} from "../../shared/types";

const mockSendMessage = vi.fn();

vi.stubGlobal("chrome", {
  runtime: {
    sendMessage: mockSendMessage,
  },
});

function createHelloAck(site: SupportedSite): RuntimeResponse {
  return {
    type: "VG_HELLO_ACK",
    payload: {
      ok: true,
      site,
      service: "veilguard-background",
    },
  };
}

function createError(
  code:
    | "INVALID_REQUEST"
    | "UNKNOWN_MESSAGE"
    | "UNAUTHORIZED_SENDER"
    | "SESSION_UNAVAILABLE"
    | "PROCESSING_FAILED",
): RuntimeResponse {
  return {
    type: "VG_ERROR",
    payload: {
      code,
      message: code,
    },
  };
}

function mockCurrentUrl(url: string): void {
  vi.stubGlobal("location", {
    href: url,
    hostname: new URL(url).hostname,
  });
}

describe("VeilGuard Runtime Client", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockCurrentUrl("https://chatgpt.com/");
  });

  it("completes handshake successfully", async () => {
    mockSendMessage.mockResolvedValueOnce(createHelloAck("chatgpt"));

    const connected = await connectVeilGuard();

    expect(connected).toBe(true);
    expect(mockSendMessage).toHaveBeenCalledTimes(1);

    const request = mockSendMessage.mock.calls[0]![0] as RuntimeRequest;

    expect(request.type).toBe("VG_HELLO");

    if (request.type === "VG_HELLO") {
      expect(request.payload.site).toBe("chatgpt");
    }
  });

  it("sends sanitize requests without reconnecting when session is valid", async () => {
    const successResponse: RuntimeResponse = {
      type: "VG_SANITIZE_RESULT",
      payload: {
        sanitizedText: "Hello [TOKEN_1]",
        detections: [],
        durationMs: 0.1,
      },
    };

    mockSendMessage.mockResolvedValueOnce(successResponse);

    const request: RuntimeRequest = {
      type: "VG_SANITIZE_PROMPT",
      payload: {
        text: "Hello john@example.com",
      },
    };

    const response = await sendVeilGuardMessage(request);

    expect(response).toEqual(successResponse);
    expect(mockSendMessage).toHaveBeenCalledTimes(1);

    const sentRequest = mockSendMessage.mock.calls[0]![0] as RuntimeRequest;

    expect(sentRequest.type).toBe("VG_SANITIZE_PROMPT");
  });

  it("reconnects and retries once when session expires", async () => {
    const successResponse: RuntimeResponse = {
      type: "VG_SANITIZE_RESULT",
      payload: {
        sanitizedText: "Hello [TOKEN_1]",
        detections: [],
        durationMs: 0.1,
      },
    };

    mockSendMessage
      .mockResolvedValueOnce(createError("SESSION_UNAVAILABLE"))
      .mockResolvedValueOnce(createHelloAck("chatgpt"))
      .mockResolvedValueOnce(successResponse);

    const request: RuntimeRequest = {
      type: "VG_SANITIZE_PROMPT",
      payload: {
        text: "Hello john@example.com",
      },
    };

    const response = await sendVeilGuardMessage(request);

    expect(response).toEqual(successResponse);
    expect(mockSendMessage).toHaveBeenCalledTimes(3);

    const handshake = mockSendMessage.mock.calls[1]![0] as RuntimeRequest;

    expect(handshake.type).toBe("VG_HELLO");
  });

  it("reconnects before retrying rehydration when the observer starts early", async () => {
    const restored: RuntimeResponse = {
      type: "VG_REHYDRATE_RESULT",
      payload: {
        text: "alice@example.com",
      },
    };

    mockSendMessage
      .mockResolvedValueOnce(createError("SESSION_UNAVAILABLE"))
      .mockResolvedValueOnce(createHelloAck("chatgpt"))
      .mockResolvedValueOnce(restored);

    const response = await sendVeilGuardMessage({
      type: "VG_REHYDRATE_TEXT",
      payload: { text: "[TOKEN_1]" },
    });

    expect(response).toEqual(restored);
    expect(mockSendMessage).toHaveBeenCalledTimes(3);
    expect(mockSendMessage.mock.calls[0]![0]).toMatchObject({
      type: "VG_REHYDRATE_TEXT",
      payload: { text: "[TOKEN_1]" },
    });
    expect(mockSendMessage.mock.calls[1]![0]).toMatchObject({
      type: "VG_HELLO",
    });
    expect(mockSendMessage.mock.calls[2]![0]).toMatchObject({
      type: "VG_REHYDRATE_TEXT",
      payload: { text: "[TOKEN_1]" },
    });
  });

  it("does not retry when reconnect handshake fails", async () => {
    mockSendMessage
      .mockResolvedValueOnce(createError("SESSION_UNAVAILABLE"))
      .mockResolvedValueOnce(createError("UNAUTHORIZED_SENDER"));

    const request: RuntimeRequest = {
      type: "VG_SANITIZE_PROMPT",
      payload: {
        text: "Test prompt",
      },
    };

    const response = await sendVeilGuardMessage(request);

    expect(response.type).toBe("VG_ERROR");

    if (response.type === "VG_ERROR") {
      expect(response.payload.code).toBe("SESSION_UNAVAILABLE");
    }

    expect(mockSendMessage).toHaveBeenCalledTimes(2);
  });

  it("does not retry more than once", async () => {
    mockSendMessage
      .mockResolvedValueOnce(createError("SESSION_UNAVAILABLE"))
      .mockResolvedValueOnce(createHelloAck("chatgpt"))
      .mockResolvedValueOnce(createError("SESSION_UNAVAILABLE"));

    const request: RuntimeRequest = {
      type: "VG_SANITIZE_PROMPT",
      payload: {
        text: "Test prompt",
      },
    };

    const response = await sendVeilGuardMessage(request);

    expect(response.type).toBe("VG_ERROR");

    if (response.type === "VG_ERROR") {
      expect(response.payload.code).toBe("SESSION_UNAVAILABLE");
    }

    expect(mockSendMessage).toHaveBeenCalledTimes(3);
  });

  it("fails handshake on unsupported sites", async () => {
    mockCurrentUrl("https://example.com/");

    const connected = await connectVeilGuard();

    expect(connected).toBe(false);
    expect(mockSendMessage).not.toHaveBeenCalled();
  });
});
