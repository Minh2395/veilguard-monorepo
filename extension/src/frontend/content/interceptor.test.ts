import { beforeEach, describe, expect, it, vi } from "vitest";

import type { RuntimeResponse } from "../../shared/types";
import type { SiteAdapter } from "./site-adapters";
import {
  isValidSanitizeResponse,
  sanitizeAndReplay,
  type InterceptorState,
} from "./interceptor";
import { sendVeilGuardMessage } from "./runtime-client";

vi.mock("./runtime-client", () => ({
  sendVeilGuardMessage: vi.fn(),
}));

const mockedSend = vi.mocked(sendVeilGuardMessage);

function sanitizeResult(
  originalText: string,
  sanitizedText: string,
  detections: Extract<
    RuntimeResponse,
    { type: "VG_SANITIZE_RESULT" }
  >["payload"]["detections"] = [],
): RuntimeResponse {
  return {
    type: "VG_SANITIZE_RESULT",
    payload: {
      sanitizedText,
      detections,
      durationMs: 1,
    },
  };
}

function createEditor(text: string, connected = true): HTMLElement {
  const editor = {
    isConnected: connected,
    style: { color: "" },
  } as unknown as HTMLElement;

  return editor;
}

function createAdapter(
  options: {
    text?: string;
    writeSucceeds?: boolean;
    verifySucceeds?: boolean;
    syncSucceeds?: boolean;
    disconnectedAfterWrite?: boolean;
    buttonDisabled?: boolean;
    editor?: HTMLElement;
  } = {},
) {
  let text = options.text ?? "";
  const editor = options.editor ?? createEditor(text);
  const button = {
    disabled: options.buttonDisabled ?? false,
    click: vi.fn(),
  } as unknown as HTMLButtonElement;

  const adapter: SiteAdapter = {
    site: "chatgpt",
    editorSelector: '[contenteditable="true"]',
    sendButtonSelector: "button",
    getEditor: vi.fn(() => editor),
    getEditorFromForm: vi.fn(() => editor),
    getForm: vi.fn(() => null),
    getSendButton: vi.fn(() => button),
    readText: vi.fn(() => text),
    verifyText: vi.fn(
      (_editor, expected) =>
        options.verifySucceeds !== false && text === expected,
    ),
    writeText: vi.fn((_editor, nextText) => {
      if (options.writeSucceeds === false) return false;
      text = nextText;
      if (options.disconnectedAfterWrite) {
        Object.defineProperty(editor, "isConnected", { value: false });
      }
      return true;
    }),
    waitForEditorSync: vi.fn(
      async (_editor, expected) =>
        options.syncSucceeds !== false && text === expected,
    ),
  };

  return {
    adapter,
    editor,
    button,
    setText(nextText: string) {
      text = nextText;
    },
  };
}

function createState(adapter: SiteAdapter): InterceptorState {
  return {
    adapter,
    inFlight: new WeakSet<HTMLElement>(),
    replaying: false,
    disposed: false,
  };
}

describe("Outbound interceptor", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal("window", {
      setTimeout: (...args: Parameters<typeof setTimeout>) =>
        globalThis.setTimeout(...args),
      clearTimeout: (...args: Parameters<typeof clearTimeout>) =>
        globalThis.clearTimeout(...args),
    });
  });

  it("sanitizes an email and replays the sanitized text", async () => {
    const mock = createAdapter({
      text: "My email is veilguard.test@gmail.com.",
    });
    mockedSend.mockResolvedValueOnce(
      sanitizeResult(
        "My email is veilguard.test@gmail.com.",
        "My email is [TOKEN_1].",
        [
          {
            type: "EMAIL",
            start: 12,
            end: 36,
            token: "[TOKEN_1]",
          },
        ],
      ),
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.adapter.writeText).toHaveBeenCalledWith(
      mock.editor,
      "My email is [TOKEN_1].",
    );
    expect(mock.button.click).toHaveBeenCalledOnce();
  });

  it("accepts successful responses with multiple PII detections", () => {
    const original = "alice@example.com 192.168.1.10";
    const response = sanitizeResult(original, "[TOKEN_1] [TOKEN_2]", [
      { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      { type: "IP_ADDRESS", start: 18, end: 30, token: "[TOKEN_2]" },
    ]);

    expect(isValidSanitizeResponse(response, original)).toBe(true);
  });

  it("rejects invalid background responses", async () => {
    const mock = createAdapter({ text: "alice@example.com" });
    mockedSend.mockResolvedValueOnce({
      type: "VG_ERROR",
      payload: { code: "PROCESSING_FAILED", message: "failed" },
    });

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.adapter.writeText).not.toHaveBeenCalled();
    expect(mock.button.click).not.toHaveBeenCalled();
  });

  it("blocks submission when DOM update fails", async () => {
    const mock = createAdapter({
      text: "alice@example.com",
      writeSucceeds: false,
    });
    mockedSend.mockResolvedValueOnce(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.button.click).not.toHaveBeenCalled();
  });

  it("blocks submission on host editor state mismatch", async () => {
    const mock = createAdapter({
      text: "alice@example.com",
      verifySucceeds: false,
    });
    mockedSend.mockResolvedValueOnce(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.button.click).not.toHaveBeenCalled();
  });

  it("blocks submission on background timeout", async () => {
    vi.useFakeTimers();
    const mock = createAdapter({ text: "alice@example.com" });
    mockedSend.mockImplementationOnce(() => new Promise(() => undefined));

    const state = createState(mock.adapter);
    const operation = sanitizeAndReplay(state, mock.editor);
    await vi.advanceTimersByTimeAsync(15_000);
    await operation;

    expect(mock.button.click).not.toHaveBeenCalled();
    vi.useRealTimers();
  });

  it("blocks submission if editor disconnects during processing", async () => {
    const mock = createAdapter({
      text: "alice@example.com",
      disconnectedAfterWrite: true,
    });
    mockedSend.mockResolvedValueOnce(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.button.click).not.toHaveBeenCalled();
  });

  it("blocks submission if the user modifies the prompt during processing", async () => {
    let resolveResponse!: (response: RuntimeResponse) => void;
    const mock = createAdapter({ text: "alice@example.com" });
    mockedSend.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveResponse = resolve;
        }),
    );

    const operation = sanitizeAndReplay(createState(mock.adapter), mock.editor);
    mock.setText("user changed the prompt");
    resolveResponse(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );
    await operation;

    expect(mock.button.click).not.toHaveBeenCalled();
  });

  it("prevents duplicate send events while sanitization is in flight", async () => {
    let resolveResponse!: (response: RuntimeResponse) => void;
    const mock = createAdapter({ text: "alice@example.com" });
    mockedSend.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveResponse = resolve;
        }),
    );
    const state = createState(mock.adapter);

    const first = sanitizeAndReplay(state, mock.editor);
    const duplicate = sanitizeAndReplay(state, mock.editor);
    resolveResponse(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    await Promise.all([first, duplicate]);

    expect(mockedSend).toHaveBeenCalledOnce();
    expect(mock.button.click).toHaveBeenCalledOnce();
  });

  it("blocks submission when the send button is disabled", async () => {
    const mock = createAdapter({
      text: "alice@example.com",
      buttonDisabled: true,
    });
    mockedSend.mockResolvedValueOnce(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.button.click).not.toHaveBeenCalled();
  });

  it("rejects token collisions", () => {
    const response = sanitizeResult(
      "Literal [TOKEN_1] alice@example.com",
      "Literal [TOKEN_1] [TOKEN_1]",
      [
        {
          type: "EMAIL",
          start: 18,
          end: 35,
          token: "[TOKEN_1]",
        },
      ],
    );

    expect(
      isValidSanitizeResponse(response, "Literal [TOKEN_1] alice@example.com"),
    ).toBe(false);
  });

  it("fails closed for synchronization failure", async () => {
    const mock = createAdapter({
      text: "alice@example.com",
      syncSucceeds: false,
    });
    mockedSend.mockResolvedValueOnce(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.button.click).not.toHaveBeenCalled();
  });
});
