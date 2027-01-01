import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { RuntimeResponse } from "../../shared/types";
import { getSiteAdapter } from "./site-adapters";
import type { SiteAdapter } from "./site-adapters";
import {
  initializeOutboundInterceptor,
  isValidSanitizeResponse,
  sanitizeAndReplay,
  type InterceptorState,
} from "./interceptor";
import {
  initializeRehydrator,
  USER_MESSAGE_SELECTORS,
} from "./rehydrator";
import { sendVeilGuardMessage } from "./runtime-client";

vi.mock("./runtime-client", () => ({
  sendVeilGuardMessage: vi.fn(),
}));

vi.mock("./site-adapters", () => ({
  getSiteAdapter: vi.fn(),
}));

const mockedSend = vi.mocked(sendVeilGuardMessage);

type TestNode = TestTextNode | TestElement;

class TestTextNode {
  readonly nodeType = 3;
  parentNode: TestElement | null = null;

  constructor(public textContent: string) {}

  get data(): string {
    return this.textContent;
  }
}

class TestShadowRoot {
  textContent = "";
}

class TestElement {
  readonly nodeType = 1;
  readonly childNodes: TestNode[] = [];
  parentNode: TestElement | null = null;
  shadowRoot: TestShadowRoot | null = null;

  constructor(readonly tagName: string) {}

  get children(): TestElement[] {
    return this.childNodes.filter(
      (node): node is TestElement => node instanceof TestElement,
    );
  }

  get textContent(): string {
    return this.childNodes.map((node) => node.textContent).join("");
  }

  set textContent(value: string) {
    this.childNodes.splice(0, this.childNodes.length);
    if (value) this.appendChild(new TestTextNode(value));
  }

  appendChild<T extends TestNode>(node: T): T {
    node.parentNode = this;
    this.childNodes.push(node);
    return node;
  }

  insertBefore<T extends TestNode>(node: T, reference: TestNode): T {
    const index = this.childNodes.indexOf(reference);
    if (index < 0) throw new Error("Reference node missing.");
    node.parentNode = this;
    this.childNodes.splice(index, 0, node);
    return node;
  }

  removeChild<T extends TestNode>(node: T): T {
    const index = this.childNodes.indexOf(node);
    if (index < 0) throw new Error("Child node missing.");
    this.childNodes.splice(index, 1);
    node.parentNode = null;
    return node;
  }

  replaceChild<T extends TestNode>(next: TestNode, previous: T): T {
    const index = this.childNodes.indexOf(previous);
    if (index < 0) throw new Error("Child node missing.");
    next.parentNode = this;
    previous.parentNode = null;
    this.childNodes[index] = next;
    return previous;
  }

  contains(node: TestNode): boolean {
    let parent = node.parentNode;

    while (parent) {
      if (parent === this) return true;
      parent = parent.parentNode;
    }

    return false;
  }

  matches(selector: string): boolean {
    return selector
      .split(",")
      .some((part) => part.trim().toLowerCase() === this.tagName.toLowerCase());
  }

  closest(): null {
    return null;
  }

  querySelector(selector: string): TestElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  querySelectorAll(selector: string): TestElement[] {
    const found: TestElement[] = [];

    for (const child of this.children) {
      if (child.matches(selector)) found.push(child);
      found.push(...child.querySelectorAll(selector));
    }

    return found;
  }

  attachShadow(): TestShadowRoot {
    if (this.shadowRoot) throw new Error("Shadow root already attached.");
    this.shadowRoot = new TestShadowRoot();
    return this.shadowRoot;
  }
}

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
    readFails?: boolean;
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
    readText: vi.fn(() => {
      if (options.readFails) throw new Error("Editor read failed.");
      return text;
    }),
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

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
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

  it("writes and verifies a multiline sanitized prompt before replay", async () => {
    const original = "Email alice@example.com.\nIP 192.168.1.10.\n\nDone.";
    const sanitized = "Email [TOKEN_1].\nIP [TOKEN_2].\n\nDone.";
    const mock = createAdapter({ text: original });
    const emailStart = original.indexOf("alice@example.com");
    const ipStart = original.indexOf("192.168.1.10");

    mockedSend.mockResolvedValueOnce(
      sanitizeResult(original, sanitized, [
        {
          type: "EMAIL",
          start: emailStart,
          end: emailStart + "alice@example.com".length,
          token: "[TOKEN_1]",
        },
        {
          type: "IP_ADDRESS",
          start: ipStart,
          end: ipStart + "192.168.1.10".length,
          token: "[TOKEN_2]",
        },
      ]),
    );

    vi.mocked(mock.adapter.waitForEditorSync).mockImplementation(
      async (_editor, text) => {
        expect(text).toBe(sanitized);
        expect(mock.button.click).not.toHaveBeenCalled();
        return true;
      },
    );

    await sanitizeAndReplay(createState(mock.adapter), mock.editor);

    expect(mock.adapter.writeText).toHaveBeenCalledWith(
      mock.editor,
      sanitized,
    );
    expect(mock.adapter.verifyText).toHaveBeenCalledWith(
      mock.editor,
      sanitized,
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

  it("accepts one token reused for repeated instances of the same secret", () => {
    const original = "alice@example.com alice@example.com";
    const response = sanitizeResult(original, "[TOKEN_1] [TOKEN_1]", [
      { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      { type: "EMAIL", start: 18, end: 35, token: "[TOKEN_1]" },
    ]);

    expect(isValidSanitizeResponse(response, original)).toBe(true);
  });

  it.each([
    ["Ctrl", { ctrlKey: true }],
    ["Alt", { altKey: true }],
    ["Meta", { metaKey: true }],
  ])("intercepts %s+Enter for sanitization", async (_modifier, modifier) => {
    const mock = createAdapter({ text: "alice@example.com" });
    vi.mocked(getSiteAdapter).mockReturnValue(mock.adapter);

    const listeners = new Map<string, EventListener>();
    vi.stubGlobal("location", { hostname: "chatgpt.com" });
    const fakeDocument = {
      addEventListener: vi.fn((type: string, listener: EventListener) => {
        listeners.set(type, listener);
      }),
      removeEventListener: vi.fn(),
    };
    vi.stubGlobal("document", fakeDocument);

    mockedSend.mockResolvedValueOnce(
      sanitizeResult("alice@example.com", "[TOKEN_1]", [
        { type: "EMAIL", start: 0, end: 17, token: "[TOKEN_1]" },
      ]),
    );

    let resolveClick!: () => void;
    const clicked = new Promise<void>((resolve) => {
      resolveClick = resolve;
    });
    mock.button.click = vi.fn(resolveClick);

    const dispose = initializeOutboundInterceptor();
    expect(fakeDocument.addEventListener).toHaveBeenCalledWith(
      "keydown",
      expect.any(Function),
      true,
    );
    const event = {
      key: "Enter",
      shiftKey: false,
      ctrlKey: false,
      altKey: false,
      metaKey: false,
      isComposing: false,
      target: {},
      preventDefault: vi.fn(),
      stopPropagation: vi.fn(),
      stopImmediatePropagation: vi.fn(),
      ...modifier,
    } as unknown as KeyboardEvent;

    listeners.get("keydown")?.(event);
    await clicked;

    expect(event.preventDefault).toHaveBeenCalledOnce();
    expect(mockedSend).toHaveBeenCalledOnce();
    expect(mock.button.click).toHaveBeenCalledOnce();

    dispose();
  });

  it("leaves Shift+Enter to insert a multiline break without sending", () => {
    const mock = createAdapter({ text: "first line" });
    vi.mocked(getSiteAdapter).mockReturnValue(mock.adapter);

    const listeners = new Map<string, EventListener>();
    vi.stubGlobal("location", { hostname: "chatgpt.com" });
    vi.stubGlobal("document", {
      addEventListener: vi.fn((type: string, listener: EventListener) => {
        listeners.set(type, listener);
      }),
      removeEventListener: vi.fn(),
    });

    const event = {
      key: "Enter",
      shiftKey: true,
      ctrlKey: false,
      altKey: false,
      metaKey: false,
      isComposing: false,
      target: {},
      preventDefault: vi.fn(),
      stopPropagation: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    } as unknown as KeyboardEvent;
    const dispose = initializeOutboundInterceptor();

    listeners.get("keydown")?.(event);

    expect(event.preventDefault).not.toHaveBeenCalled();
    expect(mockedSend).not.toHaveBeenCalled();

    dispose();
  });

  it("blocks recognized sends when editor text cannot be read", () => {
    const mock = createAdapter({ text: "alice@example.com", readFails: true });
    vi.mocked(getSiteAdapter).mockReturnValue(mock.adapter);

    const listeners = new Map<string, EventListener>();
    vi.stubGlobal("location", { hostname: "chatgpt.com" });
    vi.stubGlobal("document", {
      addEventListener: vi.fn((type: string, listener: EventListener) => {
        listeners.set(type, listener);
      }),
      removeEventListener: vi.fn(),
    });

    const event = {
      key: "Enter",
      shiftKey: false,
      ctrlKey: false,
      altKey: false,
      metaKey: false,
      isComposing: false,
      target: {},
      preventDefault: vi.fn(),
      stopPropagation: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    } as unknown as KeyboardEvent;

    const dispose = initializeOutboundInterceptor();
    listeners.get("keydown")?.(event);

    expect(event.preventDefault).toHaveBeenCalledOnce();
    expect(mockedSend).not.toHaveBeenCalled();

    dispose();
  });

  it("does not block an attachment-only Send with an empty editor", () => {
    class FakeElement {
      closest() {
        return this;
      }
    }

    class FakeButton extends FakeElement {
      disabled = false;
      form = {} as HTMLFormElement;
      click = vi.fn();
    }

    const mock = createAdapter({ text: "" });
    vi.mocked(getSiteAdapter).mockReturnValue(mock.adapter);
    vi.stubGlobal("Element", FakeElement);
    vi.stubGlobal("HTMLButtonElement", FakeButton);

    const listeners = new Map<string, EventListener>();
    vi.stubGlobal("location", { hostname: "chatgpt.com" });
    vi.stubGlobal("document", {
      addEventListener: vi.fn((type: string, listener: EventListener) => {
        listeners.set(type, listener);
      }),
      removeEventListener: vi.fn(),
    });

    const event = {
      target: new FakeButton(),
      preventDefault: vi.fn(),
      stopPropagation: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    } as unknown as MouseEvent;

    const dispose = initializeOutboundInterceptor();
    listeners.get("click")?.(event);

    expect(event.preventDefault).not.toHaveBeenCalled();
    expect(mockedSend).not.toHaveBeenCalled();

    dispose();
  });

  it("rehydrates token text in paragraphs that contain line breaks", async () => {
    let scanMutations!: () => void;
    const message = new TestElement("div");
    const paragraph = new TestElement("p");
    paragraph.appendChild(new TestTextNode("Before [TOKEN_1]"));
    paragraph.appendChild(new TestElement("br"));
    paragraph.appendChild(new TestTextNode("After"));
    message.appendChild(paragraph);

    class TestMutationObserver {
      constructor(callback: MutationCallback) {
        scanMutations = () =>
          callback([], this as unknown as MutationObserver);
      }

      observe() {}
      disconnect() {}
    }

    vi.stubGlobal("MutationObserver", TestMutationObserver);
    vi.stubGlobal("document", {
      querySelectorAll: () => [message],
      createElement: (tagName: string) => new TestElement(tagName),
      createTextNode: (text: string) => new TestTextNode(text),
    });

    const rehydrate = vi.fn(async (text: string) =>
      text.replace("[TOKEN_1]", "alice@example.com"),
    );

    const dispose = initializeRehydrator(".message", rehydrate);
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(rehydrate).toHaveBeenCalledWith("[TOKEN_1]");
    expect(
      paragraph.querySelectorAll("span").some(
        (wrapper) =>
          wrapper.shadowRoot?.textContent === "alice@example.com",
      ),
    ).toBe(true);
    expect(message.textContent).toContain("[TOKEN_1]");

    scanMutations();
    dispose();
  });

  it("includes the observed whitespace-pre-wrap message container for Claude", () => {
    expect(USER_MESSAGE_SELECTORS.claude).toContain(
      'div.whitespace-pre-wrap[dir="auto"]',
    );
  });

  it("rehydrates repeated and split tokens inside links and code without replacing markup", async () => {
    let scanMutations!: () => void;
    const message = new TestElement("div");
    const paragraph = new TestElement("p");
    const link = new TestElement("a");
    const code = new TestElement("code");
    paragraph.appendChild(new TestTextNode("A [TOKEN_"));
    paragraph.appendChild(new TestTextNode("1] B [TOKEN_1] "));
    link.appendChild(new TestTextNode("[TOKEN_2]"));
    paragraph.appendChild(link);
    code.appendChild(new TestTextNode("[TOKEN_1]"));
    paragraph.appendChild(code);
    const lineBreak = paragraph.appendChild(new TestElement("br"));
    paragraph.appendChild(new TestTextNode("tail"));
    message.appendChild(paragraph);
    const originalText = message.textContent;

    class TestMutationObserver {
      constructor(callback: MutationCallback) {
        scanMutations = () =>
          callback([], this as unknown as MutationObserver);
      }

      observe() {}
      disconnect() {}
    }

    vi.stubGlobal("MutationObserver", TestMutationObserver);
    vi.stubGlobal("document", {
      querySelectorAll: () => [message],
      createElement: (tagName: string) => new TestElement(tagName),
      createTextNode: (text: string) => new TestTextNode(text),
    });

    const rehydrate = vi.fn(async (token: string) =>
      token === "[TOKEN_1]" ? "alice@example.com" : "db-secret",
    );
    const dispose = initializeRehydrator(".message", rehydrate);

    await new Promise((resolve) => setTimeout(resolve, 0));

    const overlays = paragraph.querySelectorAll("span");

    expect(rehydrate).toHaveBeenCalledTimes(2);
    expect(rehydrate).toHaveBeenCalledWith("[TOKEN_1]");
    expect(rehydrate).toHaveBeenCalledWith("[TOKEN_2]");
    expect(overlays.map((overlay) => overlay.shadowRoot?.textContent)).toEqual([
      "alice@example.com",
      "",
      "alice@example.com",
      "db-secret",
      "alice@example.com",
    ]);
    expect(message.textContent).toBe(originalText);
    expect(link.parentNode).toBe(paragraph);
    expect(code.parentNode).toBe(paragraph);
    expect(lineBreak.parentNode).toBe(paragraph);

    scanMutations();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(paragraph.querySelectorAll("span")).toHaveLength(overlays.length);
    expect(rehydrate).toHaveBeenCalledTimes(2);

    dispose();
  });

  it("leaves unknown or expired tokens unchanged", async () => {
    let scanMutations!: () => void;
    const message = new TestElement("div");
    const paragraph = new TestElement("p");
    paragraph.appendChild(new TestTextNode("[TOKEN_98] [TOKEN_99]"));
    message.appendChild(paragraph);

    class TestMutationObserver {
      constructor(callback: MutationCallback) {
        scanMutations = () =>
          callback([], this as unknown as MutationObserver);
      }

      observe() {}
      disconnect() {}
    }

    vi.stubGlobal("MutationObserver", TestMutationObserver);
    vi.stubGlobal("document", {
      querySelectorAll: () => [message],
      createElement: (tagName: string) => new TestElement(tagName),
      createTextNode: (text: string) => new TestTextNode(text),
    });

    const rehydrate = vi.fn(async (token: string) =>
      token === "[TOKEN_98]" ? token : null,
    );
    const dispose = initializeRehydrator(".message", rehydrate);

    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(paragraph.querySelectorAll("span")).toHaveLength(0);
    expect(message.textContent).toBe("[TOKEN_98] [TOKEN_99]");

    scanMutations();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(paragraph.querySelectorAll("span")).toHaveLength(0);
    dispose();
  });

  it("rehydrates a token after its text streams into the message", async () => {
    let scanMutations!: () => void;
    const message = new TestElement("div");
    const paragraph = new TestElement("p");
    const streamedText = paragraph.appendChild(
      new TestTextNode("Value [TOKEN_"),
    );
    message.appendChild(paragraph);

    class TestMutationObserver {
      constructor(callback: MutationCallback) {
        scanMutations = () =>
          callback([], this as unknown as MutationObserver);
      }

      observe() {}
      disconnect() {}
    }

    vi.stubGlobal("MutationObserver", TestMutationObserver);
    vi.stubGlobal("document", {
      querySelectorAll: () => [message],
      createElement: (tagName: string) => new TestElement(tagName),
      createTextNode: (text: string) => new TestTextNode(text),
    });

    const rehydrate = vi.fn(async (token: string) =>
      token === "[TOKEN_1]" ? "alice@example.com" : token,
    );
    const dispose = initializeRehydrator(".message", rehydrate);

    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(rehydrate).not.toHaveBeenCalled();

    streamedText.textContent = "Value [TOKEN_1]";
    scanMutations();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(rehydrate).toHaveBeenCalledWith("[TOKEN_1]");
    expect(
      paragraph.querySelectorAll("span")[0]?.shadowRoot?.textContent,
    ).toBe("alice@example.com");

    dispose();
  });

  it("reprocesses a React-updated token inside an existing overlay", async () => {
    let scanMutations!: () => void;
    const message = new TestElement("div");
    const paragraph = new TestElement("p");
    paragraph.appendChild(new TestTextNode("[TOKEN_1]"));
    message.appendChild(paragraph);

    class TestMutationObserver {
      constructor(callback: MutationCallback) {
        scanMutations = () =>
          callback([], this as unknown as MutationObserver);
      }

      observe() {}
      disconnect() {}
    }

    vi.stubGlobal("MutationObserver", TestMutationObserver);
    vi.stubGlobal("document", {
      querySelectorAll: () => [message],
      createElement: (tagName: string) => new TestElement(tagName),
      createTextNode: (text: string) => new TestTextNode(text),
    });

    const rehydrate = vi.fn(async (token: string) =>
      token === "[TOKEN_1]" ? "alice@example.com" : "bob@example.com",
    );
    const dispose = initializeRehydrator(".message", rehydrate);

    await new Promise((resolve) => setTimeout(resolve, 0));
    const overlay = paragraph.querySelectorAll("span")[0]!;
    expect(overlay.shadowRoot?.textContent).toBe("alice@example.com");

    overlay.textContent = "[TOKEN_2]";
    scanMutations();
    scanMutations();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(message.textContent).toBe("[TOKEN_2]");
    expect(
      paragraph.querySelectorAll("span")[0]?.shadowRoot?.textContent,
    ).toBe("bob@example.com");
    expect(rehydrate).toHaveBeenLastCalledWith("[TOKEN_2]");

    dispose();
  });

  it("ignores a rehydration response for a message node replaced while pending", async () => {
    let scanMutations!: () => void;
    const message = new TestElement("div");
    const oldParagraph = new TestElement("p");
    oldParagraph.appendChild(new TestTextNode("[TOKEN_1]"));
    message.appendChild(oldParagraph);

    class TestMutationObserver {
      constructor(callback: MutationCallback) {
        scanMutations = () =>
          callback([], this as unknown as MutationObserver);
      }

      observe() {}
      disconnect() {}
    }

    vi.stubGlobal("MutationObserver", TestMutationObserver);
    vi.stubGlobal("document", {
      querySelectorAll: () => [message],
      createElement: (tagName: string) => new TestElement(tagName),
      createTextNode: (text: string) => new TestTextNode(text),
    });

    const resolvers: Array<(value: string | null) => void> = [];
    const rehydrate = vi.fn(
      () =>
        new Promise<string | null>((resolve) => {
          resolvers.push(resolve);
        }),
    );
    const dispose = initializeRehydrator(".message", rehydrate);

    await Promise.resolve();

    const newParagraph = new TestElement("p");
    newParagraph.appendChild(new TestTextNode("[TOKEN_1]"));
    message.replaceChild(newParagraph, oldParagraph);
    scanMutations();
    await Promise.resolve();

    expect(rehydrate).toHaveBeenCalledTimes(2);

    resolvers[0]!("stale@example.com");
    resolvers[1]!("current@example.com");
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(oldParagraph.querySelectorAll("span")).toHaveLength(0);
    expect(
      newParagraph.querySelectorAll("span")[0]?.shadowRoot?.textContent,
    ).toBe("current@example.com");

    dispose();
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
