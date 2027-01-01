import { sendVeilGuardMessage } from "./runtime-client";
import { getSiteAdapter, type SiteAdapter } from "./site-adapters";

import type { PublicDetection, RuntimeResponse } from "../../shared/types";

const SANITIZE_TIMEOUT_MS = 15_000;

const TOKEN_PATTERN = /^\[TOKEN_[1-9]\d*\]$/;

const ALLOWED_TYPES = new Set<PublicDetection["type"]>([
  "EMAIL",
  "IP_ADDRESS",
  "CREDIT_CARD",
  "API_KEY",
  "JWT",
  "DATABASE_URI",
]);

export interface InterceptorState {
  adapter: SiteAdapter;
  inFlight: WeakSet<HTMLElement>;
  replaying: boolean;
  disposed: boolean;
}

export function isValidSanitizeResponse(
  response: RuntimeResponse,
  originalText: string,
): response is Extract<RuntimeResponse, { type: "VG_SANITIZE_RESULT" }> {
  if (
    !response ||
    response.type !== "VG_SANITIZE_RESULT" ||
    typeof response.payload.sanitizedText !== "string" ||
    !Array.isArray(response.payload.detections) ||
    typeof response.payload.durationMs !== "number" ||
    !Number.isFinite(response.payload.durationMs) ||
    response.payload.durationMs < 0
  ) {
    return false;
  }

  let previousEnd = 0;
  let expectedText = "";

  const tokenSecrets = new Map<string, string>();

  for (const detection of response.payload.detections) {
    if (
      !detection ||
      typeof detection !== "object" ||
      !Number.isSafeInteger(detection.start) ||
      !Number.isSafeInteger(detection.end) ||
      detection.start < previousEnd ||
      detection.end <= detection.start ||
      detection.end > originalText.length ||
      typeof detection.token !== "string" ||
      !TOKEN_PATTERN.test(detection.token) ||
      originalText.includes(detection.token) ||
      !ALLOWED_TYPES.has(detection.type)
    ) {
      return false;
    }

    const detectedSecret = originalText.slice(detection.start, detection.end);
    const existingSecret = tokenSecrets.get(detection.token);

    if (existingSecret !== undefined && existingSecret !== detectedSecret) {
      return false;
    }

    tokenSecrets.set(detection.token, detectedSecret);

    expectedText +=
      originalText.slice(previousEnd, detection.start) + detection.token;

    previousEnd = detection.end;
  }

  expectedText += originalText.slice(previousEnd);

  return expectedText === response.payload.sanitizedText;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timeout = window.setTimeout(() => {
      reject(new Error("Sanitization timed out."));
    }, timeoutMs);

    promise.then(
      (value) => {
        window.clearTimeout(timeout);
        resolve(value);
      },
      (error: unknown) => {
        window.clearTimeout(timeout);
        reject(error);
      },
    );
  });
}

function stopOriginalEvent(event: Event): void {
  event.preventDefault();
  event.stopPropagation();
  event.stopImmediatePropagation();
}

function hasPromptText(
  adapter: SiteAdapter,
  editor: HTMLElement,
): boolean | null {
  try {
    return adapter.readText(editor).trim().length > 0;
  } catch {
    return null;
  }
}

export async function sanitizeAndReplay(
  state: InterceptorState,
  editor: HTMLElement,
): Promise<void> {
  if (state.disposed || state.inFlight.has(editor)) {
    return;
  }

  const adapter = state.adapter;
  let originalText: string;

  try {
    originalText = adapter.readText(editor);
  } catch {
    console.error("[VeilGuard] Outbound interception failed.");
    return;
  }

  if (!originalText.trim()) return;

  state.inFlight.add(editor);

  const previousColor = editor.style.color;
  const revealEditor = (): void => {
    editor.style.color = previousColor;
  };

  console.info("[VeilGuard] Outbound interception started.", {
    site: adapter.site,
    textLength: originalText.length,
  });

  try {
    const response = await withTimeout(
      sendVeilGuardMessage({
        type: "VG_SANITIZE_PROMPT",
        payload: { text: originalText },
      }),
      SANITIZE_TIMEOUT_MS,
    );

    console.info("[VeilGuard] Sanitization response received.", {
      responseType: response?.type,
    });

    if (!isValidSanitizeResponse(response, originalText)) {
      throw new Error("Invalid sanitization response.");
    }

    const sanitizedText = response.payload.sanitizedText;

    console.info("[VeilGuard] Sanitization response accepted.", {
      detectionCount: response.payload.detections.length,
      originalLength: originalText.length,
      sanitizedLength: sanitizedText.length,
      changed: sanitizedText !== originalText,
    });

    if (state.disposed || !editor.isConnected) {
      throw new Error("Editor unavailable after sanitization.");
    }

    if (adapter.readText(editor) !== originalText) {
      throw new Error("Editor changed during sanitization.");
    }

    if (sanitizedText !== originalText) editor.style.color = "transparent";

    if (
      sanitizedText !== originalText &&
      (!adapter.writeText(editor, sanitizedText) ||
        !(await adapter.waitForEditorSync(editor, sanitizedText)))
    ) {
      throw new Error("Editor update or host synchronization failed.");
    }

    if (
      adapter.readText(editor) !== sanitizedText ||
      !adapter.verifyText(editor, sanitizedText)
    ) {
      throw new Error("Sanitized editor verification failed.");
    }

    console.info("[VeilGuard] Sanitized editor verified.");

    if (state.disposed || !editor.isConnected) {
      throw new Error("Editor unavailable before replay.");
    }

    const sendButton = adapter.getSendButton(editor);

    if (!sendButton || sendButton.disabled) {
      throw new Error("Send button unavailable.");
    }

    if (adapter.readText(editor) !== sanitizedText) {
      throw new Error("Editor changed before submission.");
    }

    console.info("[VeilGuard] Replaying sanitized submission.");

    state.replaying = true;

    try {
      sendButton.click();
    } finally {
      state.replaying = false;
    }
  } catch {
    console.error("[VeilGuard] Outbound interception failed.");

    try {
      if (editor.isConnected && adapter.readText(editor) !== originalText) {
        const restored = adapter.writeText(editor, originalText);

        if (!restored) {
          console.error(
            "[VeilGuard] Editor restoration failed. Manual review required.",
          );
        }
      }
    } catch {
      console.error("[VeilGuard] Editor restoration check failed.");
    }

    console.error("[VeilGuard] Prompt blocked: sanitization did not complete.");
  } finally {
    state.inFlight.delete(editor);
    window.setTimeout(revealEditor, 400);
  }
}

function getEditorForForm(
  adapter: SiteAdapter,
  form: HTMLFormElement,
): HTMLElement | null {
  return adapter.getEditorFromForm(form);
}

export function initializeOutboundInterceptor(): () => void {
  const detectedAdapter = getSiteAdapter();

  if (!detectedAdapter) {
    return () => undefined;
  }

  const adapter: SiteAdapter = detectedAdapter;

  const state: InterceptorState = {
    adapter,
    inFlight: new WeakSet<HTMLElement>(),
    replaying: false,
    disposed: false,
  };

  function onKeyDown(event: KeyboardEvent): void {
    if (
      state.replaying ||
      event.key !== "Enter" ||
      event.shiftKey ||
      event.isComposing
    ) {
      return;
    }

    const editor = adapter.getEditor(event.target);

    if (!editor) return;

    const hasText = hasPromptText(adapter, editor);

    if (hasText === false) return;

    stopOriginalEvent(event);

    if (hasText === null) {
      console.error("[VeilGuard] Outbound interception failed.");
      return;
    }

    void sanitizeAndReplay(state, editor);
  }

  function onClick(event: MouseEvent): void {
    if (state.replaying) return;

    if (!(event.target instanceof Element)) return;

    const button = event.target.closest(adapter.sendButtonSelector);

    if (!(button instanceof HTMLButtonElement)) return;

    const form = button.form;

    if (!form) {
      stopOriginalEvent(event);
      return;
    }

    const editor = getEditorForForm(adapter, form);

    // A recognized Send action without a matching editor must be blocked.
    if (!editor) {
      stopOriginalEvent(event);
      console.error("[VeilGuard] Send blocked: editor not found.");
      return;
    }

    const hasText = hasPromptText(adapter, editor);

    if (hasText === false) return;

    stopOriginalEvent(event);

    if (hasText === null) {
      console.error("[VeilGuard] Outbound interception failed.");
      return;
    }

    void sanitizeAndReplay(state, editor);
  }

  function onSubmit(event: SubmitEvent): void {
    if (state.replaying) return;

    const form = event.target;

    if (!(form instanceof HTMLFormElement)) return;

    const editor = getEditorForForm(adapter, form);

    if (!editor) {
      // Do not interfere with unrelated forms.
      return;
    }

    const hasText = hasPromptText(adapter, editor);

    if (hasText === false) return;

    stopOriginalEvent(event);

    if (hasText === null) {
      console.error("[VeilGuard] Outbound interception failed.");
      return;
    }

    void sanitizeAndReplay(state, editor);
  }

  document.addEventListener("keydown", onKeyDown, true);
  document.addEventListener("click", onClick, true);
  document.addEventListener("submit", onSubmit, true);

  console.info(
    `[VeilGuard] Outbound interceptor initialized for ${adapter.site}.`,
  );

  return () => {
    state.disposed = true;

    document.removeEventListener("keydown", onKeyDown, true);
    document.removeEventListener("click", onClick, true);
    document.removeEventListener("submit", onSubmit, true);
  };
}
