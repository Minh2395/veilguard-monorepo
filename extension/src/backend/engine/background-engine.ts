import type { MemoryVault } from "./memory-vault";
import { scanAndSanitize } from "./regex-scanner";
import type { PublicDetection, RuntimeResponse } from "../../shared/types";

type Scanner = typeof scanAndSanitize;

type Vault = Pick<MemoryVault, "beginMappingTransaction" | "rehydrate">;

type BackgroundEngineDependencies = {
  memoryVault: Vault;
  scanner?: Scanner;
};

const ALLOWED_ENTITY_TYPES = new Set([
  "EMAIL",
  "IP_ADDRESS",
  "CREDIT_CARD",
  "API_KEY",
  "JWT",
  "DATABASE_URI",
]);

const TOKEN_PATTERN = /^\[TOKEN_[1-9]\d*\]$/;

interface ValidatedDetection {
  type: PublicDetection["type"];
  value: string;
  start: number;
  end: number;
}

function validateScannerResult(
  input: string,
  result: ReturnType<Scanner>,
): ValidatedDetection[] {
  if (
    !result ||
    typeof result !== "object" ||
    result.originalText !== input ||
    !Array.isArray(result.detections) ||
    typeof result.durationMs !== "number" ||
    !Number.isFinite(result.durationMs) ||
    result.durationMs < 0
  ) {
    throw new Error("Invalid scanner result.");
  }

  const validated: ValidatedDetection[] = [];
  let previousEnd = 0;

  for (const detection of result.detections) {
    if (
      !detection ||
      typeof detection !== "object" ||
      !ALLOWED_ENTITY_TYPES.has(detection.type) ||
      typeof detection.value !== "string" ||
      detection.value.length === 0 ||
      !Number.isSafeInteger(detection.start) ||
      !Number.isSafeInteger(detection.end) ||
      detection.start < 0 ||
      detection.end > input.length ||
      detection.end <= detection.start ||
      detection.value !== input.slice(detection.start, detection.end) ||
      detection.start < previousEnd
    ) {
      throw new Error("Invalid scanner detection.");
    }

    validated.push({
      type: detection.type,
      value: detection.value,
      start: detection.start,
      end: detection.end,
    });

    previousEnd = detection.end;
  }

  return validated;
}

function validateTransactionTokens(
  tokens: readonly string[],
  detections: readonly ValidatedDetection[],
  originalText: string,
): void {
  if (!Array.isArray(tokens) || tokens.length !== detections.length) {
    throw new Error("Invalid mapping transaction token count.");
  }

  const tokenToSecret = new Map<string, string>();

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    const detection = detections[index];

    if (typeof token !== "string" || !TOKEN_PATTERN.test(token) || !detection) {
      throw new Error("Invalid mapping transaction token.");
    }

    const existingSecret = tokenToSecret.get(token);

    if (existingSecret !== undefined && existingSecret !== detection.value) {
      throw new Error("Duplicate mapping transaction token.");
    }

    if (originalText.includes(token)) {
      throw new Error("Mapping token collision detected.");
    }

    tokenToSecret.set(token, detection.value);
  }
}

export function createBackgroundEngine({
  memoryVault,
  scanner = scanAndSanitize,
}: BackgroundEngineDependencies) {
  async function sanitize(
    tabId: number,
    sessionId: string,
    text: string,
  ): Promise<RuntimeResponse> {
    const scanResult = scanner(text);
    const validated = validateScannerResult(text, scanResult);

    if (validated.length === 0) {
      return {
        type: "VG_SANITIZE_RESULT",
        payload: {
          sanitizedText: text,
          detections: [],
          durationMs: scanResult.durationMs,
        },
      };
    }

    const transaction = await memoryVault.beginMappingTransaction(
      tabId,
      sessionId,
      validated.map((detection) => detection.value),
    );

    try {
      validateTransactionTokens(transaction.tokens, validated, text);

      const publicDetections: PublicDetection[] = validated.map(
        (detection, index) => ({
          type: detection.type,
          start: detection.start,
          end: detection.end,
          token: transaction.tokens[index]!,
        }),
      );

      let sanitizedText = "";
      let cursor = 0;

      for (const detection of publicDetections) {
        sanitizedText += text.slice(cursor, detection.start) + detection.token;

        cursor = detection.end;
      }

      sanitizedText += text.slice(cursor);

      // Do not return sanitized text until durable session commit succeeds.
      await transaction.commit();

      return {
        type: "VG_SANITIZE_RESULT",
        payload: {
          sanitizedText,
          detections: publicDetections,
          durationMs: scanResult.durationMs,
        },
      };
    } catch (error) {
      try {
        await transaction.rollback();
      } catch {
        throw new Error(
          "Mapping transaction failed and rollback could not be completed.",
        );
      }

      throw error;
    }
  }

  async function rehydrate(
    tabId: number,
    sessionId: string,
    text: string,
  ): Promise<RuntimeResponse> {
    return {
      type: "VG_REHYDRATE_RESULT",
      payload: {
        text: await memoryVault.rehydrate(tabId, sessionId, text),
      },
    };
  }

  return {
    sanitize,
    rehydrate,
  };
}

export type BackgroundEngine = ReturnType<typeof createBackgroundEngine>;
