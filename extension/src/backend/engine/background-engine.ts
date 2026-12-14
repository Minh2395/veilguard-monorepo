// File: extension/src/backend/engine/background-engine.ts

import type { MemoryVault } from "./memory-vault";
import { scanAndSanitize } from "./regex-scanner";
import type { PublicDetection, RuntimeResponse } from "../../shared/types";

type Scanner = typeof scanAndSanitize;

type BackgroundEngineDependencies = {
  memoryVault: Pick<MemoryVault, "storeMapping" | "rehydrate">;
  scanner?: Scanner;
};

export function createBackgroundEngine({
  memoryVault,
  scanner = scanAndSanitize,
}: BackgroundEngineDependencies) {
  function sanitize(
    tabId: number,
    sessionId: string,
    text: string,
  ): RuntimeResponse {
    const scanResult = scanner(text);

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

  function rehydrate(
    tabId: number,
    sessionId: string,
    text: string,
  ): RuntimeResponse {
    return {
      type: "VG_REHYDRATE_RESULT",
      payload: {
        text: memoryVault.rehydrate(tabId, sessionId, text),
      },
    };
  }

  return {
    sanitize,
    rehydrate,
  };
}

export type BackgroundEngine = ReturnType<typeof createBackgroundEngine>;
