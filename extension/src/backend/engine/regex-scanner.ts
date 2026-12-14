import { isHighEntropySecret } from "./entropy-detector";
import { passesLuhnCheck } from "./luhn-validator";

export type SensitiveEntityType =
  | "EMAIL"
  | "IP_ADDRESS"
  | "CREDIT_CARD"
  | "API_KEY"
  | "JWT"
  | "DATABASE_URI";

export interface SensitiveMatch {
  type: SensitiveEntityType;
  value: string;
  start: number;
  end: number;
  token: string;
}

export interface ScanResult {
  originalText: string;
  sanitizedText: string;
  detections: SensitiveMatch[];
  durationMs: number;
}

interface CandidateMatch {
  type: SensitiveEntityType;
  value: string;
  start: number;
  end: number;
  priority: number;
}

const PATTERNS = {
  email: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,

  ipv4: /(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_.])/g,

  creditCard: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,

  jwt: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?![A-Za-z0-9_-])/g,

  databaseUri:
    /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>]+/gi,

  prefixedApiKey:
    /(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16})(?![A-Za-z0-9_])/g,

  genericSecret: /\b[A-Za-z0-9_-]{24,}\b/g,
} as const;

const URI_TRAILING_PUNCTUATION = /[.,;:!?)}\]]+$/;

function isValidIPv4(value: string): boolean {
  const octets = value.split(".");

  if (octets.length !== 4) {
    return false;
  }

  return octets.every((octet) => {
    if (!/^\d{1,3}$/.test(octet)) {
      return false;
    }

    const number = Number(octet);
    return number >= 0 && number <= 255;
  });
}

function normalizeDatabaseUriMatch(
  value: string,
  start: number,
): { value: string; end: number } {
  const normalized = value.replace(URI_TRAILING_PUNCTUATION, "");

  return {
    value: normalized,
    end: start + normalized.length,
  };
}

function collectMatches(text: string): CandidateMatch[] {
  const candidates: CandidateMatch[] = [];

  function collect(
    regex: RegExp,
    type: SensitiveEntityType,
    priority: number,
    validate?: (value: string) => boolean,
    normalize?: (
      value: string,
      start: number,
    ) => { value: string; end: number },
  ): void {
    regex.lastIndex = 0;

    for (const match of text.matchAll(regex)) {
      const rawValue = match[0];
      const start = match.index;

      if (start === undefined) {
        continue;
      }

      const normalized = normalize
        ? normalize(rawValue, start)
        : { value: rawValue, end: start + rawValue.length };

      if (
        normalized.value.length === 0 ||
        validate?.(normalized.value) === false
      ) {
        continue;
      }

      candidates.push({
        type,
        value: normalized.value,
        start,
        end: normalized.end,
        priority,
      });
    }
  }

  collect(
    PATTERNS.databaseUri,
    "DATABASE_URI",
    100,
    undefined,
    normalizeDatabaseUriMatch,
  );

  collect(PATTERNS.jwt, "JWT", 95);
  collect(PATTERNS.prefixedApiKey, "API_KEY", 90);
  collect(PATTERNS.creditCard, "CREDIT_CARD", 80, passesLuhnCheck);
  collect(PATTERNS.email, "EMAIL", 70);
  collect(PATTERNS.ipv4, "IP_ADDRESS", 60, isValidIPv4);
  collect(PATTERNS.genericSecret, "API_KEY", 40, isHighEntropySecret);

  return candidates;
}

function removeOverlappingMatches(
  candidates: CandidateMatch[],
): CandidateMatch[] {
  const sorted = [...candidates].sort(
    (a, b) => b.priority - a.priority || a.start - b.start || b.end - a.end,
  );

  const accepted: CandidateMatch[] = [];

  for (const candidate of sorted) {
    const overlaps = accepted.some(
      (existing) =>
        candidate.start < existing.end && candidate.end > existing.start,
    );

    if (!overlaps) {
      accepted.push(candidate);
    }
  }

  return accepted.sort((a, b) => a.start - b.start);
}

/**
 * Deterministic Layer 1 scanner.
 * No DOM, network, storage, or AI dependencies.
 */
export function scanAndSanitize(text: string): ScanResult {
  const startTime = performance.now();

  const candidates = collectMatches(text);
  const accepted = removeOverlappingMatches(candidates);

  const detections: SensitiveMatch[] = accepted.map((candidate, index) => ({
    type: candidate.type,
    value: candidate.value,
    start: candidate.start,
    end: candidate.end,
    token: `[TOKEN_${index + 1}]`,
  }));

  let sanitizedText = text;

  for (const detection of [...detections].reverse()) {
    sanitizedText =
      sanitizedText.slice(0, detection.start) +
      detection.token +
      sanitizedText.slice(detection.end);
  }

  return {
    originalText: text,
    sanitizedText,
    detections,
    durationMs: performance.now() - startTime,
  };
}
