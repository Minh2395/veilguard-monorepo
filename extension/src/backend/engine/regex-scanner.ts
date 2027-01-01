// File: extension/src/backend/engine/regex-scanner.ts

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

const MAX_CANDIDATES = 10_000;

const PATTERNS = {
  email: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,

  ipv4: /(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_]|\.\d)/g,

  creditCard: /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,

  jwt: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/g,

  databaseUri:
    /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>]+/gi,

  prefixedApiKey:
    /(?<![A-Za-z0-9_])(?:sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|rk_live_[A-Za-z0-9]{16,}|SK[0-9a-fA-F]{32}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_])/g,

  genericSecret: /\b[A-Za-z0-9_-]{24,}\b/g,
} as const;

function isValidIPv4(value: string): boolean {
  const octets = value.split(".");

  if (octets.length !== 4) {
    return false;
  }

  return octets.every((octet) => {
    if (!/^\d{1,3}$/.test(octet)) {
      return false;
    }

    if (octet.length > 1 && octet.startsWith("0")) {
      return false;
    }

    const number = Number(octet);

    return number >= 0 && number <= 255;
  });
}

function isValidBase64Url(value: string): boolean {
  if (
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    return false;
  }

  return true;
}

function decodeBase64UrlJson(value: string): Record<string, unknown> | null {
  if (!isValidBase64Url(value)) {
    return null;
  }

  try {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");

    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (character) =>
      character.charCodeAt(0),
    );

    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed: unknown = JSON.parse(decoded);

    if (
      parsed === null ||
      typeof parsed !== "object" ||
      Array.isArray(parsed)
    ) {
      return null;
    }

    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function isValidJwt(value: string): boolean {
  const segments = value.split(".");

  if (segments.length !== 3) {
    return false;
  }

  const [headerSegment, payloadSegment, signatureSegment] = segments;

  if (
    !headerSegment ||
    !payloadSegment ||
    !signatureSegment ||
    !isValidBase64Url(signatureSegment)
  ) {
    return false;
  }

  const header = decodeBase64UrlJson(headerSegment);
  const payload = decodeBase64UrlJson(payloadSegment);

  if (!header || !payload) {
    return false;
  }

  if (typeof header.alg !== "string" || header.alg.length === 0) {
    return false;
  }

  return true;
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
      if (candidates.length >= MAX_CANDIDATES) {
        throw new Error("Scanner candidate limit exceeded.");
      }

      const rawValue = match[0];
      const start = match.index;

      if (start === undefined) {
        continue;
      }

      const normalized = normalize
        ? normalize(rawValue, start)
        : {
            value: rawValue,
            end: start + rawValue.length,
          };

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

  collect(PATTERNS.databaseUri, "DATABASE_URI", 100);

  collect(PATTERNS.jwt, "JWT", 95, isValidJwt);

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
  if (candidates.length === 0) {
    return [];
  }

  // Preserve existing priority semantics.
  const sorted = [...candidates].sort(
    (a, b) => b.priority - a.priority || a.start - b.start || b.end - a.end,
  );

  // Coordinate compression: each elementary segment represents
  // [coordinates[i], coordinates[i + 1]).
  const coordinates = [
    ...new Set(
      candidates.flatMap((candidate) => [candidate.start, candidate.end]),
    ),
  ].sort((a, b) => a - b);

  const segmentCount = coordinates.length - 1;

  if (segmentCount <= 0) {
    return [];
  }

  const coordinateIndex = new Map<number, number>(
    coordinates.map((coordinate, index) => [coordinate, index]),
  );

  const treeSize = segmentCount * 4 + 8;
  const maximum = new Int32Array(treeSize);
  const lazy = new Int32Array(treeSize);

  function push(node: number): void {
    const increment = lazy[node]!;

    if (increment === 0) {
      return;
    }

    const leftChild = node * 2;
    const rightChild = leftChild + 1;

    maximum[leftChild] = (maximum[leftChild] ?? 0) + increment;
    maximum[rightChild] = (maximum[rightChild] ?? 0) + increment;

    lazy[leftChild] = (lazy[leftChild] ?? 0) + increment;
    lazy[rightChild] = (lazy[rightChild] ?? 0) + increment;

    lazy[node] = 0;
  }

  function queryMaximum(
    node: number,
    left: number,
    right: number,
    queryLeft: number,
    queryRight: number,
  ): number {
    if (queryLeft <= left && right <= queryRight) {
      return maximum[node]!;
    }

    push(node);

    const middle = left + Math.floor((right - left) / 2);
    let result = 0;

    if (queryLeft < middle) {
      result = Math.max(
        result,
        queryMaximum(node * 2, left, middle, queryLeft, queryRight),
      );
    }

    if (queryRight > middle) {
      result = Math.max(
        result,
        queryMaximum(node * 2 + 1, middle, right, queryLeft, queryRight),
      );
    }

    return result;
  }

  function addRange(
    node: number,
    left: number,
    right: number,
    queryLeft: number,
    queryRight: number,
  ): void {
    if (queryLeft <= left && right <= queryRight) {
      maximum[node] = (maximum[node] ?? 0) + 1;
      lazy[node] = (lazy[node] ?? 0) + 1;
      return;
    }

    push(node);

    const middle = left + Math.floor((right - left) / 2);

    if (queryLeft < middle) {
      addRange(node * 2, left, middle, queryLeft, queryRight);
    }

    if (queryRight > middle) {
      addRange(node * 2 + 1, middle, right, queryLeft, queryRight);
    }

    maximum[node] = Math.max(maximum[node * 2]!, maximum[node * 2 + 1]!);
  }

  const accepted: CandidateMatch[] = [];

  for (const candidate of sorted) {
    const startIndex = coordinateIndex.get(candidate.start);
    const endIndex = coordinateIndex.get(candidate.end);

    if (
      startIndex === undefined ||
      endIndex === undefined ||
      startIndex >= endIndex
    ) {
      continue;
    }

    // Any occupied elementary segment means an overlap.
    const overlaps = queryMaximum(1, 0, segmentCount, startIndex, endIndex) > 0;

    if (overlaps) {
      continue;
    }

    accepted.push(candidate);

    addRange(1, 0, segmentCount, startIndex, endIndex);
  }

  return accepted.sort((a, b) => a.start - b.start);
}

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
