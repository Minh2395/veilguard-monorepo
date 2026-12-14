import { describe, expect, it } from "vitest";

import { scanAndSanitize } from "./regex-scanner";
import { calculateShannonEntropy } from "./entropy-detector";
import { passesLuhnCheck } from "./luhn-validator";

describe("Entropy Detector", () => {
  it("returns zero for an empty string", () => {
    expect(calculateShannonEntropy("")).toBe(0);
  });

  it("returns zero for repeated characters", () => {
    expect(calculateShannonEntropy("aaaaaaaa")).toBe(0);
  });

  it("detects high entropy strings", () => {
    expect(calculateShannonEntropy("aB3$xY9!pQ7@mN2#")).toBeGreaterThan(3);
  });
});

describe("Luhn Validator", () => {
  it("accepts a valid test card number", () => {
    expect(passesLuhnCheck("4111111111111111")).toBe(true);
  });

  it("accepts formatted card numbers", () => {
    expect(passesLuhnCheck("4111 1111 1111 1111")).toBe(true);
  });

  it("rejects an invalid checksum", () => {
    expect(passesLuhnCheck("4111111111111112")).toBe(false);
  });

  it("rejects numbers outside supported length", () => {
    expect(passesLuhnCheck("123456")).toBe(false);
  });
});

describe("Regex Scanner", () => {
  it("detects email addresses", () => {
    const result = scanAndSanitize("Contact john@example.com");

    expect(result.detections).toHaveLength(1);
    expect(result.detections[0]!.type).toBe("EMAIL");
    expect(result.sanitizedText).toBe("Contact [TOKEN_1]");
  });

  it("detects valid IPv4 addresses", () => {
    const result = scanAndSanitize("Server: 192.168.1.10");

    expect(result.detections[0]!.type).toBe("IP_ADDRESS");
  });

  it("rejects invalid IPv4 octets", () => {
    const result = scanAndSanitize("Server: 999.168.1.10");

    expect(result.detections).toHaveLength(0);
  });

  it("detects valid credit card checksums", () => {
    const result = scanAndSanitize("Card: 4111 1111 1111 1111");

    expect(result.detections[0]!.type).toBe("CREDIT_CARD");
  });

  it("detects prefixed API keys", () => {
    const result = scanAndSanitize("Key: sk-1234567890abcdefghijkl");

    expect(result.detections[0]!.type).toBe("API_KEY");
  });

  it("detects JWT-shaped strings", () => {
    const result = scanAndSanitize(
      "Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456",
    );

    expect(result.detections[0]!.type).toBe("JWT");
  });

  it("detects database connection URIs", () => {
    const result = scanAndSanitize(
      "postgresql://demo:fakepassword@localhost:5432/demo",
    );

    expect(result.detections[0]!.type).toBe("DATABASE_URI");
  });

  it("preserves surrounding text", () => {
    const result = scanAndSanitize("Hello john@example.com, welcome!");

    expect(result.sanitizedText).toBe("Hello [TOKEN_1], welcome!");
  });

  it("returns original positions", () => {
    const result = scanAndSanitize("Email: john@example.com");

    expect(result.detections[0]!.start).toBe(7);
    expect(result.detections[0]!.end).toBe(23);
  });

  it("does not modify text without detections", () => {
    const input = "Hello, this is a normal prompt.";
    const result = scanAndSanitize(input);

    expect(result.sanitizedText).toBe(input);
    expect(result.detections).toHaveLength(0);
  });

  // Adversarial tests

  it("does not detect an IPv4 address embedded in an identifier", () => {
    expect(scanAndSanitize("host192.168.1.10server").detections).toHaveLength(
      0,
    );
  });

  it("does not detect a credit card embedded in a longer digit sequence", () => {
    expect(scanAndSanitize("99941111111111111111999").detections).toHaveLength(
      0,
    );
  });

  it("does not detect an invalid Luhn number", () => {
    expect(scanAndSanitize("4111 1111 1111 1112").detections).toHaveLength(0);
  });

  it("does not detect a low-entropy API key prefix embedded in an identifier", () => {
    expect(
      scanAndSanitize("prefix_sk-aaaaaaaaaaaaaaaaaaaa_suffix").detections,
    ).toHaveLength(0);
  });

  it("does not detect malformed JWT without three segments", () => {
    expect(scanAndSanitize("eyJaaaaaa.eyJbbbbbb").detections).toHaveLength(0);
  });

  it("does not include sentence punctuation in database URI tokens", () => {
    const result = scanAndSanitize(
      "Connect using postgresql://demo:password@localhost:5432/demo.",
    );

    expect(result.detections[0]?.value).toBe(
      "postgresql://demo:password@localhost:5432/demo",
    );

    expect(result.sanitizedText).toBe("Connect using [TOKEN_1].");
  });

  it("preserves punctuation after JWT replacement", () => {
    const result = scanAndSanitize(
      "JWT: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456!",
    );

    expect(result.detections[0]?.type).toBe("JWT");
    expect(result.sanitizedText.endsWith("!")).toBe(true);
  });

  it("preserves exact offsets after multiple detections", () => {
    const input = "john@example.com and 192.168.1.10";
    const result = scanAndSanitize(input);

    for (const detection of result.detections) {
      expect(input.slice(detection.start, detection.end)).toBe(detection.value);
    }
  });

  it("replaces multiple secrets without changing surrounding text", () => {
    const result = scanAndSanitize(
      "Email john@example.com; server 192.168.1.10; done.",
    );

    expect(result.detections).toHaveLength(2);
    expect(result.sanitizedText).toBe(
      "Email [TOKEN_1]; server [TOKEN_2]; done.",
    );
  });

  it("returns consistent results for repeated scans", () => {
    const input = "Contact john@example.com";

    const first = scanAndSanitize(input);
    const second = scanAndSanitize(input);

    expect(first.sanitizedText).toBe(second.sanitizedText);
    expect(first.detections.map((item) => item.type)).toEqual(
      second.detections.map((item) => item.type),
    );
  });
});
