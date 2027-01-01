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

  it.each([
    ["period", "192.168.1.10.", "[TOKEN_1]."],
    ["comma", "192.168.1.10,", "[TOKEN_1],"],
    ["parentheses", "(192.168.1.10)", "([TOKEN_1])"],
    ["square brackets", "[192.168.1.10]", "[[TOKEN_1]]"],
    ["label and period", "IP: 192.168.1.10.", "IP: [TOKEN_1]."],
    [
      "sentence context",
      "Address is 192.168.1.10, please check.",
      "Address is [TOKEN_1], please check.",
    ],
    ["newline", "192.168.1.10\nnext line", "[TOKEN_1]\nnext line"],
  ])("detects IPv4 with %s and preserves surrounding text", (_label, input, expected) => {
    const result = scanAndSanitize(input);

    expect(result.detections).toHaveLength(1);
    expect(result.detections[0]).toMatchObject({
      type: "IP_ADDRESS",
      value: "192.168.1.10",
    });
    expect(result.sanitizedText).toBe(expected);
  });

  it("detects multiple IPv4 addresses without consuming line breaks", () => {
    const input = "192.168.1.10.\n10.0.0.1,\n";
    const result = scanAndSanitize(input);

    expect(result.detections.map(({ value }) => value)).toEqual([
      "192.168.1.10",
      "10.0.0.1",
    ]);
    expect(result.sanitizedText).toBe("[TOKEN_1].\n[TOKEN_2],\n");
  });

  it("rejects IPv4-like versions and partial numeric matches", () => {
    for (const input of [
      "v1.2.3.4",
      "1192.168.1.10",
      "192.168.1.1000",
      "192.168.1.10.11",
    ]) {
      expect(scanAndSanitize(input).detections).toHaveLength(0);
    }
  });

  it("rejects invalid IPv4 octets", () => {
    const result = scanAndSanitize(
      "Server: 256.168.1.10 and 999.168.1.10",
    );

    expect(result.detections).toHaveLength(0);
  });

  it("reuses a scanner token for repeated identical IPv4 values", () => {
    const result = scanAndSanitize("192.168.1.10 and 192.168.1.10.");

    expect(result.detections.map(({ value }) => value)).toEqual([
      "192.168.1.10",
      "192.168.1.10",
    ]);
    expect(result.sanitizedText).toBe("[TOKEN_1] and [TOKEN_2].");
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

  it("redacts trailing punctuation together with database URI", () => {
    const input = "Connect to postgresql://demo:password@localhost:5432/demo.";

    const result = scanAndSanitize(input);

    expect(result.detections[0]?.value).toBe(
      "postgresql://demo:password@localhost:5432/demo.",
    );

    expect(result.sanitizedText).toBe("Connect to [TOKEN_1]");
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

  describe("Layer 1 Security Regression", () => {
    it("rejects IPv4 octets with leading zeros", () => {
      expect(scanAndSanitize("Server 192.168.001.010").detections).toHaveLength(
        0,
      );
    });

    it("rejects IPv4 octets greater than 255", () => {
      expect(scanAndSanitize("Server 192.168.1.256").detections).toHaveLength(
        0,
      );
    });

    it("detects Google API key format", () => {
      const result = scanAndSanitize(`AIza${"A".repeat(35)}`);

      expect(result.detections[0]?.type).toBe("API_KEY");
    });

    it("detects Stripe restricted API key format", () => {
      const result = scanAndSanitize(`rk_live_${"A".repeat(24)}`);

      expect(result.detections[0]?.type).toBe("API_KEY");
    });

    it("detects Twilio API key format", () => {
      const result = scanAndSanitize(`SK${"a".repeat(32)}`);

      expect(result.detections[0]?.type).toBe("API_KEY");
    });

    it("detects SendGrid API key format", () => {
      const result = scanAndSanitize(`SG.${"A".repeat(22)}.${"B".repeat(22)}`);

      expect(result.detections[0]?.type).toBe("API_KEY");
    });

    it("does not detect malformed JWT header JSON", () => {
      const result = scanAndSanitize(
        "eyJub3QtanNvbg.eyJzdWIiOiIxMjMifQ.signature123456",
      );

      expect(result.detections).toHaveLength(0);
    });

    it("does not detect malformed JWT payload JSON", () => {
      const result = scanAndSanitize(
        "eyJhbGciOiJIUzI1NiJ9.bm90LWpzb24.signature123456",
      );

      expect(result.detections).toHaveLength(0);
    });

    it("does not detect JWT with invalid Base64URL segment", () => {
      const result = scanAndSanitize(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcde",
      );

      expect(result.detections).toHaveLength(0);
    });

    it("does not detect JWT without an algorithm", () => {
      const result = scanAndSanitize(
        "eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxMjMifQ.signature123456",
      );

      expect(result.detections).toHaveLength(0);
    });

    it("detects a valid JWT with JSON header and payload", () => {
      const result = scanAndSanitize(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456",
      );

      expect(result.detections[0]?.type).toBe("JWT");
    });

    it("preserves valid punctuation inside database URI credentials", () => {
      const uri = "postgresql://demo:p@ss!word@localhost:5432/demo";

      const result = scanAndSanitize(uri);

      expect(result.detections[0]?.value).toBe(uri);
    });

    it("redacts trailing punctuation after a database URI", () => {
      const input = "Connect postgres://user:secret@localhost:5432/app.";

      const result = scanAndSanitize(input);

      expect(result.detections[0]?.value).toBe(
        "postgres://user:secret@localhost:5432/app.",
      );

      expect(result.sanitizedText).toBe("Connect [TOKEN_1]");
    });

    it("preserves source offsets for prefixed API keys", () => {
      const input = `Key: rk_live_${"A".repeat(24)}`;

      const result = scanAndSanitize(input);
      const detection = result.detections[0]!;

      expect(input.slice(detection.start, detection.end)).toBe(detection.value);
    });

    it("rejects excessive scanner candidates", () => {
      const input = Array.from(
        { length: 10_001 },
        (_, index) => `user${index}@example.com`,
      ).join(" ");

      expect(() => scanAndSanitize(input)).toThrow(
        "Scanner candidate limit exceeded.",
      );
    });

    it("does not modify ordinary text with repeated punctuation", () => {
      const input = "Hello!!! Are you there???";

      expect(scanAndSanitize(input).sanitizedText).toBe(input);
    });
  });
});
