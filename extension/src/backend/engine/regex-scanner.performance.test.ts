import { describe, expect, it } from "vitest";
import { scanAndSanitize } from "./regex-scanner";

const normalPrompt = `
Please help me analyze this application architecture.
We use React, TypeScript, PostgreSQL and Redis.
Our server address is 192.168.1.10.
Contact the administrator at john@example.com.
${"This is ordinary application documentation. ".repeat(80)}
`;

const secretHeavyPrompt = `
Email: john@example.com
Server: 192.168.1.10
Card: 4111111111111111
API: sk-1234567890abcdefghijkl
Database: postgresql://demo:password@localhost:5432/demo
${"Review the security configuration carefully. ".repeat(40)}
`;

const largePrompt = "Normal application documentation. ".repeat(3000);

function benchmark(
  input: string,
  iterations = 200,
): {
  averageMs: number;
  medianMs: number;
  maxMs: number;
} {
  for (let i = 0; i < 20; i++) {
    scanAndSanitize(input);
  }

  const measurements: number[] = [];

  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    scanAndSanitize(input);
    measurements.push(performance.now() - start);
  }

  measurements.sort((a, b) => a - b);

  return {
    averageMs:
      measurements.reduce((sum, value) => sum + value, 0) / measurements.length,
    medianMs: measurements[Math.floor(measurements.length / 2)]!,
    maxMs: measurements[measurements.length - 1]!,
  };
}

describe("Layer 1 Scanner Performance", () => {
  it("benchmarks normal prompts", () => {
    const result = benchmark(normalPrompt);

    console.info("[Layer 1] Normal prompt:", result);

    expect(result.medianMs).toBeGreaterThan(0);
    expect(result.medianMs).toBeLessThan(5);
  });

  it("benchmarks secret-heavy prompts", () => {
    const result = benchmark(secretHeavyPrompt);

    console.info("[Layer 1] Secret-heavy prompt:", result);

    expect(result.medianMs).toBeGreaterThan(0);
  });

  it("benchmarks large prompts", () => {
    const result = benchmark(largePrompt);

    console.info("[Layer 1] Large prompt:", result);

    expect(result.medianMs).toBeGreaterThan(0);
  });
});
