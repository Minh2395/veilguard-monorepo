/**
 * Calculates Shannon entropy for a string.
 * Higher entropy generally indicates more randomness.
 */
export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }

  const frequencies = new Map<string, number>();

  for (const character of value) {
    frequencies.set(character, (frequencies.get(character) ?? 0) + 1);
  }

  let entropy = 0;

  for (const frequency of frequencies.values()) {
    const probability = frequency / value.length;
    entropy -= probability * Math.log2(probability);
  }

  return entropy;
}

/**
 * Heuristic detection for high-entropy credentials.
 * This is a signal, not proof that a value is a secret.
 */
export function isHighEntropySecret(
  value: string,
  minimumLength = 24,
  minimumEntropy = 3.5,
): boolean {
  if (value.length < minimumLength) {
    return false;
  }

  if (!/[a-z]/.test(value)) {
    return false;
  }

  if (!/[A-Z0-9]/.test(value)) {
    return false;
  }

  if (!/^[A-Za-z0-9_\-./+=]+$/.test(value)) {
    return false;
  }

  return calculateShannonEntropy(value) >= minimumEntropy;
}
