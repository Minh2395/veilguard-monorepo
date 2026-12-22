/**
 * Validates a payment card number using the Luhn algorithm.
 * Formatting characters such as spaces and hyphens are ignored.
 */
export function passesLuhnCheck(value: string): boolean {
  const digits = value.replace(/\D/g, "");

  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }

  let sum = 0;
  let doubleDigit = false;

  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);

    if (doubleDigit) {
      digit *= 2;

      if (digit > 9) {
        digit -= 9;
      }
    }

    sum += digit;
    doubleDigit = !doubleDigit;
  }

  return sum % 10 === 0;
}
