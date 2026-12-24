// Creates passcodes in the browser.

export type PasscodeKind = "screen_time_passcode" | "administrator_password";

export type FillRandom = (words: Uint32Array<ArrayBuffer>) => void;

const DIGITS = "0123456789";
const PIN_LENGTH = 4;

// No l, i, o, 0 or 1, which are easy to confuse when typing them from another screen.
const PASSWORD_CHARACTERS = "abcdefghijklmnopqrstuvwxyz0123456789".replace(/[ilo01]/g, "");
const PASSWORD_GROUPS = 6;
const GROUP_LENGTH = 4;

const fillRandom: FillRandom = (words) => {
  crypto.getRandomValues(words);
};

// Taking the remainder of any 32-bit number would favour low values, so numbers above the last full
// multiple are drawn again.
export function randomBelow(limit: number, fill: FillRandom = fillRandom): number {
  if (!Number.isInteger(limit) || limit < 1 || limit > 2 ** 32) {
    throw new RangeError("limit must be a whole number from 1 to 2^32");
  }
  const usable = 2 ** 32 - (2 ** 32 % limit);
  const words = new Uint32Array(1);
  let value: number;
  do {
    fill(words);
    value = words[0] ?? usable;
  } while (value >= usable);
  return value % limit;
}

function randomText(characters: string, length: number, fill: FillRandom): string {
  return Array.from({ length }, () => characters.charAt(randomBelow(characters.length, fill))).join("");
}

export function createPasscode(kind: PasscodeKind, fill: FillRandom = fillRandom): string {
  if (kind === "screen_time_passcode") {
    return randomText(DIGITS, PIN_LENGTH, fill);
  }
  const groups = () =>
    Array.from({ length: PASSWORD_GROUPS }, () =>
      randomText(PASSWORD_CHARACTERS, GROUP_LENGTH, fill)
    ).join("-");
  let password = groups();
  while (!/[a-z]/.test(password) || !/[0-9]/.test(password)) {
    password = groups();
  }
  return password;
}
