import { toOrdinal } from "../conversion/character-conversion.js";

const UPPER_A = "A".charCodeAt(0);
const UPPER_Z = "Z".charCodeAt(0);
const LOWER_A = "a".charCodeAt(0);
const LOWER_Z = "z".charCodeAt(0);
const ALPHA_LENGTH = 26;

function isUpperAlpha(code: number) {
  return code >= UPPER_A && code <= UPPER_Z;
}

function isLowerAlpha(code: number) {
  return code >= LOWER_A && code <= LOWER_Z;
}

function mod(n: number, m: number): number {
  return ((n % m) + m) % m;
}

function gcd(a: number, b: number): number {
  let x = Math.abs(a);
  let y = Math.abs(b);

  while (y !== 0) {
    const t = y;
    y = x % y;
    x = t;
  }

  return x;
}

/**
 * Returns true if the character is an ASCII letter (A-Z or a-z).
 */
export function isAlpha(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return isUpperAlpha(code) || isLowerAlpha(code);
}

/**
 * Rotates a single letter by the given amount, preserving case.
 * Non-alpha characters are returned unchanged.
 */
export function rotateLetter(ch: string, rot: number): string {
  if (ch.length !== 1) {
    throw new Error("Expected a single character");
  }

  rot %= ALPHA_LENGTH;
  if (rot < 0) {
    rot += ALPHA_LENGTH;
  }

  const code = ch.charCodeAt(0);
  let base: number;
  if (isLowerAlpha(code)) {
    base = LOWER_A;
  } else if (isUpperAlpha(code)) {
    base = UPPER_A;
  } else {
    return ch;
  }

  return String.fromCharCode(((code - base + rot) % ALPHA_LENGTH) + base);
}

function rotateLetterWithKey(
  ch: string,
  key: string,
  keyIndex: number,
  decrypt: boolean,
): string {
  if (key.length === 0) {
    return ch;
  }

  const keyCh = key.charAt(keyIndex % key.length);
  let rot = toOrdinal(keyCh) - 1;

  if (decrypt) {
    rot = -rot;
  }

  return rotateLetter(ch, rot);
}

/**
 * Applies a Caesar rotation to every character in the text.
 */
export function caesarRotate(text: string, rotation: number): string {
  const result: string[] = [];
  for (const ch of text) {
    result.push(rotateLetter(ch, rotation));
  }
  return result.join("");
}

/**
 * Returns all 26 Caesar rotations of the text.
 */
export function caesarRotations(text: string): string[] {
  const rotations: string[] = [];
  for (let i = 0; i < ALPHA_LENGTH; i++) {
    rotations.push(caesarRotate(text, i));
  }
  return rotations;
}

/**
 * Computes the modular multiplicative inverse of `a` modulo `m`.
 * Throws a RangeError if `a` and `m` are not integers, `m` is not positive,
 * or no inverse exists (i.e. `a` and `m` are not coprime).
 */
export function modInverse(a: number, m: number): number {
  if (!Number.isInteger(a) || !Number.isInteger(m)) {
    throw new RangeError("Arguments must be integers");
  }
  if (m <= 0) {
    throw new RangeError("Modulus must be positive");
  }

  let oldR = mod(a, m);
  let r = m;
  let oldS = 1;
  let s = 0;

  while (r !== 0) {
    const quotient = Math.floor(oldR / r);
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }

  if (oldR !== 1) {
    throw new RangeError(`No modular inverse exists for ${a} mod ${m}`);
  }

  return mod(oldS, m);
}

/**
 * Returns true if `a` is a valid Affine cipher multiplicative key
 * (an integer coprime with 26).
 */
export function isValidAffineKey(a: number): boolean {
  return Number.isInteger(a) && gcd(a, ALPHA_LENGTH) === 1;
}

function affineTransform(text: string, a: number, b: number): string {
  const aNorm = mod(a, ALPHA_LENGTH);
  const bNorm = mod(b, ALPHA_LENGTH);
  const result: string[] = [];

  for (const ch of text) {
    const code = ch.charCodeAt(0);
    let base: number;
    if (isLowerAlpha(code)) {
      base = LOWER_A;
    } else if (isUpperAlpha(code)) {
      base = UPPER_A;
    } else {
      result.push(ch);
      continue;
    }

    const x = code - base;
    const encrypted = (aNorm * x + bNorm) % ALPHA_LENGTH;
    result.push(String.fromCharCode(encrypted + base));
  }

  return result.join("");
}

/**
 * Encrypts text using the Affine cipher: E(x) = (ax + b) mod 26.
 * Preserves case and leaves non-alpha characters unchanged.
 * Throws a RangeError if `a` is not coprime with 26 or `b` is not an integer.
 */
export function affineEncrypt(text: string, a: number, b: number): string {
  if (!isValidAffineKey(a)) {
    throw new RangeError(
      `Invalid affine key: ${a} must be coprime with ${ALPHA_LENGTH}`,
    );
  }
  if (!Number.isInteger(b)) {
    throw new RangeError(`Invalid affine shift: ${b} must be an integer`);
  }

  return affineTransform(text, a, b);
}

/**
 * Decrypts text using the Affine cipher: D(x) = a⁻¹(x - b) mod 26.
 * Preserves case and leaves non-alpha characters unchanged.
 * Throws a RangeError if `a` is not coprime with 26 or `b` is not an integer.
 */
export function affineDecrypt(text: string, a: number, b: number): string {
  if (!isValidAffineKey(a)) {
    throw new RangeError(
      `Invalid affine key: ${a} must be coprime with ${ALPHA_LENGTH}`,
    );
  }
  if (!Number.isInteger(b)) {
    throw new RangeError(`Invalid affine shift: ${b} must be an integer`);
  }

  const aInv = modInverse(a, ALPHA_LENGTH);
  const bNorm = mod(b, ALPHA_LENGTH);
  return affineTransform(text, aInv, mod(-aInv * bNorm, ALPHA_LENGTH));
}

/**
 * Encrypts text using the Vigenère cipher with the given key.
 */
export function vigenereEncrypt(text: string, key: string): string {
  const result: string[] = [];
  let keyIndex = 0;

  for (const ch of text) {
    if (isAlpha(ch)) {
      result.push(rotateLetterWithKey(ch, key, keyIndex++, false));
    } else {
      result.push(ch);
    }
  }

  return result.join("");
}

/**
 * Decrypts text using the Vigenère cipher with the given key.
 */
export function vigenereDecrypt(text: string, key: string): string {
  const result: string[] = [];
  let keyIndex = 0;

  for (const ch of text) {
    if (isAlpha(ch)) {
      result.push(rotateLetterWithKey(ch, key, keyIndex++, true));
    } else {
      result.push(ch);
    }
  }

  return result.join("");
}

/**
 * Encrypts text using the Autokey cipher with the given key.
 */
export function autokeyEncrypt(text: string, key: string): string {
  if (key.length < 1) {
    return text;
  }

  const result: string[] = [];
  let keyIndex = 0;
  let fullKey = key;

  for (const ch of text) {
    if (isAlpha(ch)) {
      result.push(rotateLetterWithKey(ch, fullKey, keyIndex++, false));
      fullKey += ch;
    } else {
      result.push(ch);
    }
  }

  return result.join("");
}

/**
 * Decrypts text using the Autokey cipher with the given key.
 */
export function autokeyDecrypt(text: string, key: string): string {
  if (key.length < 1) {
    return text;
  }

  const result: string[] = [];
  let keyIndex = 0;
  let fullKey = key;

  for (const ch of text) {
    if (isAlpha(ch)) {
      const currentLetter = rotateLetterWithKey(ch, fullKey, keyIndex++, true);
      result.push(currentLetter);
      fullKey += currentLetter;
    } else {
      result.push(ch);
    }
  }

  return result.join("");
}
