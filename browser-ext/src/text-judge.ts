// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Whether the text of a web page is that of an adult website. This is crates/vigil-core/src/text_judge.rs, and both are
// tested with crates/vigil-core/testdata/text_judge_kat.json. Nothing uses it yet. docs/text-judge.md says how often it
// is wrong. Do not log or report the text, or anything taken from it: only the verdict may leave this file.

import type { FindingCategory } from "./findings.js";
import { CATEGORY, RULES, TERMS } from "./page-words.js";

/** How much of a page is judged at most, in characters. */
export const MAX_CHARS = 20_000;

export interface PageText {
  title: string;
  headings: string;
  text: string;
}

export interface TextVerdict {
  category: FindingCategory;
  /** How clear it is, from 50 to 100. This is a rank and not a probability. */
  confidence_percent: number;
}

/** The weights of single words, and of pairs with a space between the words. */
const WEIGHTS: ReadonlyMap<string, number> = new Map(
  TERMS.flatMap(([weight, terms]) => terms.split(",").map((term): [string, number] => [term.trim(), weight])),
);
/** The first words of pairs, so that most words need no second look. */
const FIRST_WORDS: ReadonlySet<string> = new Set(
  [...WEIGHTS.keys()].filter((term) => term.includes(" ")).map((term) => term.slice(0, term.indexOf(" "))),
);

/**
 * Judges the first `MAX_CHARS` characters of the title, the headings and the text together. `null` if the page is not
 * known to be of any kind, which does not mean that it is harmless.
 *
 * Whether the page may be read at all is for page-gate.ts to say, before this.
 */
export function judgePageText(page: PageText): TextVerdict | null {
  let left = MAX_CHARS;
  let count = 0;
  let sum = 0;
  const strong = new Set<string>();
  const add = (term: string): void => {
    const weight = WEIGHTS.get(term) ?? 0;
    sum += weight;
    if (weight >= RULES.strong_weight) strong.add(term);
  };
  for (const part of [page.title, page.headings, page.text]) {
    const first = firstChars(part, left);
    left = first.left;
    let before = "";
    for (const [word] of toSmallLetters(first.text).matchAll(/[\p{Alphabetic}\p{N}]+/gu)) {
      count += 1;
      add(word);
      if (FIRST_WORDS.has(before)) add(`${before} ${word}`);
      before = word;
    }
  }
  if (count < RULES.min_words) return null;
  const byVariety = percentBetween(strong.size, RULES.different_words);
  const bySum = percentBetween(Math.trunc((sum * 1000) / count), RULES.sum_per_thousand);
  if (byVariety === null || bySum === null) return null;
  return { category: CATEGORY, confidence_percent: Math.min(byVariety, bySum) };
}

/** 50 at `low`, 100 from `high` on, and nothing below `low`. */
function percentBetween(value: number, [low, high]: readonly [number, number]): number | null {
  const above = Math.min(value, high) - low;
  return above < 0 ? null : 50 + Math.trunc((above * 50) / (high - low));
}

/**
 * The first `most` characters of `part`, and how many more may follow. A word that is cut off is left out, because half
 * of it can be another word.
 */
function firstChars(part: string, most: number): { text: string; left: number } {
  let left = most;
  let end = 0;
  // A character outside the basic plane takes two places in a string and is one character in Rust.
  for (; left > 0 && end < part.length; left -= 1) end += (part.codePointAt(end) ?? 0) > 0xffff ? 2 : 1;
  const isCut = end < part.length && startsWithWord(part, end);
  if (isCut) while (end > 0 && startsWithWord(part, end - 1)) end -= 1;
  return { text: part.slice(0, end), left };
}

/** Whether a letter or digit begins at `at`, or is there already. */
function startsWithWord(text: string, at: number): boolean {
  const code = text.charCodeAt(at);
  const isSecondHalf = code >= 0xdc00 && code <= 0xdfff && at > 0;
  return /^[\p{Alphabetic}\p{N}]/u.test(text.slice(isSecondHalf ? at - 1 : at, at + (isSecondHalf ? 1 : 2)));
}

/** Changes only the letters of ASCII, as Rust does. */
function toSmallLetters(text: string): string {
  return text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
}
