// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What `blocked.html` says when somebody searched for something that people get help for, or opened a page that labels
// itself as adult. It should read like a friend who steps in: no blame, no counting, and never the words of the search.
// Whether anybody hears about it is in findings.ts.

import { helpFor } from "./help.js";
import { promptIn, type Prompt } from "./interrupts.js";

export interface KindWords {
  title: string;
  text: readonly string[];
  /** Whether writing to somebody comes before everything else. */
  messageFirst: boolean;
  /** How long the page waits with the reader. Waiting opens nothing. */
  waitSecs: number | null;
}

const WORDS: Readonly<Record<Prompt, { title: string; text: readonly string[] }>> = {
  pause: {
    title: "Let's take a second.",
    text: [
      "This search stays closed in this browser. Nothing bad has happened.",
      "What would help right now?",
    ],
  },
  delay: {
    title: "A rough moment?",
    text: [
      "Get up, drink some water, look out of a window. This page waits here with you.",
      "This search stays closed after the wait too.",
    ],
  },
  ally_prompt: {
    title: "You don't have to do this alone.",
    text: [
      "Would you like to write to somebody you trust? A few words are enough.",
      "This search stays closed.",
    ],
  },
  block: {
    title: "This stays closed.",
    text: [
      "That is what you wanted Vigil for, and you can leave this page now.",
      "If it is hard right now, you don't have to be alone with it.",
    ],
  },
};

/** Such a page does not count, so it has these words every time. They say why, because the reader may not have known. */
const ADULT_PAGE: KindWords = {
  title: "Let's take a second.",
  text: [
    "This page says that it is for adults, so it stays closed in this browser. Nothing bad has happened.",
    "What would help right now?",
  ],
  messageFirst: false,
  waitSecs: null,
};

/** The words for the block page at `address`, or null if the block is about something else. */
export function kindWords(address: URLSearchParams): KindWords | null {
  if (helpFor(address.get("reason"), address.get("detail")).length === 0) {
    return null;
  }
  if (address.get("reason") === "adult_label") {
    return ADULT_PAGE;
  }
  const { prompt, waitSecs } = promptIn(address);
  return { ...WORDS[prompt], messageFirst: prompt === "ally_prompt", waitSecs: prompt === "delay" ? waitSecs : null };
}

/** `secs` as the time that is left, such as 1:05. */
export function timeLeft(secs: number): string {
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
}
