// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What `blocked.html` says when somebody searched for something that people get help for, or opened a page that labels
// itself as adult. It should read like a friend who steps in: no blame, no counting, and never the words of the search.
// The ally can choose direct words instead, which are those of every other block page. Whether anybody hears about it is
// in findings.ts, and is the same with both.

import { helpFor } from "./help.js";
import { promptIn, wordsIn, type Prompt } from "./interrupts.js";

/** What the prompt does on the block page, whichever words it has. */
export interface PagePrompt {
  /** Whether writing to somebody comes before everything else. */
  messageFirst: boolean;
  /** How long the page waits with the reader. Waiting opens nothing. */
  waitSecs: number | null;
  /** What stays closed: "search" or "page". */
  what: "search" | "page";
}

export interface KindWords extends PagePrompt {
  title: string;
  text: readonly string[];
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

/**
 * The same for a page that labels itself as adult. They say why, because the reader may not have known. Unless the ally
 * signed that such a page goes through the prompts, it has the first words every time.
 */
const ADULT_WORDS: Readonly<Record<Prompt, { title: string; text: readonly string[] }>> = {
  pause: {
    title: "Let's take a second.",
    text: [
      "This page says that it is for adults, so it stays closed in this browser. Nothing bad has happened.",
      "What would help right now?",
    ],
  },
  delay: {
    title: "A rough moment?",
    text: [
      "Get up, drink some water, look out of a window. This page waits here with you.",
      "The page you opened says that it is for adults, so it stays closed after the wait too.",
    ],
  },
  ally_prompt: {
    title: "You don't have to do this alone.",
    text: [
      "Would you like to write to somebody you trust? A few words are enough.",
      "The page you opened says that it is for adults, so it stays closed.",
    ],
  },
  block: {
    title: "This stays closed.",
    text: [
      "This page says that it is for adults. Keeping such pages closed is what you wanted Vigil for, and you can leave now.",
      "If it is hard right now, you don't have to be alone with it.",
    ],
  },
};

/** What the prompt for the block page at `address` does, or null if the block is about something else. */
export function pagePrompt(address: URLSearchParams): PagePrompt | null {
  if (helpFor(address.get("reason"), address.get("detail")).length === 0) {
    return null;
  }
  const { prompt, waitSecs } = promptIn(address);
  const what = address.get("reason") === "adult_label" ? "page" : "search";
  return { messageFirst: prompt === "ally_prompt", waitSecs: prompt === "delay" ? waitSecs : null, what };
}

/** The kind words for the block page at `address`, or null if the ally chose direct ones or the block is about something else. */
export function kindWords(address: URLSearchParams): KindWords | null {
  const shown = pagePrompt(address);
  if (shown === null || wordsIn(address) !== "kind") {
    return null;
  }
  const { prompt } = promptIn(address);
  return { ...(shown.what === "page" ? ADULT_WORDS : WORDS)[prompt], ...shown };
}

/** `secs` as the time that is left, such as 1:05. */
export function timeLeft(secs: number): string {
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
}
