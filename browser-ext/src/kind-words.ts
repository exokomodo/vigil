// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What `blocked.html` says when somebody searched for something that people get help for. It should read like a friend
// who steps in: no blame, no counting, and never the words of the search.

import { helpFor } from "./help.js";
import type { Moment } from "./moments.js";

export interface KindWords {
  title: string;
  text: readonly string[];
  /** Whether writing to somebody comes before everything else. */
  messageFirst: boolean;
}

const WORDS: Readonly<Record<Moment, KindWords>> = {
  1: {
    title: "Let's take a second.",
    text: [
      "This search stays closed in this browser. Nothing bad has happened, and Vigil has not told anybody.",
      "What would help right now?",
    ],
    messageFirst: false,
  },
  2: {
    title: "Still a rough moment?",
    text: [
      "Get up, drink some water, look out of a window. There is no hurry.",
      "This search stays closed, and Vigil has not told anybody.",
    ],
    messageFirst: false,
  },
  3: {
    title: "You don't have to do this alone.",
    text: [
      "Would you like to write to somebody you trust? A few words are enough.",
      "This search stays closed, and Vigil has not told anybody.",
    ],
    messageFirst: true,
  },
};

/** The words for a block with this reason and detail, or null if it is about something else. */
export function kindWords(reason: string | null, detail: string | null, moment: string | null): KindWords | null {
  if (helpFor(reason, detail).length === 0) {
    return null;
  }
  // From the address of the block page, which can hold anything.
  return WORDS[moment === "2" ? 2 : moment === "3" ? 3 : 1];
}
