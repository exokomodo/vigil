// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// "Ask my ally to get in touch": what the daemon can answer, and what the block page says about it. The daemon sends a
// fixed message, so nothing here knows a search or a website. The answers are those of
// crates/vigil-daemon/src/ally_requests.rs.

/** `ask` is a press of the button. `status` only asks what became of the last request, and sends nothing. */
export type AllyQuestion = "ask" | "status";

const STATES = ["none", "waiting", "sent", "refused", "unavailable"] as const;

export interface AllyAnswer {
  state: (typeof STATES)[number];
  /** When the last request was made, in Unix seconds. */
  asked_at: number | null;
  /** Whether this very question made it. */
  is_new: boolean;
}

/**
 * `null` if the daemon was not asked, so that nothing was sent. `"unknown"` if it was, and gave no answer that can be
 * understood. A request may be on its way then.
 */
export type AllyReply = AllyAnswer | "unknown" | null;

/** `GAP_SECS` in crates/vigil-daemon/src/ally_requests.rs. */
const GAP_SECS = 1_800;

/** The answer in `message`, or `"unknown"`. */
export function readAllyAnswer(message: unknown): AllyAnswer | "unknown" {
  const { state, asked_at, is_new } = (message ?? {}) as Partial<Record<keyof AllyAnswer, unknown>>;
  const known = STATES.find((name) => name === state);
  if (known === undefined || typeof is_new !== "boolean") return "unknown";
  if (known === "none" || known === "unavailable") return { state: known, asked_at: null, is_new: false };
  return Number.isSafeInteger(asked_at) ? { state: known, asked_at: asked_at as number, is_new } : "unknown";
}

export interface AllyWords {
  /** The first words, which stand out. Empty if there is nothing to say. */
  lead: string;
  text: string;
  /** Whether the person can press the button now. */
  offersButton: boolean;
}

/** `seconds` in words, with the date if that is not the day of `now`. */
export function timeOf(seconds: number, now: Date): string {
  const time = new Date(seconds * 1_000);
  const clock = { hour: "numeric", minute: "2-digit" } as const;
  return time.toDateString() === now.toDateString()
    ? `at ${time.toLocaleTimeString(undefined, clock)}`
    : `on ${time.toLocaleString(undefined, { month: "short", day: "numeric", ...clock })}`;
}

const NOTHING: AllyWords = { lead: "", text: "", offersButton: true };

const NOT_KNOWN: AllyWords = {
  lead: "Vigil doesn't know whether that worked.",
  text: "Your ally may not have it. Please write or call.",
  offersButton: false,
};

const NOT_NOW: AllyWords = {
  lead: "Vigil can't ask for you right now.",
  text: "Nothing was sent or saved. You can still write to somebody yourself.",
  offersButton: true,
};

/** What the page says about the last request, or null if it has to leave out the button and all about it. */
export function wordsForStatus(reply: AllyReply, now: Date): AllyWords | null {
  if (reply === null) return null;
  // A press gets an answer of its own.
  if (reply === "unknown") return NOTHING;
  const { state, asked_at } = reply;
  if (state === "unavailable") return null;
  if (state === "none" || asked_at === null) return NOTHING;
  const asked = timeOf(asked_at, now);
  switch (state) {
    case "waiting":
      return {
        lead: `You asked ${asked}, and it is not sent yet.`,
        text: "It goes out by itself once Vigil reaches the server. Your ally does not know yet.",
        offersButton: false,
      };
    case "refused":
      return {
        lead: `You asked ${asked}, but it did not reach your ally.`,
        text: "Please write or call.",
        offersButton: false,
      };
    case "sent":
      return Math.abs(now.getTime() / 1_000 - asked_at) < GAP_SECS
        ? {
            lead: `You asked ${asked}.`,
            text:
              "It is where your ally can see it. Vigil can't tell whether they have read it. " +
              "You can ask again half an hour after that.",
            offersButton: false,
          }
        : { lead: "", text: `You last asked ${asked}.`, offersButton: true };
  }
}

/** What the page says after a press of the button. */
export function wordsForPress(reply: AllyReply, now: Date): AllyWords {
  if (reply === "unknown") return NOT_KNOWN;
  if (reply?.is_new) {
    switch (reply.state) {
      case "sent":
        return {
          lead: "Your request was sent.",
          text:
            "It is where your ally can see it. Vigil can't tell when they will read it. " +
            "If you need somebody right now, write or call too.",
          offersButton: false,
        };
      case "waiting":
        return {
          lead: "Vigil will send this later.",
          text:
            "It can't reach the server right now. Your request is saved on this computer and goes out by itself. " +
            "Your ally does not know yet, so write or call if you can.",
          offersButton: false,
        };
      case "refused":
        return {
          lead: "This did not reach your ally.",
          text:
            "The Vigil server did not take it. Vigil will try again, but please don't wait for that. " +
            "Write or call instead.",
          offersButton: false,
        };
    }
  }
  const last = wordsForStatus(reply, now);
  // The daemon made no request, and the last one does not say why. It may keep too many already.
  return last === null || last.offersButton ? NOT_NOW : last;
}
