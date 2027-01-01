// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// "Ask for this site": what the daemon can answer, and what the block page says about it. The answers are those of
// crates/vigil-daemon/src/site_requests.rs. A request opens nothing. Only what the ally signs does, so the daemon calls a
// request approved only once it has verified their grant, and the page opens the site only with a grant that this
// extension verified too.

import { timeOf, type AllyWords } from "./ask-ally.js";

/** `MAX_SITE_REASON_CHARS` in crates/vigil-daemon/src/site_requests.rs. */
export const MAX_REASON_LENGTH = 500;

const STATES = [
  "none",
  "waiting",
  "sent",
  "refused",
  "too_many",
  "bad_reason",
  "not_askable",
  "unavailable",
] as const;

/** `SiteDecision` in crates/vigil-daemon/src/site_requests.rs: what the ally answered, as far as the daemon can tell. */
const DECISIONS = ["waiting", "approved", "approval_missing", "refused", "expired", "over", "unknown"] as const;
export type SiteDecision = (typeof DECISIONS)[number];

export interface SiteAnswer {
  state: (typeof STATES)[number];
  /** What is asked for, such as `*.example.com` for a site with everything under it. */
  site: string | null;
  /** When it was asked for, in Unix seconds. Only for a request that was made. */
  asked_at: number | null;
  /** Whether this very question made the request. */
  is_new: boolean;
  /**
   * What the ally answered, only for a request that the server has. `null` from a daemon that does not say, which is then
   * as little known as `"unknown"`.
   */
  decision?: SiteDecision | null;
  /** When an approval begins, if it has not begun, in Unix seconds. */
  opens_at?: number | null;
  /** When an approval ends, in Unix seconds. */
  open_until?: number | null;
}

/** How often the block page looks again while the ally may still answer, in milliseconds. */
export const LOOK_AGAIN_MS = 30_000;

/**
 * `null` if the daemon was not asked, so that nothing was sent. `"unknown"` if it was, and gave no answer that can be
 * understood. A request may be on its way then.
 */
export type SiteReply = SiteAnswer | "unknown" | null;

/** A time in Unix seconds, or null if there is none or it makes no sense. */
function timeIn(value: unknown): number | null {
  return Number.isSafeInteger(value) && (value as number) >= 0 ? (value as number) : null;
}

/** The answer in `message`, or `"unknown"`. */
export function readSiteAnswer(message: unknown): SiteAnswer | "unknown" {
  const { state, site, asked_at, is_new, decision, opens_at, open_until } = (message ?? {}) as Partial<
    Record<keyof SiteAnswer, unknown>
  >;
  const known = STATES.find((name) => name === state);
  if (known === undefined || typeof is_new !== "boolean") return "unknown";
  const name = typeof site === "string" ? site : null;
  if (known !== "waiting" && known !== "sent" && known !== "refused") {
    return { state: known, site: name, asked_at: null, is_new: false };
  }
  if (!Number.isSafeInteger(asked_at)) return "unknown";
  const answer: SiteAnswer = { state: known, site: name, asked_at: asked_at as number, is_new };
  if (known !== "sent" || decision === undefined || decision === null) return answer;
  const said = DECISIONS.find((name) => name === decision) ?? "unknown";
  const until = timeIn(open_until);
  // An approval without an end that makes sense is none that can be told.
  if (said === "approved" && until === null) return { ...answer, decision: "unknown" };
  return said === "approved" ? { ...answer, decision: said, opens_at: timeIn(opens_at), open_until: until } : { ...answer, decision: said };
}

/**
 * Whether the page looks again: while the ally may still answer, while the daemon may yet hear what they did, and while
 * the daemon cannot be asked.
 */
export function mayChange(reply: SiteReply): boolean {
  if (reply === null || reply === "unknown" || reply.state === "waiting") return true;
  const { decision } = reply;
  return reply.state === "sent" && (decision === "waiting" || decision === "approval_missing" || decision === "unknown");
}

/** What the page says when it looks again and Vigil does not answer. The request is still where it was. */
export const NOT_TOLD: AllyWords = {
  lead: "Vigil can't tell right now what became of your request.",
  text:
    "Vigil on this computer may not be running, or this browser lost its connection to it. " +
    "The site stays blocked unless your ally approves it. This page looks again by itself while it stays open.",
  offersButton: false,
};

/**
 * Whether the daemon says that the ally approved the site and that it has their grant, so that the page offers to open it.
 * The background script opens it only with a grant that this extension verified too.
 */
export function isApproved(reply: SiteReply, now: Date): boolean {
  if (reply === null || reply === "unknown" || reply.decision !== "approved") return false;
  const secs = now.getTime() / 1_000;
  return (reply.opens_at ?? 0) <= secs && secs <= (reply.open_until ?? 0);
}

/** `site` in words, or null if the daemon named none. */
export function siteInWords({ site }: SiteAnswer): string | null {
  return site?.startsWith("*.") ? `${site.slice(2)} and everything under it` : site;
}

/** `reason` as the daemon can read it, or null if it is no reason. */
export function usableReason(reason: unknown): string | null {
  if (typeof reason !== "string" || reason.trim() === "" || reason.length > MAX_REASON_LENGTH) return null;
  // Half of a character would make the whole message unreadable.
  return reason.replace(/\p{Surrogate}/gu, "\uFFFD");
}

export const REASON_MISSING: AllyWords = {
  lead: "Write why you need it.",
  text: "Your ally decides by your reason. Nothing was sent.",
  offersButton: true,
};

const NOTHING: AllyWords = { lead: "", text: "", offersButton: true };

const NOT_NOW: AllyWords = {
  lead: "Vigil can't ask for you right now.",
  text: "Nothing was sent or saved. You can still write to your ally yourself.",
  offersButton: true,
};

/** What the page says about the last request for this site, or null if it has to leave out the button and all about it. */
export function siteWordsForStatus(reply: SiteReply, now: Date): AllyWords | null {
  if (reply === null || reply === "unknown") return null;
  if (reply.state === "none") return NOTHING;
  if (reply.asked_at === null) return null;
  const asked = timeOf(reply.asked_at, now);
  switch (reply.state) {
    case "waiting":
      return {
        lead: `You asked ${asked}, and it is not sent yet.`,
        text: "It goes out by itself once Vigil reaches the server. Your ally does not know yet.",
        offersButton: false,
      };
    case "sent":
      return wordsForDecision(reply, asked, now);
    case "refused":
      return {
        lead: `You asked ${asked}, but it did not reach your ally.`,
        text: "The Vigil server did not take it. You can try again, or write or call.",
        offersButton: true,
      };
    default:
      return null;
  }
}

const LOOKS_AGAIN = "This page looks again by itself while it stays open.";

/** What the page says about a request that the server has, by what the ally answered. */
function wordsForDecision(reply: SiteAnswer, asked: string, now: Date): AllyWords {
  const shut = (lead: string, text: string): AllyWords => ({ lead, text, offersButton: false });
  const askAgain = "You can ask again a day after you asked, or write or call.";
  switch (reply.decision) {
    case undefined:
    case null:
      // A daemon from before it could say.
      return shut(
        `You asked ${asked}.`,
        "It is where your ally can see it. This page can't tell what they answered. " +
          "The site stays blocked unless they approve it. If they have, open it again.",
      );
    case "waiting":
      return shut(`You asked ${asked}. Your ally has not answered yet.`, `The site stays blocked unless they approve it. ${LOOKS_AGAIN}`);
    case "approval_missing":
      return shut(
        "Your ally approved it.",
        `Their signed approval has not reached this computer yet, so the site stays blocked for now. ${LOOKS_AGAIN}`,
      );
    case "approved": {
      const until = timeOf(reply.open_until ?? 0, now);
      if (isApproved(reply, now)) {
        return shut("Your ally approved it.", `Vigil on this computer checked their signature. The site is open, and the approval ends ${until}.`);
      }
      const from = reply.opens_at === null || reply.opens_at === undefined ? null : timeOf(reply.opens_at, now);
      return shut("Your ally approved it.", from === null ? `The approval ended ${until}.` : `The site opens ${from}. The approval ends ${until}.`);
    }
    case "refused":
      return shut("Your ally said no.", `The site stays blocked. ${askAgain}`);
    case "expired":
      return shut("Your ally did not answer in time.", `The site stays blocked. ${askAgain}`);
    case "over":
      return shut("Your ally approved it, and that approval is over.", `The site is blocked again. ${askAgain}`);
    case "unknown":
      return shut(
        `You asked ${asked}. Vigil can't tell right now what your ally answered.`,
        `The Vigil server may be out of reach. The site stays blocked unless they approve it. ${LOOKS_AGAIN}`,
      );
  }
}

/** What the page says after a press of "Open the site" that opened nothing. */
export const STILL_BLOCKED: AllyWords = {
  lead: "Vigil can't open the site yet.",
  text: "This browser has not verified the signed approval of your ally, or it has ended. Check again in a minute.",
  offersButton: false,
};

/** What the page says after a press of the button. */
export function siteWordsForPress(reply: SiteReply, now: Date): AllyWords {
  if (reply === null) return NOT_NOW;
  if (reply === "unknown") {
    return {
      lead: "Vigil doesn't know whether that worked.",
      text: "Your ally may not have it. Open this site again later to see, or write or call.",
      offersButton: false,
    };
  }
  switch (reply.state) {
    case "sent":
    case "waiting":
    case "refused":
      return (reply.is_new ? NEW[reply.state] : siteWordsForStatus(reply, now)) ?? NOT_NOW;
    case "too_many":
      return {
        lead: "Those are too many requests for now.",
        text:
          "Nothing was sent. Your ally can get 10 an hour from you, and those that still wait count too. " +
          "Try again in an hour, or write or call.",
        offersButton: true,
      };
    case "bad_reason":
      return {
        lead: "Vigil can't send this reason.",
        text: `Nothing was sent. Use your own words, at most ${MAX_REASON_LENGTH} characters, and no signing key.`,
        offersButton: true,
      };
    case "not_askable":
      return {
        lead: "Vigil can't ask for this site any more.",
        text: "Nothing was sent. The rules may have changed since. Open the site again to see.",
        offersButton: false,
      };
    case "none":
    case "unavailable":
      return NOT_NOW;
  }
}

const NEW: Readonly<Record<"sent" | "waiting" | "refused", AllyWords>> = {
  sent: {
    lead: "Your request was sent.",
    text:
      "It is where your ally can see it. Vigil can't tell when they will read it. " +
      "The site stays blocked unless they approve it.",
    offersButton: false,
  },
  waiting: {
    lead: "Vigil will send this later.",
    text:
      "It can't reach the server right now. Your request is saved on this computer and goes out by itself. " +
      "Your ally does not know yet.",
    offersButton: false,
  },
  refused: {
    lead: "This did not reach your ally.",
    text: "The Vigil server did not take it, and Vigil does not try again by itself. Write or call instead.",
    offersButton: true,
  },
};
