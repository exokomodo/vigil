// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// "Ask for this site": what the daemon can answer, and what the block page says about it. The answers are those of
// crates/vigil-daemon/src/site_requests.rs. A request opens nothing. Only what the ally signs does.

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

export interface SiteAnswer {
  state: (typeof STATES)[number];
  /** What is asked for, such as `*.example.com` for a site with everything under it. */
  site: string | null;
  /** When it was asked for, in Unix seconds. Only for a request that was made. */
  asked_at: number | null;
  /** Whether this very question made the request. */
  is_new: boolean;
}

/**
 * `null` if the daemon was not asked, so that nothing was sent. `"unknown"` if it was, and gave no answer that can be
 * understood. A request may be on its way then.
 */
export type SiteReply = SiteAnswer | "unknown" | null;

/** The answer in `message`, or `"unknown"`. */
export function readSiteAnswer(message: unknown): SiteAnswer | "unknown" {
  const { state, site, asked_at, is_new } = (message ?? {}) as Partial<Record<keyof SiteAnswer, unknown>>;
  const known = STATES.find((name) => name === state);
  if (known === undefined || typeof is_new !== "boolean") return "unknown";
  const name = typeof site === "string" ? site : null;
  if (known !== "waiting" && known !== "sent" && known !== "refused") {
    return { state: known, site: name, asked_at: null, is_new: false };
  }
  return Number.isSafeInteger(asked_at) ? { state: known, site: name, asked_at: asked_at as number, is_new } : "unknown";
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
      return {
        lead: `You asked ${asked}.`,
        text:
          "It is where your ally can see it. This page can't tell what they answered. " +
          "The site stays blocked unless they approve it. If they have, open it again.",
        offersButton: false,
      };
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
