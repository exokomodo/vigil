// Says whether a device has the grant that approved a request. The server knows only what the device did with its own
// signed requests, so a missing record is shown as "not yet" or as unknown, and never as done.

import { type RequestedAccess } from "./grant-text.js";
import { escapeHtml, localTime, scopeWordsHtml, timeHtml } from "./readable.js";
import { dayText } from "./record-views.js";

export interface AllowedScope {
  type: string;
  value?: string;
}

export interface GrantedAccess {
  // What the approval allowed, or null if the server cannot read it.
  scope: AllowedScope | null;
  not_before: number;
  expires_at: number;
  // Whether it ends after one use, or null if the server cannot read the signed grant.
  one_use: boolean | null;
  // Whether that use has begun, or null if nobody can tell, and the UTC day on which it ends.
  use_state: "not_begun" | "begun" | null;
  use_ends_day: number | null;
  // When the device first fetched the grant, and when it reported that it does not apply it.
  fetched_at: number | null;
  refused_at: number | null;
}

export interface RunningApproval {
  request: RequestedAccess & { resolved_at: number | null };
  granted: GrantedAccess;
}

export interface Pickup {
  label: string;
  tone: "badge-ok" | "badge-info" | "badge-warn" | "badge-bad";
  text: string;
}

/** The scope as the functions that put it into words take it. */
export function scopeCode({ type, value }: AllowedScope): string {
  return value === undefined ? type : `${type}:${value}`;
}

// `SINGLE_USE_SECS` in crates/vigil-core/src/grant_use.rs is the hour.
export const ONE_USE = "It begins the first time it is needed and lasts an hour at most.";

// What the user sees of the use of their own approval: when it ends, or null if only the day is known.
export interface OwnUse {
  endsAt: number | null;
}

function useText({ use_state, use_ends_day, refused_at }: GrantedAccess, over: boolean, nowSecs: number, own?: OwnUse): string {
  // The device does not apply a refused approval, and the line about the refusal says that.
  if (typeof refused_at === "number") return "";
  if (use_state === "not_begun") return `${over ? "It was not used" : "Not used yet"}, as far as Vigil knows.`;
  if (use_state !== "begun") return "It is unknown whether it was used.";
  if (own && typeof own.endsAt === "number") {
    return own.endsAt > nowSecs
      ? `It is in use and ends on ${localTime(own.endsAt)}.`
      : `It was used, and that ended on ${localTime(own.endsAt)}.`;
  }
  if (typeof use_ends_day !== "number") return "It was used. The day is unknown.";
  return `It was used. The hour ends or ended on ${dayText(use_ends_day)} (UTC).`;
}

/** Says that an approval is for one use and what is known about that use, or "" if it is not for one. */
export function oneUseText(granted: GrantedAccess, nowSecs: number, own?: OwnUse): string {
  if (granted.one_use === false) return "";
  if (granted.one_use !== true) return "It is unknown whether this is for one use.";
  const over = granted.expires_at <= nowSecs;
  const running = granted.use_state === "begun" ? "For one use." : `For one use. ${ONE_USE}`;
  const parts = [over ? "It was for one use." : running, useText(granted, over, nowSecs, own)];
  if (own) parts.push("Your allies see whether it was used and on which day, not the time.");
  return parts.filter(Boolean).join(" ");
}

type PickupState = "refused" | "fetched" | "unknown" | "not_yet";

// The ally answers for somebody else's device. The user has it in front of them and wants to know what helps.
export type PickupReader = "ally" | "user";

const TONES: Record<PickupState, Pickup["tone"]> = {
  refused: "badge-bad",
  fetched: "badge-ok",
  unknown: "badge-warn",
  not_yet: "badge-info",
};

// `when` is the time of the fetch or the refusal, and `seen` a sentence about the last check-in.
const WORDS: Record<PickupReader, Record<PickupState, [string, (when: string, seen: string) => string]>> = {
  ally: {
    refused: ["Refused", (when) => `The device refused this approval, so it does not apply there. It said so on ${when}.`],
    fetched: ["Fetched", (when) => `The device fetched it on ${when}. Vigil has no report that it refused it.`],
    unknown: ["Unknown", (_, seen) => `Vigil has no record that the device ever fetched it. ${seen}`],
    not_yet: ["Not yet", (_, seen) => `The device has not fetched it yet, as far as Vigil knows. ${seen}`],
  },
  user: {
    refused: [
      "Refused by your device",
      (when) =>
        `Your device refused this approval on ${when}, so nothing was opened there. Waiting does not help. Tell your ally.`,
    ],
    fetched: [
      "Picked up",
      (when) =>
        `Your device picked this up on ${when}. Vigil has no report that it refused it. If it did not work, tell your ally.`,
    ],
    unknown: ["Pick-up unknown", (_, seen) => `Vigil has no record that your device ever picked this up. ${seen}`],
    not_yet: [
      "Not picked up yet",
      (_, seen) =>
        `Your device has not picked this up yet, as far as Vigil knows. It can do so the next time it checks in, so keep it switched on and online. ${seen}`,
    ],
  },
};

/** What `pickup` goes by. */
export type PickupTimes = Pick<GrantedAccess, "fetched_at" | "refused_at" | "expires_at">;

/** `lastSeen` is when the device last reported: null if it never did, and undefined if that is not known. */
export function pickup(
  granted: PickupTimes,
  lastSeen: number | null | undefined,
  nowSecs: number,
  reader: PickupReader = "ally"
): Pickup {
  const { refused_at, fetched_at, expires_at } = granted;
  const [state, at]: [PickupState, number] =
    typeof refused_at === "number"
      ? ["refused", refused_at]
      : typeof fetched_at === "number"
        ? ["fetched", fetched_at]
        : [expires_at <= nowSecs ? "unknown" : "not_yet", nowSecs];
  const [device, Device] = reader === "user" ? ["your device", "Your device"] : ["the device", "The device"];
  const seen =
    lastSeen === undefined
      ? `It is unknown when ${device} last checked in.`
      : lastSeen === null
        ? `${Device} has never checked in.`
        : `${Device} last checked in on ${localTime(lastSeen)}.`;
  const [label, text] = WORDS[reader][state];
  return { label, tone: TONES[state], text: text(localTime(at), seen) };
}

export function runningApprovalsHtml(
  approvals: RunningApproval[],
  devices: { id: string; name: string; last_heartbeat_at: number | null }[],
  nowSecs: number
): string {
  if (approvals.length === 0) return `<p class="muted">No approval is running.</p>`;
  const known = new Map(devices.map((device) => [device.id, device]));
  return approvals
    .map(({ request, granted }) => {
      const device = known.get(request.device_id);
      const { label, tone, text } = pickup(granted, device?.last_heartbeat_at, nowSecs);
      const { scope } = granted;
      const allowed =
        scope === null
          ? "<strong>It is unknown what was allowed</strong>"
          : scopeWordsHtml(scopeCode(scope));
      return `
      <div class="card-row">
        <div>
          ${allowed}
          <span class="muted">until ${timeHtml(granted.expires_at)} on</span>
          <strong>${escapeHtml(device?.name || request.device_id)}</strong>
          <p>${escapeHtml([oneUseText(granted, nowSecs), text].filter(Boolean).join(" "))}</p>
        </div>
        <span class="badge ${tone}">${label}</span>
      </div>`;
    })
    .join("");
}
