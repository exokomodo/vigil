// Puts one access request and its answer into words. Names, sites and reasons come from the person who asks,
// so the page shows everything here as plain text.

import { type RequestedAccess, readScope, wholeSiteName } from "./grant-text.js";
import { localTime, scopeText } from "./readable.js";

export interface OpenedRequest {
  request: RequestedAccess & {
    status: string;
    resolved_by: string | null;
    created_at: number;
    resolved_at: number | null;
  };
  user_name: string;
  device_name: string;
  moderator_id: string;
  may_answer: boolean;
  // What an approval allowed. `scope` is null if the server cannot read it.
  granted: { scope: { type: string; value?: string } | null; expires_at: number } | null;
}

export interface AskedFor {
  // The site, the app or the action.
  name: string;
  // How far it reaches.
  reach: string;
  label: string;
  tone: "badge-info" | "badge-warn" | "badge-bad";
}

/** The ID in the address of the page, or null if the address has none. */
export function requestIdFromPath(path: string): string | null {
  return /^\/request\/([A-Za-z0-9_-]+)\/?$/.exec(path)?.[1] ?? null;
}

export function askedFor(requested: string): AskedFor {
  const scope = readScope(requested);
  if (scope === null) {
    return { name: requested, reach: "Vigil does not know what this asks for.", label: "Unknown", tone: "badge-bad" };
  }
  const site = wholeSiteName(scope);
  if (site !== null) {
    return { name: site, reach: "This site and every address under it.", label: "Whole site", tone: "badge-warn" };
  }
  const name = scope.value ?? scopeText(scope.type) ?? requested;
  if (scope.type === "allow_domain") {
    return { name, reach: "Only this exact name.", label: "One name", tone: "badge-info" };
  }
  if (scope.type === "allow_app") {
    return { name, reach: "Only this app.", label: "One app", tone: "badge-info" };
  }
  return { name, reach: "This is about the whole device, not one site.", label: "Whole device", tone: "badge-bad" };
}

function grantedText(granted: NonNullable<OpenedRequest["granted"]>): string {
  if (granted.scope === null) return "It is unknown what was allowed.";
  const { type, value } = granted.scope;
  const { name, reach } = askedFor(value === undefined ? type : `${type}:${value}`);
  return `Allowed: ${name}. ${reach}`;
}

/** What became of the request, one sentence or two in each line. */
export function answerLines(opened: OpenedRequest, nowSecs: number): string[] {
  const { request, granted } = opened;
  if (request.status === "pending") {
    return opened.may_answer
      ? ["Nobody has answered yet."]
      : ["Nobody has answered yet. You can read this request but not answer it. Another ally has to do that."];
  }
  const when = request.resolved_at === null ? "at an unknown time" : `on ${localTime(request.resolved_at)}`;
  const who =
    request.resolved_by === null
      ? "It is unknown who answered"
      : request.resolved_by === opened.moderator_id
        ? "You answered"
        : "Another ally answered";
  const answered = `${who}, ${when}.`;
  if (request.status === "denied") return ["Denied.", answered];
  if (request.status !== "approved") return [`Vigil does not know the state "${request.status}" of this request.`, answered];
  if (granted === null) return ["Approved. It is unknown for how long.", answered];
  if (granted.expires_at <= nowSecs) {
    return [`Approved until ${localTime(granted.expires_at)}. That time is over.`, grantedText(granted), answered];
  }
  return [
    `Approved until ${localTime(granted.expires_at)}.`,
    grantedText(granted),
    "The device gets it at its next check-in. This page cannot see whether it already has.",
    answered,
  ];
}
