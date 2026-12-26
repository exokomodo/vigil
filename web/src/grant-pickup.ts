// Says whether a device has the grant that approved a request. The server knows only what the device did with its own
// signed requests, so a missing record is shown as "not yet" or as unknown, and never as done.

import { type RequestedAccess } from "./grant-text.js";
import { escapeHtml, localTime, scopeWordsHtml, timeHtml } from "./readable.js";

export interface GrantedAccess {
  // What the approval allowed, or null if the server cannot read it.
  scope: { type: string; value?: string } | null;
  expires_at: number;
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

/** `lastSeen` is when the device last reported: null if it never did, and undefined if that is not known. */
export function pickup(granted: GrantedAccess, lastSeen: number | null | undefined, nowSecs: number): Pickup {
  if (typeof granted.refused_at === "number") {
    return {
      label: "Refused",
      tone: "badge-bad",
      text: `The device refused this approval, so it does not apply there. It said so on ${localTime(granted.refused_at)}.`,
    };
  }
  if (typeof granted.fetched_at === "number") {
    return {
      label: "Fetched",
      tone: "badge-ok",
      text: `The device fetched it on ${localTime(granted.fetched_at)}. Vigil has no report that it refused it.`,
    };
  }
  const seen =
    lastSeen === undefined
      ? "It is unknown when the device last checked in."
      : lastSeen === null
        ? "The device has never checked in."
        : `The device last checked in on ${localTime(lastSeen)}.`;
  if (granted.expires_at <= nowSecs) {
    return { label: "Unknown", tone: "badge-warn", text: `Vigil has no record that the device ever fetched it. ${seen}` };
  }
  return { label: "Not yet", tone: "badge-info", text: `The device has not fetched it yet, as far as Vigil knows. ${seen}` };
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
          : scopeWordsHtml(scope.value === undefined ? scope.type : `${scope.type}:${scope.value}`);
      return `
      <div class="card-row">
        <div>
          ${allowed}
          <span class="muted">until ${timeHtml(granted.expires_at)} on</span>
          <strong>${escapeHtml(device?.name || request.device_id)}</strong>
          <p>${escapeHtml(text)}</p>
        </div>
        <span class="badge ${tone}">${label}</span>
      </div>`;
    })
    .join("");
}
