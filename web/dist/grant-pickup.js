// Says whether a device has the grant that approved a request. The server knows only what the device did with its own
// signed requests, so a missing record is shown as "not yet" or as unknown, and never as done.
import { escapeHtml, localTime, scopeWordsHtml, timeHtml } from "./readable.js";
/** The scope as the functions that put it into words take it. */
export function scopeCode({ type, value }) {
    return value === undefined ? type : `${type}:${value}`;
}
// `SINGLE_USE_SECS` in crates/vigil-core/src/grant_use.rs is the hour.
export const ONE_USE = "It begins the first time it is needed and lasts an hour at most.";
/** Says that an approval is for one use, or "" if it is not. No device reports a use, so this does not say if it began. */
export function oneUseText({ one_use, expires_at }, nowSecs) {
    if (one_use === false)
        return "";
    if (one_use !== true)
        return "It is unknown whether this is for one use.";
    return expires_at <= nowSecs ? "It was for one use." : `For one use. ${ONE_USE}`;
}
const TONES = {
    refused: "badge-bad",
    fetched: "badge-ok",
    unknown: "badge-warn",
    not_yet: "badge-info",
};
// `when` is the time of the fetch or the refusal, and `seen` a sentence about the last check-in.
const WORDS = {
    ally: {
        refused: ["Refused", (when) => `The device refused this approval, so it does not apply there. It said so on ${when}.`],
        fetched: ["Fetched", (when) => `The device fetched it on ${when}. Vigil has no report that it refused it.`],
        unknown: ["Unknown", (_, seen) => `Vigil has no record that the device ever fetched it. ${seen}`],
        not_yet: ["Not yet", (_, seen) => `The device has not fetched it yet, as far as Vigil knows. ${seen}`],
    },
    user: {
        refused: [
            "Refused by your device",
            (when) => `Your device refused this approval on ${when}, so nothing was opened there. Waiting does not help. Tell your ally.`,
        ],
        fetched: [
            "Picked up",
            (when) => `Your device picked this up on ${when}. Vigil has no report that it refused it. If it did not work, tell your ally.`,
        ],
        unknown: ["Pick-up unknown", (_, seen) => `Vigil has no record that your device ever picked this up. ${seen}`],
        not_yet: [
            "Not picked up yet",
            (_, seen) => `Your device has not picked this up yet, as far as Vigil knows. It can do so the next time it checks in, so keep it switched on and online. ${seen}`,
        ],
    },
};
/** `lastSeen` is when the device last reported: null if it never did, and undefined if that is not known. */
export function pickup(granted, lastSeen, nowSecs, reader = "ally") {
    const { refused_at, fetched_at, expires_at } = granted;
    const [state, at] = typeof refused_at === "number"
        ? ["refused", refused_at]
        : typeof fetched_at === "number"
            ? ["fetched", fetched_at]
            : [expires_at <= nowSecs ? "unknown" : "not_yet", nowSecs];
    const [device, Device] = reader === "user" ? ["your device", "Your device"] : ["the device", "The device"];
    const seen = lastSeen === undefined
        ? `It is unknown when ${device} last checked in.`
        : lastSeen === null
            ? `${Device} has never checked in.`
            : `${Device} last checked in on ${localTime(lastSeen)}.`;
    const [label, text] = WORDS[reader][state];
    return { label, tone: TONES[state], text: text(localTime(at), seen) };
}
export function runningApprovalsHtml(approvals, devices, nowSecs) {
    if (approvals.length === 0)
        return `<p class="muted">No approval is running.</p>`;
    const known = new Map(devices.map((device) => [device.id, device]));
    return approvals
        .map(({ request, granted }) => {
        const device = known.get(request.device_id);
        const { label, tone, text } = pickup(granted, device?.last_heartbeat_at, nowSecs);
        const { scope } = granted;
        const allowed = scope === null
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
