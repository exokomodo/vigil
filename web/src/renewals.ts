// Says which rules the ally should sign again, and why. The server decides that. It asks about a newer list of sites once a
// month at most.

import { type TimeFormat, escapeHtml, timeHtml } from "./readable.js";

export interface RulesToRenew {
  user_id: string;
  // `null` for all devices of the user.
  device_id: string | null;
  version: number;
  reason: string;
  published_at: number;
  expires_at: number | null;
  list_made_at: number | null;
  newer_list_made_at: number | null;
}

function why(rules: RulesToRenew, format: TimeFormat): string {
  const { reason, expires_at, list_made_at, newer_list_made_at } = rules;
  const list =
    list_made_at !== null && newer_list_made_at !== null
      ? ` Their list of sites is from ${timeHtml(list_made_at, format)}. This server has one from ${timeHtml(newer_list_made_at, format)}, which can block newer sites.`
      : "";
  if (reason === "ended") {
    return `<span class="badge badge-bad">Ended</span> They ended ${timeHtml(expires_at, format)}. The devices keep them, but no new device can join.${list}`;
  }
  if (reason === "ends_soon") {
    return `<span class="badge badge-warn">End soon</span> They end ${timeHtml(expires_at, format)}.${list}`;
  }
  if (reason === "newer_list" && list !== "") {
    return `<span class="badge badge-info">Newer list</span>${list} After you renew them, you are not asked about this for a month.`;
  }
  return `<span class="badge badge-warn">Unknown</span> This server cannot read when they end.`;
}

/** `undefined` stands for an answer without this part, from which nothing is known. */
export function renewalsHtml(
  renewals: RulesToRenew[] | undefined,
  userName: (id: string) => string,
  deviceName: (id: string) => string,
  format: TimeFormat = {}
): string {
  if (!renewals) return `<p class="muted">It is not known whether rules have to be renewed.</p>`;
  if (renewals.length === 0) return `<p class="muted">No rules have to be renewed now.</p>`;
  const items = renewals.map((rules) => {
    const devices = rules.device_id === null ? "" : `, only for ${escapeHtml(deviceName(rules.device_id))}`;
    return `<li><strong>${escapeHtml(userName(rules.user_id))}</strong>, version ${rules.version}${devices}: ${why(rules, format)}</li>`;
  });
  return `<ul>${items.join("")}</ul>
    <p><a href="/rules-renew">Renew rules that you signed</a>, and then publish them under Publish Signed Rules. For rules that this page cannot renew, use <code>vigilctl</code>.</p>`;
}
