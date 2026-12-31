// The part of the user view in which someone asks their ally for access to a site and sees what became of
// earlier requests. The server decides who is asking from the session.

import { deletedEntriesHtml, emptyListText, type EntriesDeleted } from "./end-dates.js";
import { HttpError, reportFailure } from "./failure-messages.js";
import { type GrantedAccess, oneUseText, pickup, scopeCode } from "./grant-pickup.js";
import { compareWithAsked } from "./grant-text.js";
import { looksLikeVigilKey } from "./key-text.js";
import {
  deviceLabels,
  escapeHtml,
  formatDuration,
  scopeText,
  type SetupClosure,
  isSetupClosed,
  scopeWordsHtml,
  supportCodesHtml,
  timeHtml,
} from "./readable.js";

export interface OwnDevice {
  id: string;
  name: string;
  platform: string;
  deadman_state: string;
  setup_unfinished: boolean;
  setup_closed: SetupClosure | null;
  last_heartbeat_at: number | null;
}

export interface OwnRequest {
  id: string;
  device_id: string;
  requested_scope: string;
  requested_ttl_s: number;
  user_reason: string;
  status: string;
  created_at: number;
  resolved_at: number | null;
}

// The server adds the grant in the summary, and not in its answer to a new request.
export interface AnsweredRequest extends OwnRequest {
  granted: GrantedAccess | null;
  // When the use of an approval for one use ends. A day after that, the server knows only the day.
  use_ends_at: number | null;
}

export interface OwnSummary {
  user_id: string;
  devices: OwnDevice[];
  recent_requests: AnsweredRequest[];
  entries_deleted?: EntriesDeleted;
}

export interface AskConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  // Loads the summary and shows the notice once it is loaded, so the result stays visible.
  reload: (userId: string, notice: string) => Promise<void>;
}

export interface Ask {
  deviceId: string;
  site: string;
  wholeSite: boolean;
  seconds: number;
  reason: string;
}

export interface AskResult {
  sent: boolean;
  text: string;
  // Everything under the name was refused, and the exact name can still be asked for.
  exactOnly?: boolean;
}

const STATUSES: Record<string, [string, string]> = {
  pending: ["Waiting for an answer", "badge-info"],
  approved: ["Approved", "badge-ok"],
  denied: ["Denied", "badge-bad"],
  expired: ["Expired", "badge-warn"],
};

const NOT_A_SITE = "That is not the address of a website. Write it like example.com. Nothing was sent.";
const NO_REASON = "Write why you need it, so that your ally can decide. Nothing was sent.";
const KEY_IN_REASON =
  "Your reason holds a signing key. Take it out: nobody but its owner should ever have it. Nothing was sent.";
const NO_DEVICE = "Choose the device you need it on. Nothing was sent.";

// People paste whole addresses. Everything but the host name is dropped here, before anything is sent.
export function readDomain(typed: string): string | null {
  const text = typed.trim();
  const address = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
  if (!URL.canParse(address)) return null;
  const host = new URL(address).hostname.replace(/\.$/, "").toLowerCase();
  return /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z0-9-]+$/.test(host) ? host : null;
}

export function usableDevices(devices: OwnDevice[]): OwnDevice[] {
  return devices.filter((device) => device.deadman_state !== "unenrolled" && !isSetupClosed(device));
}

export function deviceOptionsHtml(devices: OwnDevice[]): string {
  const label = deviceLabels(devices);
  return devices
    .map(
      (device) =>
        `<option value="${escapeHtml(device.id)}">${escapeHtml(label(device.id))} (${escapeHtml(device.platform)})</option>`
    )
    .join("");
}

function statusBadgeHtml(status: string): string {
  const [label, tone] = Object.hasOwn(STATUSES, status) ? STATUSES[status] : [status, "badge-bad"];
  return `<span class="badge ${tone}">${escapeHtml(label)}</span>`;
}

const APPROVED_SCOPE = {
  less: "Your ally approved less than you asked for:",
  other: "Your ally approved something other than what you asked for:",
  unread: "Vigil cannot tell whether this is what you asked for. Your ally approved:",
};

// The row says what was asked for, so whatever differs from that has to be said.
function differenceHtml(request: OwnRequest, { scope, not_before, expires_at }: GrantedAccess): string {
  const notes: string[] = [];
  if (scope === null) {
    notes.push("It is unknown what your ally approved.");
  } else {
    const extent = compareWithAsked(scope, request.requested_scope) ?? "unread";
    if (extent !== "same") notes.push(`${APPROVED_SCOPE[extent]} ${scopeWordsHtml(scopeCode(scope))}.`);
  }
  const seconds = expires_at - not_before;
  if (seconds < request.requested_ttl_s) {
    notes.push(
      `Your ally approved a shorter time than you asked for: <strong>${formatDuration(Math.max(seconds, 0))}</strong>.`
    );
  }
  return notes.length === 0 ? "" : `<p>${notes.join(" ")}</p>`;
}

// "Approved" alone reads as if the site were open, and the device may not even know of the approval.
function approvalHtml(request: AnsweredRequest, devices: OwnDevice[], nowSecs: number): string {
  if (request.status !== "approved") return "";
  if (!request.granted) return `<p>It is unknown how long this holds and whether your device has it.</p>`;
  const device = devices.find(({ id }) => id === request.device_id);
  const { label, tone, text } = pickup(request.granted, device?.last_heartbeat_at, nowSecs, "user");
  const { expires_at } = request.granted;
  const until = expires_at <= nowSecs ? "This approval ended" : "Approved until";
  return `${differenceHtml(request, request.granted)}<p><span class="badge ${tone}">${label}</span> ${until} ${timeHtml(expires_at)}. ${escapeHtml([oneUseText(request.granted, nowSecs, { endsAt: request.use_ends_at }), text].filter(Boolean).join(" "))}</p>`;
}

export function requestsHtml(
  requests: AnsweredRequest[],
  devices: OwnDevice[],
  nowSecs: number,
  deleted?: EntriesDeleted
): string {
  const ended = deletedEntriesHtml("access_requests", deleted);
  if (requests.length === 0) {
    const text = emptyListText("You have not asked for anything yet.", [deleted?.access_requests]);
    return `<p class="muted">${escapeHtml(text)}</p>${ended}`;
  }
  const label = deviceLabels(devices);
  const rows = requests
    .map((request) => {
      const answered =
        request.resolved_at === null ? "" : ` · Answered ${timeHtml(request.resolved_at)}`;
      return `
      <div class="card-row">
        <div>
          ${scopeWordsHtml(request.requested_scope)}
          <span class="muted">for ${formatDuration(request.requested_ttl_s)} on</span>
          <strong>${escapeHtml(label(request.device_id))}</strong>
          <p>${escapeHtml(request.user_reason)}</p>
          <p class="muted">Asked ${timeHtml(request.created_at)}${answered}</p>
          ${approvalHtml(request, devices, nowSecs)}
          ${supportCodesHtml([request.requested_scope, request.device_id])}
        </div>
        ${statusBadgeHtml(request.status)}
      </div>`;
    })
    .join("");
  return rows + ended;
}

export interface AskedRequest {
  deviceId: string;
  seconds: number;
  reason: string;
  /** What is asked for, as the server names it. */
  asked: Record<string, unknown>;
  /** What is wrong with that, or null. */
  wrong: string | null;
  /** The name of the field that `wrong` is about. */
  wrongField: string;
}

function wrongReason(reason: string): string | null {
  if (!reason) return NO_REASON;
  return looksLikeVigilKey(reason) ? KEY_IN_REASON : null;
}

/** Checks a request, sends it and says what became of it. */
export async function sendRequest(
  userId: string,
  { deviceId, seconds, reason: typed, asked, wrong, wrongField }: AskedRequest,
  action: "ask_access" | "ask_app_time",
  page: AskConsole
): Promise<AskResult> {
  const reason = typed.trim();
  const problem = deviceId ? (wrong ?? wrongReason(reason)) : NO_DEVICE;
  if (problem !== null) {
    page.setStatus(problem, true, !deviceId ? "device" : wrong !== null ? wrongField : "reason");
    return { sent: false, text: problem };
  }
  let created: OwnRequest;
  try {
    created = await page.request<OwnRequest>(`/api/v1/user/${encodeURIComponent(userId)}/access-requests`, {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId, ...asked, requested_ttl_s: seconds, user_reason: reason }),
    });
  } catch (err) {
    const text = reportFailure(action, err);
    page.setStatus(text, true);
    return { sent: false, text, exactOnly: action === "ask_access" && err instanceof HttpError && err.status === 422 };
  }
  const scope = scopeText(created.requested_scope) ?? created.requested_scope;
  return { sent: true, text: `Your request was saved, and your ally can answer it: ${scope}` };
}

export async function askForAccess(userId: string, ask: Ask, page: AskConsole): Promise<AskResult> {
  const { deviceId, seconds, reason } = ask;
  const domain = readDomain(ask.site);
  const asked = { domain, include_subdomains: ask.wholeSite };
  const wrong = domain === null ? NOT_A_SITE : null;
  return sendRequest(userId, { deviceId, seconds, reason, asked, wrong, wrongField: "site" }, "ask_access", page);
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupAskAccess(page: AskConsole) {
  const form = find<HTMLFormElement>("user-ask-form");
  const site = find<HTMLInputElement>("user-ask-site");
  const reach = find<HTMLSelectElement>("user-ask-reach");
  const device = find<HTMLSelectElement>("user-ask-device");
  const duration = find<HTMLSelectElement>("user-ask-duration");
  const reason = find<HTMLTextAreaElement>("user-ask-reason");
  const submitButton = find<HTMLButtonElement>("user-ask-btn");
  const result = find<HTMLParagraphElement>("user-ask-result");
  const list = find<HTMLDivElement>("user-requests-list");
  let userId: string | null = null;

  function setDevices(devices: OwnDevice[], whenNone: string): void {
    const previous = device.value;
    device.innerHTML =
      deviceOptionsHtml(devices) || `<option value="">${escapeHtml(whenNone)}</option>`;
    if (devices.some(({ id }) => id === previous)) device.value = previous;
    submitButton.disabled = devices.length === 0;
  }

  function show(summary: OwnSummary): void {
    userId = summary.user_id;
    setDevices(usableDevices(summary.devices), "No device to ask for");
    list.innerHTML = requestsHtml(
      summary.recent_requests,
      summary.devices,
      Date.now() / 1000,
      summary.entries_deleted
    );
  }

  function showUnavailable(): void {
    userId = null;
    result.hidden = true;
    setDevices([], "Devices not loaded");
    list.innerHTML = `<p class="muted">Not loaded, so the state of your requests is unknown.</p>`;
  }

  function clear(): void {
    form.reset();
    result.hidden = true;
  }

  async function submit(): Promise<void> {
    if (userId === null) return;
    const asker = userId;
    result.hidden = true;
    const answer = await askForAccess(
      asker,
      {
        deviceId: device.value,
        site: site.value,
        wholeSite: reach.value === "site",
        seconds: Number(duration.value),
        reason: reason.value,
      },
      page
    );
    if (userId !== asker) return;
    if (answer.exactOnly) reach.value = "name";
    if (!answer.sent) return;
    site.value = "";
    reach.value = "site";
    reason.value = "";
    result.textContent = `${answer.text}.`;
    result.hidden = false;
    await page.reload(asker, answer.text);
  }

  return { form, show, showUnavailable, clear, submit };
}
