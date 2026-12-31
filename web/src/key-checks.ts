// Key check-ups: a moderator proves now and then that they still have their signing key, and everybody who
// depends on a key sees when it was last proven.

import { reportFailure } from "./failure-messages.js";
import { holdsPrivateKey } from "./grant-text.js";
import { escapeHtml, timeHtml } from "./readable.js";

export interface KeyProof {
  key_id: string;
  state: string;
  last_proven_at: number | null;
  due_at: number | null;
}

export interface KeyHolder extends KeyProof {
  display_name: string | null;
  device_ids: string[];
}

export interface KeyHolders {
  holders: KeyHolder[];
  unknown_device_ids: string[];
  requests: KeyRequest[];
}

/** A request to release a device or to change who can. */
export interface KeyRequest {
  device_id: string;
  action: string;
  asked_by: string;
  asked_at: number;
  expires_at: number;
  state: string;
}

export interface KeyChecksConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
}

const OWN = "/api/v1/mod/key-checks";

const BAD_CHALLENGE =
  "The server's answer was not a key check-up, so no command is shown. Tell the person who runs the server.";
const PRIVATE_KEY = "That looks like your key, not the signature. It was not sent. Paste only what vigilctl printed.";
const NOT_A_SIGNATURE =
  "That is not the signature. It has 86 letters, digits, hyphens or underscores, on the last line that vigilctl printed.";

/** Only a recent proof is shown as good. A state that this page does not know is not. */
export function proofHtml(proof: KeyProof): string {
  const proven = proof.last_proven_at;
  if (proof.state === "never_checked" || proven === null) {
    return `<span class="badge badge-warn">Never checked</span> Nobody knows whether this key still exists.`;
  }
  const last = `Last proven ${timeHtml(proven)}.`;
  if (proof.state === "overdue") {
    return `<span class="badge badge-warn">Check-up overdue</span> ${last}`;
  }
  if (proof.state === "proven") {
    const next = proof.due_at === null ? "" : ` Next check-up by ${timeHtml(proof.due_at)}.`;
    return `<span class="badge badge-ok">Key proven</span> ${last}${next}`;
  }
  return `<span class="badge badge-bad">Unknown</span> ${last}`;
}

function requestHtml(request: KeyRequest, deviceName: string): string {
  const isRelease = request.action === "unenroll";
  const device = escapeHtml(deviceName);
  // A kind of request that this page does not know is not described as one that it knows.
  const wanted = isRelease
    ? `to release ${device}, so that Vigil stops protecting it`
    : request.action === "change_key_holders"
      ? `to change who can release ${device}`
      : `for something about ${device} that this page does not know`;
  const asked = `${escapeHtml(request.asked_by)} asked on ${timeHtml(request.asked_at)} ${wanted}.`;
  const what = isRelease ? "Release" : "Change";
  const line = (badge: string, title: string, outcome: string): string =>
    `<p><span class="badge ${badge}">${title}</span> ${asked} ${outcome}</p>`;
  switch (request.state) {
    case "waiting":
      return line(
        "badge-warn",
        `${what} requested`,
        `Others can sign it until ${timeHtml(request.expires_at)}. If you did not expect this, talk to your allies now.`
      );
    case "signed":
      return line("badge-warn", `${what} signed`, "Enough people signed it for the device to accept it.");
    case "not_signed":
      return line("badge-info", `${what} not signed`, "Not enough people signed it in time, so nothing changed.");
    case "released":
      return line("badge-info", "Released", "Enough people signed it, and the device was released.");
    case "lapsed":
      return line(
        "badge-info",
        "Release lapsed",
        "Enough people signed it, but the device was not released, and it would not accept this release any more."
      );
    default:
      return line("badge-bad", "Unknown", "This page does not know what became of it.");
  }
}

export function holdersHtml(known: KeyHolders, deviceLabel: (id: string) => string): string {
  const names = (ids: string[]): string => ids.map((id) => escapeHtml(deviceLabel(id))).join(", ");
  const rows = known.holders.map((holder) => {
    const name = holder.display_name ?? "Somebody who is not one of the allies here";
    const release = holder.device_ids.length > 0 ? `Helps to release: ${names(holder.device_ids)}. ` : "";
    return `<div class="card-row"><div><strong>${escapeHtml(name)}</strong><div>${proofHtml(holder)}</div><div class="muted">${release}Key <code>${escapeHtml(holder.key_id)}</code></div></div></div>`;
  });
  if (rows.length === 0) rows.push(`<p class="muted">No keys are known.</p>`);
  if (known.unknown_device_ids.length > 0) {
    rows.push(
      `<p><span class="badge badge-warn">Unknown</span> Who can release these devices was not reported, so holders may be missing here: ${names(known.unknown_device_ids)}.</p>`
    );
  }
  const requests = known.requests.map((request) => requestHtml(request, deviceLabel(request.device_id)));
  return [...requests, ...rows].join("");
}

/** The command to run, or null if the text could do something else in a terminal. */
export function proveKeyCommand(challenge: string): string | null {
  return /^vigil_key_check_v1_[A-Za-z0-9_-]+$/.test(challenge)
    ? `vigilctl prove-key --challenge="${challenge}" --key="PATH-TO-YOUR-KEY-FILE"`
    : null;
}

/** Gets a new challenge and returns the command that signs it. */
export async function startKeyCheck(page: KeyChecksConsole): Promise<string | null> {
  try {
    const { challenge } = await page.request<{ challenge: string }>(OWN, { method: "POST" });
    const command = proveKeyCommand(challenge);
    if (command === null) page.setStatus(BAD_CHALLENGE, true);
    else page.setStatus("The check-up has started. It works once, and only for an hour");
    return command;
  } catch (err) {
    page.setStatus(reportFailure("start_key_check", err), true);
    return null;
  }
}

/** `refused` if the text was not sent, `failed` if a new challenge is needed. */
export async function answerKeyCheck(
  text: string,
  page: KeyChecksConsole
): Promise<"proven" | "private_key" | "refused" | "failed"> {
  const signature = text.trim();
  if (!/^[A-Za-z0-9_-]{86}$/.test(signature)) {
    const isKey = holdsPrivateKey(text);
    page.setStatus(isKey ? PRIVATE_KEY : NOT_A_SIGNATURE, true, "key_signature");
    return isKey ? "private_key" : "refused";
  }
  try {
    await page.request(`${OWN}/answer`, { method: "POST", body: JSON.stringify({ signature }) });
    page.setStatus("You proved that you still have your key. The people who depend on it can see that");
    return "proven";
  } catch (err) {
    page.setStatus(reportFailure("answer_key_check", err), true);
    return "failed";
  }
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupKeyChecks(page: KeyChecksConsole, onProven: () => void) {
  const own = find<HTMLParagraphElement>("key-check-own");
  const startButton = find<HTMLButtonElement>("key-check-start-btn");
  const form = find<HTMLFormElement>("key-check-form");
  const command = find<HTMLElement>("key-check-command");
  const signature = find<HTMLInputElement>("key-check-signature");
  let latestLoad = 0;
  // Changes with the session, so that an answer to the last one shows nothing in the next.
  let session = 0;

  function hideForm(): void {
    form.reset();
    form.hidden = true;
    command.textContent = "";
  }

  /** Shows the last proof. Gives the ID of the moderator's key, null if it is not known, or nothing if a later load began. */
  async function show(): Promise<string | null | undefined> {
    startButton.disabled = false;
    const load = ++latestLoad;
    let html: string;
    let keyId: string | null = null;
    try {
      const proof = await page.request<KeyProof>(OWN);
      html = proofHtml(proof);
      keyId = proof.key_id;
    } catch (err) {
      html = escapeHtml(reportFailure("load_key_check", err));
    }
    if (load !== latestLoad) return undefined;
    own.innerHTML = html;
    return keyId;
  }

  function showUnavailable(): void {
    latestLoad++;
    startButton.disabled = true;
    own.textContent = "Not loaded, so it is not known when you last proved your key.";
  }

  function clear(): void {
    session++;
    hideForm();
  }

  startButton.addEventListener("click", () => {
    const startedIn = session;
    startButton.disabled = true;
    void startKeyCheck(page).then((toRun) => {
      if (startedIn !== session) return;
      startButton.disabled = false;
      if (toRun === null) return;
      command.textContent = toRun;
      signature.value = "";
      form.hidden = false;
      signature.focus();
    });
  });

  async function submit(): Promise<void> {
    const startedIn = session;
    const result = await answerKeyCheck(signature.value, page);
    if (startedIn !== session || result === "refused") return;
    if (result === "private_key") {
      signature.value = "";
      return;
    }
    hideForm();
    await show();
    if (result === "proven") onProven();
  }

  return { form, show, showUnavailable, clear, submit };
}
