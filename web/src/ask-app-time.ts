// The part of the user view in which someone asks their ally for more time in an app that their rules block or limit.
// The server says which apps those are, and refuses any other.

import { type AskConsole, type AskResult, type OwnDevice, deviceOptionsHtml, sendRequest, usableDevices } from "./ask-access.js";
import type { AppBlockStatus, LimitEnforcement } from "./readable.js";
import { textEl } from "./elements.js";

/** `AppRestriction` in crates/vigil-core/src/app_requests.rs. */
export type AppRestriction = "blocked" | "limited" | "warned";

export interface RestrictedApp {
  app: string;
  restrictions: AppRestriction[];
}

export interface DeviceApps {
  device_id: string;
  policy_version: number | null;
  // Null if there are no rules, or the server cannot read them.
  apps: RestrictedApp[] | null;
  // Whether the rules say that a computer closes the apps that they block by name.
  closes_denied?: boolean;
}

export interface AppSummary {
  user_id: string;
  devices: OwnDevice[];
  apps_to_ask_for?: DeviceApps[];
  limit_enforcement?: LimitEnforcement[];
  app_blocks?: AppBlockStatus[];
}

export interface AppAsk {
  deviceId: string;
  app: string;
  seconds: number;
  reason: string;
}

const NO_APP = "Choose the app you need. Nothing was sent.";
const MAY_OPEN = "The app may open without an approval too.";

/** Why no app can be chosen on a device, or null if one can. */
export function whyNoApps(known: DeviceApps | undefined): string | null {
  if (!known) return "It is unknown which apps your rules limit on this device.";
  if (known.policy_version === null) return "There are no rules for this device yet, so no app is limited.";
  if (known.apps === null) {
    return "The rules for this device could not be read, so it is unknown which apps they limit. Tell your ally.";
  }
  if (known.apps.length > 0) return null;
  return "Vigil knows of no app that your rules limit on this device. If they limit a kind of app, such as browsers, an app of that kind is listed once this device has reported time in it.";
}

/** Whether a computer last reported that it can close apps, or null if that is unknown for the rules in force. */
function closesApps(summary: AppSummary, known: DeviceApps, device: OwnDevice): boolean | null {
  const report = summary.limit_enforcement?.find(({ device_id }) => device_id === device.id)?.report;
  if (!report || report.policy_version !== known.policy_version) return null;
  if (report.problem !== undefined) return false;
  return device.deadman_state === "missing" ? null : true;
}

function limitText(summary: AppSummary, known: DeviceApps, device: OwnDevice): string {
  const closes = closesApps(summary, known, device);
  if (closes === false) {
    return `Your rules limit this app. This device last reported that it only measures the time and does not reliably close apps. ${MAY_OPEN}`;
  }
  if (closes) {
    return "Your rules limit this app, and this device reported that it can close an app that is opened past its limit or in blocked hours.";
  }
  return `Your rules limit this app. It is unknown whether this device enforces that. ${MAY_OPEN}`;
}

function blockText(summary: AppSummary, known: DeviceApps, device: OwnDevice): string {
  if (device.platform === "linux") {
    if (!known.closes_denied) {
      return "Your rules block this app, but they do not say that a computer closes it. It opens without an approval too.";
    }
    const closes = closesApps(summary, known, device);
    if (closes === false) {
      return `Your rules block this app. This device last reported that it does not reliably close apps. ${MAY_OPEN}`;
    }
    if (closes) return "Your rules block this app, and this device reported that it can close it.";
  }
  const report = summary.app_blocks?.find(({ device_id }) => device_id === device.id)?.report;
  const isCurrent = report && report.policy_version === known.policy_version && device.deadman_state !== "missing";
  if (isCurrent && report.blocked && report.not_blocked) {
    if (report.not_blocked.length > 0) {
      return `Your rules block this app. This device last reported that at least one blocked app can still be opened. ${MAY_OPEN}`;
    }
    if (report.blocked.length > 0) return "Your rules block this app, and this device reported that it blocks such apps.";
  }
  return `Your rules block this app. It is unknown whether this device does. ${MAY_OPEN}`;
}

/** What the rules say about an app, and whether the device does it, as far as the server was told. */
export function appNote(summary: AppSummary, known: DeviceApps, device: OwnDevice, app: string): string {
  const restrictions = known.apps?.find((candidate) => candidate.app === app)?.restrictions ?? [];
  if (device.platform === "ios" && restrictions.some((restriction) => restriction !== "warned")) {
    return "Your rules block or limit this app, but Vigil blocks no apps on an iPhone or iPad. It opens without an approval too.";
  }
  // For an app with both, the note is about the rule that the platform can enforce.
  if (restrictions.includes("limited") && !(device.platform === "android" && restrictions.includes("blocked"))) {
    return limitText(summary, known, device);
  }
  if (restrictions.includes("blocked")) return blockText(summary, known, device);
  return restrictions.includes("warned")
    ? "Your rules only warn about this app, and it stays open. You do not need an approval to use it."
    : "It is unknown what your rules say about this app.";
}

export async function askForApp(userId: string, ask: AppAsk, page: AskConsole): Promise<AskResult> {
  const { deviceId, app, seconds, reason } = ask;
  const wrong = app ? null : NO_APP;
  return sendRequest(userId, { deviceId, seconds, reason, asked: { app }, wrong }, "ask_app_time", page);
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupAskAppTime(page: AskConsole) {
  const form = find<HTMLFormElement>("user-app-form");
  const device = find<HTMLSelectElement>("user-app-device");
  const app = find<HTMLSelectElement>("user-app-name");
  const note = find<HTMLParagraphElement>("user-app-note");
  const duration = find<HTMLSelectElement>("user-app-duration");
  const reason = find<HTMLTextAreaElement>("user-app-reason");
  const result = find<HTMLParagraphElement>("user-app-result");
  let summary: AppSummary | null = null;

  function appsOf(id: string): DeviceApps | undefined {
    return summary?.apps_to_ask_for?.find(({ device_id }) => device_id === id);
  }

  function showNote(): void {
    const known = appsOf(device.value);
    const chosen = summary?.devices.find(({ id }) => id === device.value);
    note.textContent =
      whyNoApps(known) ?? (summary && known && chosen ? appNote(summary, known, chosen, app.value) : "");
  }

  function showApps(): void {
    const previous = app.value;
    const apps = appsOf(device.value)?.apps ?? [];
    app.replaceChildren(
      ...(apps.length > 0
        ? apps.map(({ app: name }) => {
            const option = textEl("option", name);
            option.value = name;
            return option;
          })
        : [Object.assign(textEl("option", "No app to ask for"), { value: "" })])
    );
    if (apps.some(({ app: name }) => name === previous)) app.value = previous;
    showNote();
  }

  function setDevices(devices: OwnDevice[], whenNone: string): void {
    const previous = device.value;
    device.innerHTML = deviceOptionsHtml(devices);
    if (devices.length === 0) device.append(Object.assign(textEl("option", whenNone), { value: "" }));
    if (devices.some(({ id }) => id === previous)) device.value = previous;
    showApps();
    if (devices.length === 0) note.textContent = `${whenNone}.`;
  }

  function show(loaded: AppSummary): void {
    summary = loaded;
    setDevices(usableDevices(loaded.devices), "No device to ask for");
  }

  function showUnavailable(): void {
    summary = null;
    result.hidden = true;
    setDevices([], "Devices not loaded");
  }

  function clear(): void {
    form.reset();
    result.hidden = true;
  }

  async function submit(): Promise<void> {
    if (summary === null) return;
    const asker = summary.user_id;
    result.hidden = true;
    const answer = await askForApp(
      asker,
      { deviceId: device.value, app: app.value, seconds: Number(duration.value), reason: reason.value },
      page
    );
    if (summary?.user_id !== asker) return;
    if (answer.sent) reason.value = "";
    result.textContent = answer.sent ? `${answer.text}.` : answer.text;
    result.hidden = false;
    if (answer.sent) await page.reload(asker, answer.text);
  }

  device.addEventListener("change", showApps);
  app.addEventListener("change", showNote);
  return { form, show, showUnavailable, clear, submit };
}
