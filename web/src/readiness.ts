// Shows whether each device is protected, and looks again while one is not. The server repeats what the device reported.

import { reportFailure } from "./failure-messages.js";
import { escapeHtml, hasLeftAlone, leftAloneHtml, stateBadgeHtml, timeHtml } from "./readable.js";
import { type PausedDevice, pausedUntil, type RunningPauses, runningPausesHtml } from "./running-pauses.js";

export interface DeviceReadiness {
  device_id: string;
  heartbeat_received: boolean;
  policy: string;
  dns_answering: boolean | null;
  deadman_state: string;
  ready: boolean;
}

/** What the dashboard knows about pauses. */
export interface KnownPauses {
  devices: PausedDevice[];
  running: RunningPauses | undefined;
}

interface ReadinessConsole {
  request: <T>(path: string) => Promise<T>;
}

/** `true` if a check passed, `false` if it failed, `null` if that is not known. */
interface Check {
  passed: boolean | null;
  text: string;
}

const POLICY: Record<string, Check> = {
  active: { passed: true, text: "The device checked the signature of the latest rules and uses them." },
  not_in_force: { passed: false, text: "The rules on the device have ended or not begun. Sign and publish new ones." },
  outdated: {
    passed: false,
    text: "The device does not use the latest rules yet. It fetches them around its next heartbeat.",
  },
  none: { passed: false, text: "There are no rules that this device takes. Sign and publish the first ones." },
};
const POLICY_UNKNOWN: Check = { passed: null, text: "It is not known which rules the device uses." };

export function checksOf(device: DeviceReadiness): Check[] {
  const { heartbeat_received, policy, dns_answering, deadman_state } = device;
  return [
    heartbeat_received === true
      ? { passed: true, text: "The first signed heartbeat arrived." }
      : { passed: false, text: "No signed heartbeat has arrived yet." },
    (Object.hasOwn(POLICY, policy) ? POLICY[policy] : undefined) ?? POLICY_UNKNOWN,
    dns_answering === true
      ? { passed: true, text: "The DNS filter answers." }
      : dns_answering === false
        ? { passed: false, text: "The DNS filter does not answer, so websites are not filtered." }
        : { passed: null, text: "It is not known whether the DNS filter answers." },
    deadman_state === "healthy"
      ? { passed: true, text: "The device reports that all its parts work." }
      : {
          passed: deadman_state === "unknown" ? null : false,
          text: "The state of the device is not healthy. Plain-English Triage says what to do.",
        },
  ];
}

/** Ready only if the server says so and every check here agrees. */
export function isReady(device: DeviceReadiness): boolean {
  return device.ready === true && checksOf(device).every(({ passed }) => passed === true);
}

function badge(passed: boolean | null): string {
  if (passed === null) return `<span class="badge badge-warn">Unknown</span>`;
  return passed ? `<span class="badge badge-ok">Yes</span>` : `<span class="badge badge-bad">No</span>`;
}

/** The answer for one device. A pause is no fault of the device, but nobody may read that sites are blocked now. */
function answerHtml(isReady: boolean, until: number | null | undefined): string {
  if (until === null) return isReady ? "protection is working" : "not ready yet";
  if (until === undefined) {
    return isReady ? "ready, but it is unknown whether blocking is paused" : "not ready yet";
  }
  const paused = `blocking is paused until ${timeHtml(until)}`;
  return isReady ? `${paused}, and the rest is working` : `not ready yet, and ${paused}`;
}

export function readinessHtml(
  devices: DeviceReadiness[],
  label: (id: string) => string,
  { devices: known, running }: KnownPauses
): string {
  if (devices.length === 0) return `<p class="muted">No device has joined yet.</p>`;
  return devices
    .map((device) => {
      const paused = known.find(({ id }) => id === device.device_id);
      const until = paused && pausedUntil(paused, running);
      const hasLeft = paused !== undefined && hasLeftAlone(paused);
      const pauses = paused
        ? runningPausesHtml(paused, running)
        : "<div>It is unknown whether blocking is paused here, because the dashboard does not have this device yet.</div>";
      return `
      <div class="triage-card">
        <div class="triage-head">
          <strong>${escapeHtml(label(device.device_id))}: ${hasLeft ? "somebody left alone, so protection may be off" : answerHtml(isReady(device), until)}</strong>
          ${stateBadgeHtml(device.deadman_state)}
        </div>
        ${hasLeft ? `<div>${leftAloneHtml(paused)}</div>` : ""}${pauses}
        <ul>${checksOf(device)
          .map(({ passed, text }) => `<li>${badge(passed)} ${text}</li>`)
          .join("")}</ul>
      </div>`;
    })
    .join("");
}

const LOOK_AGAIN_MS = 15_000;
// Each look counts as opening the record, so a page that was left open may not go on for days.
const LOOKS = 120;

export function setupReadiness(page: ReadinessConsole) {
  const list = document.getElementById("readiness-list");
  const note = document.getElementById("readiness-note");
  if (!list || !note) throw new Error("Missing required element #readiness-list or #readiness-note");
  let label = (id: string): string => id;
  let known: KnownPauses = { devices: [], running: undefined };
  let timer: ReturnType<typeof setTimeout> | undefined;
  // Changes when the dashboard is loaded again or the session ends, so that an earlier answer shows nothing.
  let run = 0;
  let shown = "";

  /** Leaves the text alone if it is the same, so that a screen reader does not read it out again. */
  function put(html: string): void {
    if (html === shown) return;
    shown = html;
    list!.innerHTML = html;
  }

  function stop(html: string): void {
    run++;
    clearTimeout(timer);
    note!.textContent = "";
    put(html);
  }

  async function look(thisRun: number, left: number): Promise<void> {
    let again = true;
    if (!document.hidden) {
      try {
        const devices = await page.request<DeviceReadiness[]>("/api/v1/mod/readiness");
        if (thisRun !== run) return;
        put(readinessHtml(devices, label, known));
        again = devices.length === 0 || !devices.every(isReady);
      } catch (err) {
        const failure = reportFailure("load_readiness", err);
        if (thisRun !== run) return;
        stop(`<p>${escapeHtml(failure)}</p>`);
        return;
      }
    }
    const goesOn = again && left > 1;
    note!.textContent = goesOn
      ? "This page looks again every 15 seconds. A device can take 15 minutes to report."
      : "Press Refresh Dashboard to look again.";
    if (goesOn) timer = setTimeout(() => void look(thisRun, left - 1), LOOK_AGAIN_MS);
  }

  function show(deviceLabel: (id: string) => string, knownPauses: KnownPauses): void {
    clearTimeout(timer);
    known = knownPauses;
    label = deviceLabel;
    void look(++run, LOOKS);
  }

  function showUnavailable(): void {
    stop(`<p class="muted">Not loaded, so it is not known whether protection works.</p>`);
  }

  return { show, showUnavailable };
}
