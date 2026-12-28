// The card with which a moderator pauses blocking on a device without waiting for a request. They sign on a page that
// cannot send their key, or with vigilctl as for a request. Nothing here takes a private key, and nothing is sent before
// they confirm it.

import { type AnswerConsole, GRANT_PROBLEMS } from "./answer-request.js";
import { commandBox, KEY_STAYS } from "./approve-panel.js";
import { textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type GrantProblem, type RequestedAccess, checkGrant, signGrantCommand, textForCommand } from "./grant-text.js";
import { type PauseToSign, PAUSE_LENGTHS, offeredLength, pausePage } from "./sign-pause.js";
import { canModeratorAct, type DeviceState, deviceLabels, isSetupClosed, localTime } from "./readable.js";

type Device = DeviceState & {
  id: string;
  user_id: string;
  name: string;
  // Null if it never reported.
  last_heartbeat_at: number | null;
};

interface Person {
  id: string;
  display_name: string;
  role: string;
}

const PROBLEMS: Record<GrantProblem, string> = {
  ...GRANT_PROBLEMS,
  empty: "Choose the file with the signed pause first, or paste what vigilctl printed.",
  not_a_grant:
    "That is not a signed pause, so nothing was sent. Choose the file that you saved after signing, or copy everything that vigilctl printed, from { to }.",
  other_device: "That pause is for another device, so nothing was sent. Sign one for the device that is chosen here.",
  other_scope: "That is signed, but it is not a pause, so nothing was sent. Sign a pause for the device that is chosen here.",
  expired: "That pause is over already, so nothing was sent. Sign a new one and give it right away.",
};

// Much more than a signed pause has.
const LARGEST_PAUSE = 64 * 1024;

// How long a device may take until it hears of a pause.
const USUAL_CONTACT_MIN = 15;

// The same shape as a request, so that the command and the check are the same too.
function pauseOf(deviceId: string, ttlSecs: number, reason: string): RequestedAccess {
  return {
    id: "pause",
    device_id: deviceId,
    requested_scope: "pause_filtering",
    requested_ttl_s: ttlSecs,
    user_reason: reason,
  };
}

/** The command that signs a pause, or null while there is no reason that fits into it. */
export function pauseCommand(
  deviceId: string,
  ttlSecs: number,
  reason: string,
  moderatorId: string
): string | null {
  return textForCommand(reason) === "" ? null : signGrantCommand(pauseOf(deviceId, ttlSecs, reason), moderatorId);
}

export function pauseQuestion(device: string, person: string, expiresAt: number, nowSecs: number): string {
  const left = Math.max(0, Math.floor((expiresAt - nowSecs) / 60));
  const late =
    left <= USUAL_CONTACT_MIN
      ? ` A device usually asks every ${USUAL_CONTACT_MIN} minutes, so it may hear of this too late.`
      : "";
  return `Pause blocking on ${device} of ${person} until ${localTime(expiresAt)}?\n\nMinutes left: ${left}.${late}\n\nBlocking stops until then, and reporting goes on. You cannot end the pause sooner.`;
}

/** Checks a pasted pause and sends it after the moderator confirmed it. */
export async function sendPause(
  deviceId: string,
  device: string,
  person: string,
  pasted: string,
  page: AnswerConsole
): Promise<GrantProblem | "cancelled" | "failed" | "sent"> {
  const nowSecs = Math.floor(Date.now() / 1000);
  // The length and the reason are not compared: the moderator may have changed them in the command.
  const checked = checkGrant(pasted, pauseOf(deviceId, 0, ""), nowSecs);
  if ("problem" in checked) {
    page.setStatus(PROBLEMS[checked.problem], true);
    return checked.problem;
  }
  if (!page.confirm(pauseQuestion(device, person, checked.expiresAt, nowSecs))) return "cancelled";
  try {
    await page.request(`/api/v1/mod/devices/${encodeURIComponent(deviceId)}/grants`, {
      method: "POST",
      body: JSON.stringify(checked.envelope),
    });
  } catch (err) {
    page.setStatus(reportFailure("give_pause", err), true);
    return "failed";
  }
  await page.reload(
    `Gave ${device} a pause until ${localTime(checked.expiresAt)}. Blocking stops once the device gets it, at its next check-in`
  );
  return "sent";
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupPauseDevice(page: AnswerConsole) {
  const form = find<HTMLFormElement>("pause-form");
  const deviceSelect = find<HTMLSelectElement>("pause-device");
  const steps = find<HTMLDivElement>("pause-steps");
  const seen = find<HTMLParagraphElement>("pause-seen");
  const length = find<HTMLSelectElement>("pause-length");
  const signLink = find<HTMLAnchorElement>("pause-sign-link");
  const signNote = find<HTMLParagraphElement>("pause-sign-note");
  const file = find<HTMLInputElement>("pause-file");
  const reason = find<HTMLInputElement>("pause-reason");
  const command = find<HTMLDivElement>("pause-command");
  const signed = find<HTMLTextAreaElement>("pause-signed");

  let moderatorId: string | null = null;
  let keyId: string | null = null;
  let reading: Promise<void> = Promise.resolve();
  let latestRead = 0;
  let people: Person[] = [];
  let devices: Device[] = [];

  const chosen = (): Device | undefined => devices.find((d) => d.id === deviceSelect.value);
  const personName = (userId: string): string => people.find((p) => p.id === userId)?.display_name || userId;

  /** The link to the page that signs this pause. Without the ID of the key that page could not check it. */
  function showLink(): void {
    const device = chosen();
    const seconds = offeredLength(length.value);
    const asked: PauseToSign | null =
      device && seconds && moderatorId && keyId ? { deviceId: device.id, seconds, moderatorId, keyId } : null;
    const page = asked && pausePage(asked);
    signLink.hidden = !page;
    if (page) signLink.href = page;
    else signLink.removeAttribute("href");
    signNote.textContent =
      asked && page
        ? `It opens in a new tab and asks for the reason and your signing key. It cannot send your key anywhere. It calls this device ${asked.deviceId}, and the pause lasts ${PAUSE_LENGTHS[asked.seconds]}. Save the file there, and then come back to this tab.`
        : "The page for signing cannot be opened, because your key could not be looked up. Press Refresh Dashboard, or sign with vigilctl.";
  }

  function showCommand(): void {
    const device = chosen();
    const line =
      device && moderatorId ? pauseCommand(device.id, Number(length.value), reason.value, moderatorId) : null;
    command.replaceChildren(
      ...(line === null
        ? [textEl("p", "Write the reason to see the command that signs it.", "muted")]
        : [
            textEl("p", KEY_STAYS),
            commandBox(line, page),
            textEl("p", "Paste everything it prints below, right away. It is a signed pause, not your key."),
          ])
    );
  }

  function showChosen(): void {
    const device = chosen();
    steps.hidden = !device;
    if (!device) return;
    seen.textContent =
      device.last_heartbeat_at === null
        ? "This device has never checked in, so it may not hear of a pause."
        : `This device last checked in on ${localTime(device.last_heartbeat_at)}.`;
    showLink();
    showCommand();
  }

  function dropSigned(): void {
    latestRead++;
    file.value = "";
    signed.value = "";
  }

  /** Puts the chosen file in the field for the signed pause, where it is checked like a pasted one. */
  async function readFile(): Promise<void> {
    const read = ++latestRead;
    signed.value = "";
    const chosenFile = file.files?.[0];
    if (!chosenFile) return;
    let text = "";
    try {
      if (chosenFile.size <= LARGEST_PAUSE) text = await chosenFile.text();
    } catch {
      // It is refused below like any other file without a pause.
    }
    if (read !== latestRead) return;
    if (text.trim() === "") {
      dropSigned();
      page.setStatus(PROBLEMS.not_a_grant, true);
      return;
    }
    signed.value = text;
  }

  /** Takes the ID of the signed-in moderator's key. A load that a later one overtook says nothing. */
  function setKeyId(ownKeyId: string | null | undefined): void {
    if (ownKeyId === undefined) return;
    keyId = ownKeyId;
    showLink();
  }

  function clear(): void {
    latestRead++;
    form.reset();
    showChosen();
  }

  /** Another moderator does not see what the last one wrote. */
  function show(signedInId: string, knownPeople: Person[], knownDevices: Device[]): void {
    if (moderatorId !== signedInId) {
      keyId = null;
      if (moderatorId !== null) clear();
    }
    moderatorId = signedInId;
    people = knownPeople;
    const roles = new Map(people.map((p) => [p.id, p.role]));
    devices = knownDevices.filter(
      (d) => d.deadman_state !== "unenrolled" && !isSetupClosed(d) && canModeratorAct(roles.get(d.user_id))
    );
    const labels = deviceLabels(devices);
    const before = deviceSelect.value;
    deviceSelect.replaceChildren(
      new Option(devices.length > 0 ? "Choose a device…" : "No device that you may act for", ""),
      ...devices.map((d) => new Option(`${labels(d.id)} of ${personName(d.user_id)}`, d.id))
    );
    deviceSelect.value = devices.some((d) => d.id === before) ? before : "";
    if (deviceSelect.value !== before) dropSigned();
    deviceSelect.disabled = devices.length === 0;
    showChosen();
  }

  function showUnavailable(): void {
    devices = [];
    deviceSelect.replaceChildren(new Option("Devices could not be loaded", ""));
    deviceSelect.disabled = true;
    showChosen();
  }

  async function submit(): Promise<void> {
    await reading;
    const device = chosen();
    if (!device) {
      page.setStatus("Choose a device first.", true);
      return;
    }
    const label = deviceLabels(devices)(device.id);
    const result = await sendPause(device.id, label, personName(device.user_id), signed.value, page);
    if (result === "private_key") dropSigned();
    if (result === "sent") clear();
  }

  deviceSelect.addEventListener("change", () => {
    dropSigned();
    showChosen();
  });
  length.addEventListener("change", showChosen);
  file.addEventListener("change", () => {
    reading = readFile();
  });
  reason.addEventListener("input", showCommand);
  return { form, show, showUnavailable, setKeyId, clear, submit };
}
