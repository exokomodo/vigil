// Marks a silent device as set up again under a new entry. That is a note for people: the alerts go on.

import { reportFailure } from "./failure-messages.js";
import { canModeratorAct, deviceLabels, escapeHtml, isSetupClosed, type SetupClosure, timeHtml } from "./readable.js";

export interface SetUpAgain {
  new_device_id: string;
  marked_at: number;
  marked_by_name: string;
  // When something arrived from the old entry after all. Null while the mark stands.
  ended_at: number | null;
}

export interface MarkableDevice {
  id: string;
  user_id?: string;
  name: string;
  deadman_state: string;
  setup_unfinished: boolean;
  setup_closed: SetupClosure | null;
  enrolled_at: number;
  last_heartbeat_at: number | null;
  set_up_again: SetUpAgain | null;
}

export interface MarkPage {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
  reload: (notice: string) => Promise<void>;
}

/** What somebody said about the device. It never replaces the state. */
export function setUpAgainHtml(device: MarkableDevice, devices: MarkableDevice[]): string {
  const mark = device.set_up_again;
  if (mark === null) return "";
  const said = `${escapeHtml(mark.marked_by_name)} marked this as set up again as <strong>${escapeHtml(deviceLabels(devices)(mark.new_device_id))}</strong> on ${timeHtml(mark.marked_at)}.`;
  const then =
    mark.ended_at !== null
      ? `This entry was heard from again on ${timeHtml(mark.ended_at)}, so that no longer counts.`
      : device.deadman_state === "unenrolled"
        ? ""
        : "Vigil cannot check that. The alerts about this entry go on.";
  return `<div class="muted">${said} ${then}</div>`;
}

/** The entries that can be the new one. The server checks it again. */
export function possibleNewEntries<T extends MarkableDevice>(device: T, devices: T[]): T[] {
  const isOpen = (d: T): boolean => d.deadman_state !== "unenrolled" && !isSetupClosed(d);
  if (device.deadman_state !== "missing" || !isOpen(device)) return [];
  const heardAt = Math.max(device.enrolled_at, device.last_heartbeat_at ?? 0);
  const marked = device.set_up_again?.ended_at === null ? device.set_up_again.new_device_id : undefined;
  return devices.filter(
    (d) => d.id !== device.id && d.user_id === device.user_id && d.id !== marked && isOpen(d) && d.enrolled_at > heardAt
  );
}

export function setUpAgainFormHtml(device: MarkableDevice, devices: MarkableDevice[], role: string | undefined): string {
  if (role === undefined || !canModeratorAct(role)) return "";
  const entries = possibleNewEntries(device, devices);
  if (entries.length === 0) return "";
  const label = deviceLabels(devices);
  const options = entries.map((d) => `<option value="${escapeHtml(d.id)}">${escapeHtml(label(d.id))}</option>`).join("");
  return `<details class="rename-device"><summary aria-label="${escapeHtml(device.name)} was set up again">Was it set up again?</summary>
          <form method="post" class="form-stack" data-set-up-again-id="${escapeHtml(device.id)}">
            <label>The new entry of the same device
              <select name="new_device_id" required>${options}</select>
            </label>
            <button type="submit" class="btn">Mark as Set Up Again</button>
          </form></details>`;
}

export function setUpAgainQuestion(device: MarkableDevice, newName: string): string {
  return `Mark ${device.name} as set up again as ${newName}?\n\nLook at the device first. Vigil cannot check that both entries are the same one.\n\nThe entry stays missing and the daily alerts about it go on. They then say what you marked. The user and every ally can see it, with your name.\n\nIf anything arrives from the old entry, the mark ends and every ally is told.`;
}

export async function markSetUpAgain(
  device: MarkableDevice,
  newDeviceId: string,
  devices: MarkableDevice[],
  page: MarkPage
): Promise<void> {
  const newName = deviceLabels(devices)(newDeviceId);
  if (!page.confirm(setUpAgainQuestion(device, newName))) return;
  try {
    await page.request(`/api/v1/mod/devices/${encodeURIComponent(device.id)}/set-up-again`, {
      method: "POST",
      body: JSON.stringify({ new_device_id: newDeviceId }),
    });
  } catch (err) {
    page.setStatus(reportFailure("set_up_again", err), true);
    return;
  }
  await page.reload(`Marked ${device.name} as set up again as ${newName}. The alerts about it go on`);
}
