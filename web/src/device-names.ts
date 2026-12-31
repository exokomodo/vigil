// Suggests, checks and changes the names of devices, and tells apart those with the same name.

import { reportFailure } from "./failure-messages.js";
import { canModeratorAct, deviceLabels, escapeHtml } from "./readable.js";

export interface NamedDevice {
  id: string;
  name: string;
}

export interface RenamePage {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
}

/** The server allows no longer name for a person or a device. */
export const LONGEST_NAME = 100;

export const NOT_A_DEVICE_NAME = `Enter a name for the device, of at most ${LONGEST_NAME} characters.`;

/** The name without the spaces around it, or `null` if a device cannot have it. */
export function readDeviceName(text: string): string | null {
  const name = text.trim();
  return name === "" || [...name].length > LONGEST_NAME || /\p{Cc}/u.test(name) ? null : name;
}

/** A name for the next computer of a person that is not in `taken`. */
export function suggestDeviceName(person: string, taken: string[]): string {
  const used = new Set(taken.map((name) => name.trim()));
  for (let number = 1; ; number++) {
    const ending = `'s computer ${number}`;
    const name = `${[...person.trim()].slice(0, LONGEST_NAME - ending.length).join("")}${ending}`;
    if (!used.has(name)) return name;
  }
}

/** The same devices, where those that share a name have a part of their ID in it. */
export function withDistinctNames<T extends NamedDevice>(devices: T[]): T[] {
  const label = deviceLabels(devices);
  return devices.map((device) => ({ ...device, name: label(device.id) }));
}

export function sharedNameHtml(device: NamedDevice, devices: NamedDevice[]): string {
  const shared = devices.some(({ id, name }) => id !== device.id && name.trim() === device.name.trim());
  return shared ? `<div class="muted">Another device has the same name.</div>` : "";
}

/** `label` tells devices with the same name apart, for whoever hears only the name of a control. */
export function renameFormHtml(device: NamedDevice, role: string | undefined, label = device.name): string {
  if (role === undefined || !canModeratorAct(role)) return "";
  const name = escapeHtml(device.name);
  const spoken = escapeHtml(label);
  return `<details class="rename-device"><summary aria-label="Rename ${spoken}">Rename</summary>
          <form method="post" class="form-stack" data-rename-id="${escapeHtml(device.id)}" data-work="${escapeHtml(device.id)}">
            <label>New name
              <input name="device_name" type="text" autocomplete="off" maxlength="${LONGEST_NAME}" value="${name}" aria-label="New name of ${spoken}" required>
            </label>
            <button type="submit" class="btn" aria-label="Save the name of ${spoken}">Save the Name</button>
          </form></details>`;
}

export async function renameDevice(device: NamedDevice, text: string, page: RenamePage): Promise<void> {
  const name = readDeviceName(text);
  if (name === null) {
    page.setStatus(NOT_A_DEVICE_NAME, true, "device_name");
    return;
  }
  try {
    await page.request(`/api/v1/mod/devices/${encodeURIComponent(device.id)}/name`, {
      method: "POST",
      body: JSON.stringify({ name }),
    });
  } catch (err) {
    page.setStatus(reportFailure("rename_device", err), true);
    return;
  }
  await page.reload(`${device.name} is now called ${name}`);
}
