// Says who enrolled a device and when, and asks to check it when that person may no longer act for the user.

import { type TimeFormat, escapeHtml, timeHtml } from "./readable.js";

export interface DeviceEnroller {
  device_id: string;
  // `null` if the server does not know.
  moderator: { display_name: string; may_act: boolean } | null;
}

export function enrollerHtml(deviceId: string, enrollers: DeviceEnroller[], isReleased: boolean): string {
  const moderator = enrollers.find((e) => e.device_id === deviceId)?.moderator;
  if (!moderator) return `<div class="muted">It is not known who enrolled this device.</div>`;
  const name = escapeHtml(moderator.display_name);
  const line = `<div class="muted">Enrolled by ${name}.</div>`;
  if (moderator.may_act || isReleased) return line;
  return `${line}<div>${name} can no longer act as a moderator here. Check together that this device is still in use. This change does nothing to the device.</div>`;
}

export interface SetUpDevice {
  id: string;
  user_id: string;
  enrolled_at: number;
  deadman_state: string;
}

/** For how long a device counts as new. */
const NEW_FOR_SECONDS = 7 * 86_400;

/** When a device was set up, and in its first week a note about it. `devices` can hold those of other people too. */
export function setUpHtml(device: SetUpDevice, devices: SetUpDevice[], now: number, format: TimeFormat = {}): string {
  const line = `<div class="muted">Set up ${timeHtml(device.enrolled_at, format)}.</div>`;
  if (device.deadman_state === "unenrolled" || now - device.enrolled_at >= NEW_FOR_SECONDS) return line;
  const hadOthers = devices.some(
    ({ id, user_id, enrolled_at }) =>
      id !== device.id && user_id === device.user_id && enrolled_at <= device.enrolled_at
  );
  const note = hadOthers
    ? "New device. If you did not expect it, ask who set it up."
    : "New device, and the first one here.";
  return `${line}<div>${note}</div>`;
}
