// Closes the entry of a device whose setup never finished.

import { reportFailure } from "./failure-messages.js";
import { canModeratorAct, escapeHtml } from "./readable.js";

export interface ClosableDevice {
  id: string;
  name: string;
  // Nothing at all ever arrived from the device. The server checks it again when it closes the entry.
  setup_closable: boolean;
}

export interface CloseSetupPage {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  confirm: (question: string) => boolean;
  setStatus: (message: string, isError?: boolean) => void;
  reload: (notice: string) => Promise<void>;
}

export function closeSetupButtonHtml(device: ClosableDevice, role: string | undefined): string {
  if (!device.setup_closable || role === undefined || !canModeratorAct(role)) return "";
  return `<div class="actions"><button type="button" class="btn" data-close-setup-id="${escapeHtml(device.id)}" aria-label="Close the entry of ${escapeHtml(device.name)}">Close this entry</button></div>`;
}

export function closeSetupQuestion(device: ClosableDevice): string {
  return `Close the entry of ${device.name}?\n\nNothing ever arrived from this device, so it is not protected. Vigil stops alerting about its silence. The entry stays in the record with your name, and the user and every ally can see it.\n\nThis does not release the device. If it reports after all, the entry opens again and every ally is told.\n\nIf the Vigil server was just restored from a backup, wait a day first. A device that works reports in that time.`;
}

export async function closeSetup(device: ClosableDevice, page: CloseSetupPage): Promise<void> {
  if (!page.confirm(closeSetupQuestion(device))) return;
  try {
    await page.request(`/api/v1/mod/devices/${encodeURIComponent(device.id)}/close-setup`, { method: "POST" });
  } catch (err) {
    page.setStatus(reportFailure("close_setup", err), true);
    return;
  }
  await page.reload(`Closed the entry of ${device.name}. It stays in the record`);
}
