// Says who enrolled a device, and asks to check it when that person may no longer act for the user.
import { escapeHtml } from "./readable.js";
export function enrollerHtml(deviceId, enrollers, isReleased) {
    const moderator = enrollers.find((e) => e.device_id === deviceId)?.moderator;
    if (!moderator)
        return `<div class="muted">It is not known who enrolled this device.</div>`;
    const name = escapeHtml(moderator.display_name);
    const line = `<div class="muted">Enrolled by ${name}.</div>`;
    if (moderator.may_act || isReleased)
        return line;
    return `${line}<div>${name} can no longer act as a moderator here. Check together that this device is still in use. This change does nothing to the device.</div>`;
}
