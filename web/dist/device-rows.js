// The two rows of one device in "Enrolled Devices": what is needed every day, and below it everything else that is known.
import { escapeHtml } from "./readable.js";
/** The columns after the name, in the order of the table's header. */
export const DEVICE_COLUMNS = [
    "Dead-Man State",
    "Last Heartbeat",
    "Platform",
    "Protection Tier",
    "Release",
    "Policy",
];
/**
 * `place` is the place of the device in the table. The roles are written out, because a browser forgets them where the
 * styles stack the cells in a narrow window. The name of each column is then shown beside its value.
 */
export function deviceRowsHtml(device, place) {
    const header = `device-name-${place}`;
    const cells = DEVICE_COLUMNS.map((column) => `<td role="cell"><span class="cell-label" aria-hidden="true">${column}</span><div>${device.cells[column]}</div></td>`).join("");
    const topics = device.topics
        .filter((topic) => topic !== "")
        .map((topic) => `<div class="device-topic">${topic}</div>`)
        .join("");
    return `
      <tr role="row" class="device-row"><th role="rowheader" scope="row" id="${header}">${escapeHtml(device.name)}</th>${cells}</tr>
      <tr role="row" class="device-detail"><td role="cell" colspan="${DEVICE_COLUMNS.length + 1}" aria-colspan="${DEVICE_COLUMNS.length + 1}" headers="${header}">
        <div role="group" aria-label="Details of ${escapeHtml(device.label)}">
          <div class="device-tools">${device.tools.join("")}</div>
          <div class="device-topics">${topics}</div>
        </div>
      </td></tr>`;
}
