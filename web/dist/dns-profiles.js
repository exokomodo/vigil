// The card in which a moderator makes, replaces and revokes the secret DNS address of a device. The server shows the secret
// only in the answer that makes it, so this page shows it once, as text, and drops it when another device is chosen, when
// the moderator hides it, and when the session ends. It never goes into a request, storage, an address bar, a log or an input.
import { copyText } from "./copy-text.js";
import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { canModeratorAct, deviceLabels, formatDuration, isoTime, localTime, timeTitle } from "./readable.js";
const SIGN_IN_FIRST = "Sign in to load devices…";
const CHOOSE = "Choose a device…";
const CHOOSE_FIRST = "Choose a device to see its secret DNS address.";
const LOADING = "Loading the DNS addresses of this device…";
const NOT_LOADED = "The DNS addresses of this device could not be loaded, so it is not known whether one is in use.";
const DEVICES_NOT_LOADED = "Devices could not be loaded";
const READ_ONLY = "Your role for this person can only read. You see the addresses of this device, and cannot make, replace or revoke one.";
const RELEASED = "This device was released, so it gets no new DNS address.";
const PATH_PREFIX = "/dns-query/";
function profilesPath(deviceId) {
    return `/api/v1/mod/devices/${encodeURIComponent(deviceId)}/dns-profiles`;
}
function isProfileList(answer) {
    return typeof answer === "object" && answer !== null && Array.isArray(answer.profiles);
}
/**
 * The whole address to set on the device. The operator's public address if the server has one, or else this page's own.
 * Null if the answer holds no address that the gateway would answer.
 */
export function secretAddress(issued, origin) {
    const path = issued.doh_path;
    if (typeof path !== "string" || !path.startsWith(PATH_PREFIX) || path.length === PATH_PREFIX.length)
        return null;
    const url = issued.doh_url;
    if (typeof url === "string" && url.endsWith(path) && /^https?:\/\//.test(url))
        return url;
    return `${origin}${path}`;
}
export function rotateQuestion(device, person) {
    return `Replace the secret DNS address of ${device} of ${person}?\n\nThe address in use stops answering at once. The device gets no answer to its DNS queries until it is set up with the new address, which is shown only once. This is recorded.`;
}
export function revokeQuestion(device, person) {
    return `Revoke the secret DNS address of ${device} of ${person}?\n\nIt stops answering at once. Whatever still uses it gets no answer to its DNS queries until it is set up with a new address. This is recorded.`;
}
function timeEl(ts) {
    const el = textEl("time", localTime(ts));
    el.setAttribute("datetime", isoTime(ts));
    el.title = timeTitle(ts);
    return el;
}
function line(...parts) {
    const p = textEl("p", "");
    p.append(...parts);
    return p;
}
/** What the list of a device says, newest first, with whether the gateway checks it and when it last saw it. */
export function listElements(list) {
    const shown = [];
    const profiles = [...list.profiles].sort((a, b) => b.created_at - a.created_at);
    if (profiles.length === 0) {
        shown.push(textEl("p", "This device has no secret DNS address yet.", "muted"));
    }
    else {
        const items = textEl("ul", "");
        for (const profile of profiles) {
            const item = textEl("li", "");
            if (profile.revoked_at === null) {
                item.append(textEl("span", "In use", "badge badge-ok"), " since ", timeEl(profile.created_at), ". ");
            }
            else {
                item.append(textEl("span", "Revoked", "badge badge-info"), " Made ", timeEl(profile.created_at), ", revoked ", timeEl(profile.revoked_at), ". ");
            }
            item.append(textEl("code", profile.id));
            items.append(item);
        }
        shown.push(items);
    }
    if (!list.witness_checked) {
        shown.push(textEl("p", "You are not told when this device sends heartbeats but no DNS queries."));
    }
    else if (typeof list.witness_grace_sec === "number") {
        shown.push(textEl("p", `You are told when this device sends heartbeats but no DNS queries for ${formatDuration(list.witness_grace_sec)}.`));
    }
    else {
        shown.push(textEl("p", "You are told when this device sends heartbeats but no DNS queries, after a time that is not known."));
    }
    if (typeof list.last_dns_query_at === "number") {
        shown.push(line("The gateway last answered a query of this device on ", timeEl(list.last_dns_query_at), "."));
    }
    else if (profiles.length > 0) {
        shown.push(textEl("p", "No query of this device is recorded on the gateway.", "muted"));
    }
    return shown;
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function setupDnsProfiles(page) {
    const form = find("dns-form");
    const deviceSelect = find("dns-device");
    const state = find("dns-state");
    const roleNote = find("dns-role-note");
    const actions = find("dns-actions");
    const grace = find("dns-grace");
    const createBtn = find("dns-create-btn");
    const rotateBtn = find("dns-rotate-btn");
    const revokeBtn = find("dns-revoke-btn");
    const secret = find("dns-secret");
    let moderatorId = null;
    let people = [];
    let devices = [];
    let list = null;
    let problem = null;
    let latestLoad = 0;
    let busy = false;
    const chosen = () => devices.find((d) => d.id === deviceSelect.value);
    const personOf = (device) => people.find((p) => p.id === device.user_id);
    const personName = (device) => personOf(device)?.display_name || device.user_id;
    const mayAct = (device) => canModeratorAct(personOf(device)?.role);
    const isReleased = (device) => device.deadman_state === "unenrolled";
    const labelOf = (device) => deviceLabels(devices)(device.id);
    /** Takes the secret off the page. Nothing else holds it. */
    function forgetSecret() {
        secret.replaceChildren();
        secret.hidden = true;
    }
    function showSecret(device, address) {
        const code = textEl("code", address);
        const box = textEl("div", "", "held-secret");
        box.append(code, button("Copy the Address", async () => {
            await copyText(code, "Copied the address. Set it on the device. Once you hide it or leave this page, it cannot be shown again", page.setStatus);
        }));
        secret.replaceChildren(textEl("h4", `Secret DNS address of ${device}`), line(textEl("strong", "Copy it now. It will not be shown again"), ", to you or to anybody else, because the server keeps only a fingerprint of it. If it is lost, replace it."), box, textEl("p", "Set it as the DNS-over-HTTPS address of this device, or of the browser or router that it uses. Anyone who has it can make the device look active, so send it only where it is needed."), button("Hide the Address", () => {
            forgetSecret();
            page.setStatus("The address is hidden. It cannot be shown again.");
        }));
        secret.hidden = false;
    }
    function render() {
        const device = chosen();
        const acting = device !== undefined && mayAct(device);
        roleNote.hidden = device === undefined || acting;
        roleNote.textContent = roleNote.hidden ? "" : READ_ONLY;
        if (device === undefined) {
            state.replaceChildren(textEl("p", CHOOSE_FIRST, "muted"));
        }
        else if (problem !== null) {
            state.replaceChildren(textEl("p", problem));
        }
        else if (list === null) {
            state.replaceChildren(textEl("p", LOADING, "muted"));
        }
        else {
            state.replaceChildren(...listElements(list), ...(isReleased(device) ? [textEl("p", RELEASED, "muted")] : []));
        }
        const inUse = list?.profiles.some((p) => p.revoked_at === null);
        const released = device !== undefined && isReleased(device);
        actions.hidden = !acting || list === null || problem !== null || (released && inUse !== true);
        createBtn.hidden = inUse !== false || released;
        rotateBtn.hidden = inUse !== true || released;
        revokeBtn.hidden = inUse !== true;
        grace.disabled = released;
        for (const control of [createBtn, rotateBtn, revokeBtn])
            control.disabled = busy;
        deviceSelect.disabled = busy || devices.length === 0;
    }
    /** Starts the grace choice from what the gateway checks now, so that replacing the address keeps it. */
    function showGrace(known) {
        const value = known.witness_checked && typeof known.witness_grace_sec === "number" ? String(known.witness_grace_sec) : "";
        if (value !== "" && !Array.from(grace.options).some((option) => option.value === value)) {
            grace.append(new Option(formatDuration(Number(value)), value));
        }
        grace.value = value;
    }
    async function loadList() {
        const load = ++latestLoad;
        list = null;
        problem = null;
        const device = chosen();
        render();
        if (device === undefined)
            return;
        try {
            const answer = await page.request(profilesPath(device.id));
            if (load !== latestLoad)
                return;
            if (isProfileList(answer)) {
                list = answer;
                showGrace(answer);
            }
            else {
                problem = NOT_LOADED;
            }
        }
        catch (err) {
            if (load !== latestLoad)
                return;
            problem = reportFailure("load_dns_profiles", err);
        }
        render();
    }
    async function issue(rotate) {
        if (busy)
            return;
        const device = chosen();
        if (device === undefined) {
            page.setStatus("Choose a device first.", true, "dns_device");
            return;
        }
        if (!mayAct(device)) {
            page.setStatus(READ_ONLY, true);
            return;
        }
        const label = labelOf(device);
        if (rotate && !page.confirm(rotateQuestion(label, personName(device))))
            return;
        const graceSecs = grace.value === "" ? null : Number(grace.value);
        forgetSecret();
        busy = true;
        render();
        let issued = null;
        try {
            issued = await page.request(`${profilesPath(device.id)}${rotate ? "/rotate" : ""}`, {
                method: "POST",
                ...(graceSecs === null ? {} : { body: JSON.stringify({ witness_grace_sec: graceSecs }) }),
            });
        }
        catch (err) {
            page.setStatus(reportFailure(rotate ? "rotate_dns_profile" : "create_dns_profile", err), true);
        }
        busy = false;
        if (issued === null) {
            render();
            return;
        }
        const address = secretAddress(issued, window.location.origin);
        if (address === null) {
            page.setStatus("An address was made, but the answer of the server could not be read, so it cannot be shown. Replace it to get one that can.", true);
        }
        else {
            showSecret(label, address);
            page.setStatus(rotate
                ? `Replaced the secret DNS address of ${label}. The old one no longer answers. Copy the new one now, because it is not shown again`
                : `Made a secret DNS address for ${label}. Copy it now, because it is not shown again`);
        }
        await loadList();
    }
    async function revoke() {
        if (busy)
            return;
        const device = chosen();
        if (device === undefined) {
            page.setStatus("Choose a device first.", true, "dns_device");
            return;
        }
        if (!mayAct(device)) {
            page.setStatus(READ_ONLY, true);
            return;
        }
        const label = labelOf(device);
        if (!page.confirm(revokeQuestion(label, personName(device))))
            return;
        busy = true;
        render();
        let revoked = false;
        try {
            await page.request(profilesPath(device.id), { method: "DELETE" });
            revoked = true;
        }
        catch (err) {
            page.setStatus(reportFailure("revoke_dns_profile", err), true);
        }
        busy = false;
        if (!revoked) {
            render();
            return;
        }
        forgetSecret();
        page.setStatus(`Revoked the secret DNS address of ${label}. It no longer answers`);
        await loadList();
    }
    function fillDevices(first) {
        const labels = deviceLabels(devices);
        deviceSelect.replaceChildren(new Option(first, ""), ...devices.map((d) => {
            const person = personOf(d)?.display_name || d.user_id;
            return new Option(`${labels(d.id)} of ${person}${isReleased(d) ? " (released)" : ""}`, d.id);
        }));
    }
    /** Everything of a session goes, the secret first. */
    function clear() {
        forgetSecret();
        latestLoad++;
        busy = false;
        list = null;
        problem = null;
        devices = [];
        people = [];
        form.reset();
        fillDevices(SIGN_IN_FIRST);
        render();
    }
    /** Every device of a person assigned to the moderator, a viewer's too. Another moderator does not see what the last one was shown. */
    function show(signedInId, knownPeople, knownDevices) {
        if (moderatorId !== null && moderatorId !== signedInId)
            clear();
        moderatorId = signedInId;
        people = knownPeople;
        const assigned = new Set(people.map((p) => p.id));
        devices = knownDevices.filter((d) => assigned.has(d.user_id));
        const before = deviceSelect.value;
        fillDevices(devices.length > 0 ? CHOOSE : "No device yet");
        deviceSelect.value = devices.some((d) => d.id === before) ? before : "";
        if (deviceSelect.value !== before)
            forgetSecret();
        void loadList();
    }
    function showUnavailable() {
        latestLoad++;
        devices = [];
        list = null;
        problem = null;
        fillDevices(DEVICES_NOT_LOADED);
        render();
    }
    deviceSelect.addEventListener("change", () => {
        forgetSecret();
        void loadList();
    });
    rotateBtn.addEventListener("click", () => void issue(true));
    revokeBtn.addEventListener("click", () => void revoke());
    render();
    return { form, show, showUnavailable, clear, submit: () => issue(false) };
}
