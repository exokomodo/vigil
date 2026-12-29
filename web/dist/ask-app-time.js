// The part of the user view in which someone asks their ally for more time in an app that their rules block or limit.
// The server says which apps those are, and refuses any other.
import { deviceOptionsHtml, sendRequest, usableDevices } from "./ask-access.js";
import { deviceLabels } from "./readable.js";
import { textEl } from "./elements.js";
const NO_APP = "Choose the app you need. Nothing was sent.";
const MAY_OPEN = "The app may open without an approval too.";
/** Why no app can be chosen on a device, or null if one can. */
export function whyNoApps(known) {
    if (!known)
        return "It is unknown which apps your rules limit on this device.";
    if (known.policy_version === null)
        return "There are no rules for this device yet, so no app is limited.";
    if (known.apps === null) {
        return "The rules for this device could not be read, so it is unknown which apps they limit. Tell your ally.";
    }
    if (known.apps.length > 0)
        return null;
    return "Vigil knows of no app that your rules limit on this device. If they limit a kind of app, such as browsers, an app of that kind is listed once this device has reported time in it.";
}
/** Whether a computer last reported that it can close apps, or null if that is unknown for the rules in force. */
function closesApps(summary, known, device) {
    const report = summary.limit_enforcement?.find(({ device_id }) => device_id === device.id)?.report;
    if (!report || report.policy_version !== known.policy_version)
        return null;
    if (report.problem !== undefined)
        return false;
    return device.deadman_state === "missing" ? null : true;
}
const PHONE_LIMITS = "A phone closes only apps that your rules name and gambling apps on Vigil's list, and only during a curfew, in the blocked hours of a strict limit or once its minutes a day are used up. It does not enforce opens a day or a break between uses, and does not count websites.";
/** What a phone last reported about the apps that it has to block, or null if that is unknown for the rules in force. */
function phoneBlocks(summary, known, device) {
    const report = summary.app_blocks?.find(({ device_id }) => device_id === device.id)?.report;
    if (!report || report.policy_version !== known.policy_version || device.deadman_state === "missing")
        return null;
    if (!report.blocked || !report.not_blocked)
        return null;
    if (report.not_blocked.length > 0)
        return "open";
    return report.blocked.length > 0 ? "blocked" : "none";
}
function phoneLimitText(summary, known, device) {
    const state = phoneBlocks(summary, known, device);
    if (state === "open") {
        return `Your rules limit this app. This phone last reported that at least one blocked app can still be opened. ${PHONE_LIMITS} ${MAY_OPEN}`;
    }
    if (state === null) {
        return `Your rules limit this app. It is unknown whether this device enforces that. ${PHONE_LIMITS} ${MAY_OPEN}`;
    }
    return `Your rules limit this app. ${PHONE_LIMITS} ${MAY_OPEN}`;
}
function limitText(summary, known, device) {
    if (device.platform === "android")
        return phoneLimitText(summary, known, device);
    const closes = closesApps(summary, known, device);
    if (closes === false) {
        return `Your rules limit this app. This device last reported that it only measures the time and does not reliably close apps. ${MAY_OPEN}`;
    }
    if (closes) {
        return "Your rules limit this app, and this device reported that it can close an app that is opened past its limit or in blocked hours.";
    }
    return `Your rules limit this app. It is unknown whether this device enforces that. ${MAY_OPEN}`;
}
function blockText(summary, known, device) {
    if (device.platform === "linux") {
        if (!known.closes_denied) {
            return "Your rules block this app, but they do not say that a computer closes it. It opens without an approval too.";
        }
        const closes = closesApps(summary, known, device);
        if (closes === false) {
            return `Your rules block this app. This device last reported that it does not reliably close apps. ${MAY_OPEN}`;
        }
        if (closes)
            return "Your rules block this app, and this device reported that it can close it.";
    }
    const state = phoneBlocks(summary, known, device);
    if (state === "open") {
        return `Your rules block this app. This device last reported that at least one blocked app can still be opened. ${MAY_OPEN}`;
    }
    if (state === "blocked")
        return "Your rules block this app, and this device reported that it blocks such apps.";
    return `Your rules block this app. It is unknown whether this device does. ${MAY_OPEN}`;
}
/** What the rules say about an app, and whether the device does it, as far as the server was told. */
export function appNote(summary, known, device, app) {
    const restrictions = known.apps?.find((candidate) => candidate.app === app)?.restrictions ?? [];
    if (device.platform === "ios" && restrictions.some((restriction) => restriction !== "warned")) {
        return "Your rules block or limit this app, but Vigil blocks no apps on an iPhone or iPad. It opens without an approval too.";
    }
    // For an app with both, the note is about the rule that the platform can enforce.
    if (restrictions.includes("limited") && !(device.platform === "android" && restrictions.includes("blocked"))) {
        return limitText(summary, known, device);
    }
    if (restrictions.includes("blocked"))
        return blockText(summary, known, device);
    return restrictions.includes("warned")
        ? "Your rules only warn about this app, and it stays open. You do not need an approval to use it."
        : "It is unknown what your rules say about this app.";
}
const ONLY_LINUX = "None of your devices is a Linux computer. So far, only those close apps that your rules block by name.";
const IF_CLOSED = "An app closes soon after you open it. One that already runs closes 60 seconds after a notice. Work that is not saved can be lost, so save it before then.";
/** What closing blocked apps means on one Linux computer, and which apps that is about. */
function closedOn(summary, known, device) {
    const none = (text) => ({ text, apps: [] });
    if (known.policy_version === null)
        return none("There are no rules for this computer yet, so it closes no app.");
    const rules = `version ${known.policy_version} of your rules`;
    if (known.apps === null)
        return none(`The server cannot read ${rules}, so it is unknown which apps close.`);
    // An answer without this field says nothing about closing.
    if (known.closes_denied === undefined)
        return none("It is unknown whether your rules close the apps that they block.");
    const apps = known.apps.filter(({ restrictions }) => restrictions.includes("blocked")).map(({ app }) => app);
    if (apps.length === 0)
        return none(`Nothing: ${rules} blocks no app by name.`);
    if (!known.closes_denied) {
        return none(`Nothing: ${rules} blocks apps by name, but does not say that a computer closes them.`);
    }
    const closes = closesApps(summary, known, device);
    if (closes)
        return { text: `Vigil closes these apps, as ${rules} says. ${IF_CLOSED}`, apps };
    const how = closes === false
        ? "This computer last reported that it does not reliably close apps, but it may still close them."
        : "It is unknown whether this computer does that already. It may start at any time.";
    return { text: `By ${rules}, Vigil closes these apps. ${how} ${IF_CLOSED}`, apps };
}
/** For each Linux computer of the user, the apps that Vigil closes because the rules block them by name. */
export function closedApps(summary) {
    const computers = usableDevices(summary.devices).filter(({ platform }) => platform === "linux");
    if (computers.length === 0)
        return [{ text: ONLY_LINUX, apps: [] }];
    const label = deviceLabels(summary.devices);
    return computers.map((device) => {
        const known = summary.apps_to_ask_for?.find(({ device_id }) => device_id === device.id);
        const { text, apps } = known
            ? closedOn(summary, known, device)
            : { text: "It is unknown which apps close on this computer.", apps: [] };
        return { text: `${label(device.id)}: ${text}`, apps };
    });
}
export async function askForApp(userId, ask, page) {
    const { deviceId, app, seconds, reason } = ask;
    const wrong = app ? null : NO_APP;
    return sendRequest(userId, { deviceId, seconds, reason, asked: { app }, wrong }, "ask_app_time", page);
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function setupAskAppTime(page) {
    const form = find("user-app-form");
    const device = find("user-app-device");
    const app = find("user-app-name");
    const note = find("user-app-note");
    const duration = find("user-app-duration");
    const reason = find("user-app-reason");
    const result = find("user-app-result");
    const closed = find("user-closed-apps");
    let summary = null;
    function showClosed(loaded) {
        closed.replaceChildren(...closedApps(loaded).flatMap(({ text, apps }) => {
            if (apps.length === 0)
                return [textEl("p", text)];
            const list = document.createElement("ul");
            list.append(...apps.map((name) => textEl("li", name)));
            return [textEl("p", text), list];
        }));
    }
    function appsOf(id) {
        return summary?.apps_to_ask_for?.find(({ device_id }) => device_id === id);
    }
    function showNote() {
        const known = appsOf(device.value);
        const chosen = summary?.devices.find(({ id }) => id === device.value);
        note.textContent =
            whyNoApps(known) ?? (summary && known && chosen ? appNote(summary, known, chosen, app.value) : "");
    }
    function showApps() {
        const previous = app.value;
        const apps = appsOf(device.value)?.apps ?? [];
        app.replaceChildren(...(apps.length > 0
            ? apps.map(({ app: name }) => {
                const option = textEl("option", name);
                option.value = name;
                return option;
            })
            : [Object.assign(textEl("option", "No app to ask for"), { value: "" })]));
        if (apps.some(({ app: name }) => name === previous))
            app.value = previous;
        showNote();
    }
    function setDevices(devices, whenNone) {
        const previous = device.value;
        device.innerHTML = deviceOptionsHtml(devices);
        if (devices.length === 0)
            device.append(Object.assign(textEl("option", whenNone), { value: "" }));
        if (devices.some(({ id }) => id === previous))
            device.value = previous;
        showApps();
        if (devices.length === 0)
            note.textContent = `${whenNone}.`;
    }
    function show(loaded) {
        summary = loaded;
        showClosed(loaded);
        setDevices(usableDevices(loaded.devices), "No device to ask for");
    }
    function showUnavailable() {
        summary = null;
        result.hidden = true;
        closed.replaceChildren(textEl("p", "Not loaded, so it is unknown which apps close.", "muted"));
        setDevices([], "Devices not loaded");
    }
    function clear() {
        form.reset();
        result.hidden = true;
    }
    async function submit() {
        if (summary === null)
            return;
        const asker = summary.user_id;
        result.hidden = true;
        const answer = await askForApp(asker, { deviceId: device.value, app: app.value, seconds: Number(duration.value), reason: reason.value }, page);
        if (summary?.user_id !== asker)
            return;
        if (answer.sent)
            reason.value = "";
        result.textContent = answer.sent ? `${answer.text}.` : answer.text;
        result.hidden = false;
        if (answer.sent)
            await page.reload(asker, answer.text);
    }
    device.addEventListener("change", showApps);
    app.addEventListener("change", showNote);
    return { form, show, showUnavailable, clear, submit };
}
