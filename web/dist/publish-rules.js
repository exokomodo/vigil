// Publishes rules that a moderator signed with vigilctl or on the page for the first rules, and the compiled list of sites that they name.
// The devices check the signature and the list again. Nothing here takes a private key.
import { categoryNames } from "./block-choices.js";
import { textEl } from "./elements.js";
import { exitWaitText } from "./exit-wait.js";
import { reportFailure } from "./failure-messages.js";
import { holdsPrivateKey, parseObject, readEnvelope } from "./grant-text.js";
import { NOT_VALID, promptText, readPrompts } from "./prompt-rules.js";
import { UNLISTED_MODES, canModeratorAct, deviceLabels, localTime } from "./readable.js";
// What the server takes at most.
const LARGEST_RULES = 2 * 1024 * 1024;
const LARGEST_LIST = 64 * 1024 * 1024;
const LIST_HEADER = 64;
const LIST_MAGIC = "VBLK0001";
const NO_RULES = "Choose the file with the signed rules first.";
const PRIVATE_KEY = "That file looks like a private key, not signed rules. It was not sent. Never choose your key here.";
const NOT_RULES = "That file does not hold signed rules, so nothing was sent. Choose the one that you saved after signing.";
const EXPIRED = "These rules have already expired, so nothing was sent. Give them a later end and sign them again.";
const NOT_YOURS = "These rules are for someone you are not an ally of, so nothing was sent.";
const ONLY_VIEWER = "You can only read this person's record, so you cannot publish rules for them.";
const OTHER_DEVICE = "These rules are for a device that this person does not have, so nothing was sent.";
const LIST_MISSING = "These rules name a list of sites. Choose that file too. Without it, the devices would keep their old rules.";
const LIST_NOT_USED = "These rules name no list of sites, so the devices would not use the one you chose. Put its digest in the rules and sign them again, or take the list out.";
const NOT_A_LIST = "That is not a list of sites that vigilctl made, so nothing was sent.";
const OTHER_LIST = "That is not the list that these rules name, so nothing was sent. Choose the list that was made together with them, or put the digest of this one in the rules and sign them again.";
const LIST_IS_HERE = "This server has the list of sites that the rules name, so you do not have to choose it below.";
const LIST_NOT_HERE = "This server does not have the list of sites that the rules name. Choose that file below. If you signed the rules on this server's page for the first rules, the list is too old by now: sign them there again.";
const KNOWN_SITES_MISSING = "These rules name a list of known sites. Choose that file too. Without it, the devices would keep their old rules.";
const KNOWN_SITES_NOT_USED = "These rules name no list of known sites, so the devices would not use the one that you chose. Take it out.";
function objectOf(value) {
    return typeof value === "object" && value !== null ? Object.fromEntries(Object.entries(value)) : {};
}
function countOf(value) {
    return Array.isArray(value) ? value.length : 0;
}
/** The section about sites that nobody listed, `null` without one, or `undefined` if it cannot be read. */
function readUnlisted(section) {
    if (section === undefined)
        return null;
    const { mode, list_sha256, starts_at = null, part_hosts, step_hosts } = objectOf(section);
    if (typeof mode !== "string" ||
        !Object.hasOwn(UNLISTED_MODES, mode) ||
        typeof list_sha256 !== "string" ||
        (starts_at !== null && typeof starts_at !== "number")) {
        return undefined;
    }
    return { mode, list: list_sha256, startsAt: starts_at, helperHosts: countOf(part_hosts) + countOf(step_hosts) };
}
/** What signed rules say, or why they cannot be published. */
export function readRules(text, nowSecs) {
    const envelope = readEnvelope(text);
    if (!envelope)
        return { problem: holdsPrivateKey(text) ? PRIVATE_KEY : NOT_RULES };
    const policy = parseObject(envelope.payload_jcs) ?? {};
    const { policy_id, user_id, device_id = null, policy_version, not_before, expires_at } = policy;
    if (typeof policy_id !== "string" ||
        typeof user_id !== "string" ||
        (device_id !== null && typeof device_id !== "string") ||
        typeof policy_version !== "number" ||
        typeof not_before !== "number" ||
        typeof expires_at !== "number") {
        return { problem: NOT_RULES };
    }
    if (expires_at <= nowSecs)
        return { problem: EXPIRED };
    const unlisted = readUnlisted(policy.unlisted_sites);
    if (unlisted === undefined)
        return { problem: NOT_RULES };
    const categories = objectOf(policy.categories);
    const deny = Array.isArray(categories.deny) ? categories.deny : [];
    const digest = categories.list_bundle_sha256;
    const domains = objectOf(policy.domains);
    const safesearch = objectOf(policy.safesearch);
    const hidesPictures = safesearch.hide_unknown_site_images === true;
    const { known_sites_sha256: pictureList } = safesearch;
    const apps = objectOf(policy.apps);
    const analysis = objectOf(policy.local_ai);
    const excluded = analysis.excluded_sites;
    return {
        envelope,
        userId: user_id,
        deviceId: device_id,
        version: policy_version,
        startsAt: not_before,
        expiresAt: expires_at,
        denied: deny.map(String),
        list: typeof digest === "string" && deny.length > 0 ? digest.trim().toLowerCase() : null,
        allowedSites: countOf(domains.allow),
        blockedSites: countOf(domains.deny),
        reportsFindings: analysis.enabled === true,
        excludedSites: Array.isArray(excluded) ? excluded.map(String) : [],
        prompts: readPrompts(policy.interrupts),
        exitWait: exitWaitText(policy.exit_wait_days),
        searchesOff: ["image", "video"].filter((kind) => safesearch[`block_${kind}_search`] === true),
        hidesPictures,
        closedApps: apps.close_denied === true ? (Array.isArray(apps.deny) ? apps.deny.map(String) : []) : null,
        // The list of the section about unlisted sites counts for the pictures too.
        knownSites: unlisted?.list ?? (hidesPictures && typeof pictureList === "string" ? pictureList : null),
        unlisted,
    };
}
/** Why these rules cannot be published for the people and devices that the moderator sees. */
export function audienceProblem(rules, users, devices) {
    const user = users.find(({ id }) => id === rules.userId);
    if (!user)
        return NOT_YOURS;
    if (!canModeratorAct(user.role))
        return ONLY_VIEWER;
    const known = devices.some(({ id, user_id }) => id === rules.deviceId && user_id === user.id);
    return rules.deviceId === null || known ? null : OTHER_DEVICE;
}
/** The digest in the header of a compiled list, or `null` if it is something else. */
export function listDigest(header) {
    const magic = String.fromCharCode(...header.slice(0, LIST_MAGIC.length));
    if (header.length < LIST_HEADER || magic !== LIST_MAGIC)
        return null;
    return Array.from(header.slice(32, LIST_HEADER), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function digestProblem(named, list, missing, notUsed) {
    if (named === null)
        return list ? notUsed : null;
    if (!list)
        return missing;
    if (list.size > LARGEST_LIST)
        return "That list is larger than 64 MB, so nothing was sent.";
    const digest = listDigest(new Uint8Array(await list.slice(0, LIST_HEADER).arrayBuffer()));
    if (digest === null)
        return NOT_A_LIST;
    return digest === named ? null : OTHER_LIST;
}
/** Why the rules cannot go out with `list`. Without one, it has to be on the server already. */
export async function listProblem(rules, list, isOnServer = false) {
    if (!list && isOnServer)
        return null;
    return digestProblem(rules.list, list, LIST_MISSING, LIST_NOT_USED);
}
export function knownSitesProblem(rules, list) {
    return digestProblem(rules.knownSites, list, KNOWN_SITES_MISSING, KNOWN_SITES_NOT_USED);
}
/** What the moderator has to know about rules that block every site that nobody listed. */
export function unlistedLines(rules, devices, statuses) {
    const { unlisted } = rules;
    if (!unlisted)
        return [];
    const start = unlisted.startsAt !== null && unlisted.startsAt > rules.startsAt ? localTime(unlisted.startsAt) : null;
    const lines = [
        `${UNLISTED_MODES[unlisted.mode]}. Every other site is blocked.`,
        start === null
            ? "That starts as soon as a device uses the rules, without a learning week."
            : `That starts on ${start}. Until then other sites open, and each device notes which ones it would block.`,
        `Hosts that open only as a part or a step of other sites: ${unlisted.helperHosts}, besides those on the list.`,
        "Whoever runs the server can read which sites you approved. Tell the person whose devices these are before you publish the rules.",
    ];
    const reached = devices.filter(({ id, user_id }) => user_id === rules.userId && (rules.deviceId ?? id) === id);
    const unable = reached.filter(({ id }) => statuses.some((s) => s.device_id === id && !s.enforces));
    if (unable.length > 0) {
        const names = deviceNames(unable.map(({ id }) => id), devices);
        lines.push(`Not known to be able to block unlisted sites: ${names}. The server refuses these rules if they would reach such a device. Only a Linux computer with a new enough version of Vigil can do it. Update Vigil there, or sign rules for one device that can.`);
    }
    return lines;
}
/** What hiding pictures on unknown sites means for the person. */
function picturesLines(rules) {
    const where = rules.knownSites === null
        ? "that you did not approve, because the rules name no list of known sites. That is nearly the whole web"
        : "that is neither on the list of known sites nor approved by you. Many good sites are not on it, above all small and local ones";
    return [
        `Meant to hide pictures on every site ${where}. Text and links stay. Tell the person whose devices these are before you publish the rules.`,
        "Only Vigil's browser extension hides these pictures, in a browser that is connected to the Linux daemon. Update both first, because older ones ignore the rule.",
    ];
}
/** What closing denied apps means for the person. */
function closingLines(apps) {
    if (apps.length === 0)
        return ["Meant to close denied apps on computers, but the rules deny no app."];
    return [
        `Meant to close these apps on computers, also if they run already: ${apps.join(", ")}. Work that is not saved can be lost, and a browser or a launcher closes with everything in it. Tell the person whose devices these are before you publish the rules.`,
        "Only the Linux client closes apps for this so far.",
    ];
}
/** What the moderator is about to publish, one sentence each. */
export function summaryLines(rules, users, devices) {
    const user = users.find(({ id }) => id === rules.userId)?.display_name ?? rules.userId;
    const device = devices.find(({ id }) => id === rules.deviceId)?.name ?? rules.deviceId;
    const denied = categoryNames(rules.denied).join(", ");
    return [
        `Version ${rules.version}, for ${device === null ? `every device of ${user}` : `${device}, a device of ${user}`}.`,
        `In force from ${localTime(rules.startsAt)} until ${localTime(rules.expiresAt)}.`,
        rules.denied.length === 0
            ? "No category of sites is blocked."
            : rules.list === null
                ? `Meant to be blocked: ${denied}. The rules name no list of sites, so nothing blocks these yet.`
                : `Blocked: ${denied}. The rules name a list of sites.`,
        `Sites named in the rules: ${rules.allowedSites} allowed, ${rules.blockedSites} blocked.`,
        rules.searchesOff.length === 0
            ? "Image and video search stay on."
            : `Turned off: ${rules.searchesOff.join(" and ")} search, in browsers that have Vigil's extension connected.`,
        ...(rules.hidesPictures ? picturesLines(rules) : []),
        ...(rules.closedApps === null ? [] : closingLines(rules.closedApps)),
        rules.reportsFindings
            ? "Reported to allies: blocked searches for adult content or for ways around the filter, and blocked pages that label themselves as adult. A report has the kind, the time and the device, and never the words or the website. Only Vigil's extension in browsers on Linux reports these so far. Tell the person whose devices these are."
            : "Allies do not hear about blocked searches or pages.",
        ...(rules.excludedSites.length === 0
            ? []
            : [
                `Content analysis never looks at these sites: ${rules.excludedSites.join(", ")}. Nothing is reported from them. On a search engine that is one of them, a browser extension that is connected to Vigil on Linux does not check a search before it is sent. Nothing reads the text or the pictures of pages yet.`,
            ]),
        ...(rules.prompts === null ? [] : [rules.prompts === undefined ? NOT_VALID : promptText(rules.prompts)]),
        ...(rules.exitWait === null ? [] : [rules.exitWait]),
    ];
}
export const NOT_COMPARED = "Not compared, because this server does not know these settings";
const EFFECTS = [
    ["loosens", "Loosens"],
    ["unclear", "Vigil cannot tell whether these loosen or tighten"],
    ["tightens", "Tightens"],
];
function deviceNames(ids, devices) {
    return ids.map(deviceLabels(devices)).join(", ");
}
/** A section for each kind of change that there is, what is loosened first. */
export function effectSections(changes) {
    return EFFECTS.map(([effect, heading]) => ({
        heading,
        lines: changes.filter((change) => change.effect === effect).map(({ text }) => text),
    })).filter(({ lines }) => lines.length > 0);
}
/** What the new rules change: a heading and its sentences for each kind of change, what they loosen first. */
export function changeSections(comparison, devices) {
    const { version, device_ids, not_in_use_device_ids: notInUse } = comparison;
    const onDevices = device_ids.length === 0 ? "" : ` on ${deviceNames(device_ids, devices)}`;
    const sections = effectSections(comparison.changes);
    if (comparison.not_compared.length > 0) {
        sections.unshift({
            heading: NOT_COMPARED,
            lines: comparison.not_compared,
        });
    }
    const statements = [
        version === null
            ? `There are no earlier rules${onDevices} to compare with.`
            : `Compared with version ${version}, the latest rules${onDevices}.`,
    ];
    if (comparison.is_outdated) {
        statements.push("These rules need a higher version. Until then, the latest ones stay in force there.");
    }
    if (notInUse.length > 0) {
        statements.push(`Not known to use the latest rules: ${deviceNames(notInUse, devices)}. More or less than this can change there.`);
    }
    if (version !== null && sections.length === 0)
        statements.push("Nothing changes that Vigil can compare.");
    return [{ heading: statements.join(" "), lines: [] }, ...sections];
}
/** Asks what the rules change. Sends them without the signature, so that nobody can use them before they are published. */
export async function compareRules(rules, page) {
    return page.request("/api/v1/mod/policies/compare", {
        method: "POST",
        // The text is put in as it was signed, because parsing it here could round a large number.
        body: `{"policy":${rules.envelope.payload_jcs}}`,
    });
}
/** Uploads the lists first, so that no device is told to use a list that the server does not have. */
export async function publishRules(rules, list, page, knownSites = null) {
    for (const file of [list, knownSites]) {
        if (!file)
            continue;
        page.setStatus("Uploading the list of sites. This can take a minute");
        try {
            await page.request(`/api/v1/mod/users/${encodeURIComponent(rules.userId)}/category-lists`, {
                method: "POST",
                body: file,
            });
        }
        catch (err) {
            page.setStatus(reportFailure("upload_list", err), true);
            return false;
        }
    }
    try {
        await page.request("/api/v1/mod/policies", {
            method: "POST",
            body: JSON.stringify(rules.envelope),
        });
    }
    catch (err) {
        page.setStatus(reportFailure("publish_rules", err), true);
        return false;
    }
    await page.reload(`Published version ${rules.version} of the rules. The table of devices shows this version once a device uses it`);
    return true;
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function comparisonParts(answer, devices) {
    const parts = answer.comparisons.flatMap((comparison) => changeSections(comparison, devices).flatMap(({ heading, lines }) => {
        if (lines.length === 0)
            return [textEl("p", heading)];
        const list = document.createElement("ul");
        list.append(...lines.map((line) => textEl("li", line)));
        return [textEl("h3", heading), list];
    }));
    if (answer.other_key_device_ids.length > 0) {
        const names = deviceNames(answer.other_key_device_ids, devices);
        parts.push(textEl("p", `Rules from your key do not reach these devices, which take them from another ally: ${names}.`));
    }
    const note = "Not every device enforces every setting. The server made this comparison. To make it yourself, use vigilctl compare-policies.";
    return [...parts, textEl("p", note, "muted")];
}
/** The page on which the first rules of a person are signed. A browser does not send what is after `#`. */
export function signingPage(userId) {
    return `/rules-setup${userId === "" ? "" : `#${encodeURIComponent(userId)}`}`;
}
export function setupPublishRules(page) {
    const form = find("rules-form");
    const rulesFile = find("rules-file");
    const listFile = find("rules-list-file");
    const knownSitesFile = find("rules-known-sites-file");
    const submitButton = find("rules-submit-btn");
    const summary = find("rules-summary");
    const person = find("rules-person");
    const signingLink = find("rules-sign-link");
    let users = [];
    let devices = [];
    let statuses = [];
    let moderatorId = null;
    let latestRead = 0;
    let comparing = false;
    /** Whether the server has the list that the rules shown name. */
    let listOnServer = false;
    async function readChosen() {
        const file = rulesFile.files?.[0];
        if (!file)
            return { problem: NO_RULES };
        if (file.size > LARGEST_RULES)
            return { problem: NOT_RULES };
        const rules = readRules(await file.text(), Math.floor(Date.now() / 1000));
        if ("problem" in rules)
            return rules;
        const problem = audienceProblem(rules, users, devices);
        return problem === null ? rules : { problem };
    }
    async function showChosen() {
        const read = ++latestRead;
        comparing = false;
        listOnServer = false;
        summary.replaceChildren();
        if (!rulesFile.files?.length)
            return;
        const rules = await readChosen().catch(() => ({ problem: NOT_RULES }));
        if (read !== latestRead)
            return;
        if ("problem" in rules) {
            summary.replaceChildren(textEl("p", rules.problem));
            return;
        }
        const list = document.createElement("ul");
        const lines = [...summaryLines(rules, users, devices), ...unlistedLines(rules, devices, statuses)];
        list.append(...lines.map((line) => textEl("li", line)));
        const changes = document.createElement("div");
        changes.append(textEl("p", "Comparing these rules with the ones in force…", "muted"));
        summary.replaceChildren(list, changes);
        let parts;
        comparing = true;
        try {
            const answer = await compareRules(rules, page);
            if (read !== latestRead)
                return;
            listOnServer = answer.has_category_list === true;
            parts = comparisonParts(answer, devices);
            if (rules.list !== null)
                parts.unshift(textEl("p", listOnServer ? LIST_IS_HERE : LIST_NOT_HERE));
        }
        catch (err) {
            parts = [
                textEl("p", reportFailure("compare_rules", err)),
                textEl("p", "Before you publish them, compare them yourself with vigilctl compare-policies.", "muted"),
            ];
        }
        if (read !== latestRead)
            return;
        comparing = false;
        changes.replaceChildren(...parts);
    }
    function clear() {
        latestRead++;
        comparing = false;
        form.reset();
        summary.replaceChildren();
    }
    /** Offers the people whom the moderator may sign rules for. */
    function setPeople(whenNone) {
        const previous = person.value;
        const own = users.filter(({ role }) => canModeratorAct(role));
        const options = own.map(({ id, display_name }) => new Option(display_name, id));
        person.replaceChildren(...(options.length > 0 ? options : [new Option(whenNone, "")]));
        if (own.some(({ id }) => id === previous))
            person.value = previous;
        signingLink.href = signingPage(person.value);
    }
    /** Takes over who the moderator can publish for. Another moderator does not see what the last one chose. */
    function show(signedInId, knownUsers, knownDevices, unlisted) {
        if (moderatorId !== null && moderatorId !== signedInId)
            clear();
        moderatorId = signedInId;
        users = knownUsers;
        devices = knownDevices;
        statuses = unlisted;
        setPeople("Add a person first");
        submitButton.disabled = !users.some(({ role }) => canModeratorAct(role));
        void showChosen();
    }
    function showUnavailable() {
        latestRead++;
        comparing = false;
        summary.replaceChildren();
        users = [];
        devices = [];
        statuses = [];
        setPeople("Not loaded");
        submitButton.disabled = true;
    }
    async function submit() {
        if (comparing) {
            page.setStatus("The rules are still being compared, so nothing was sent. Publish them when you have seen what they change.", true);
            return;
        }
        const list = listFile.files?.[0] ?? null;
        const knownSites = knownSitesFile.files?.[0] ?? null;
        let rules;
        let problem;
        let field = "rules";
        try {
            rules = await readChosen();
            problem = "problem" in rules ? rules.problem : await listProblem(rules, list, listOnServer);
            if (!("problem" in rules)) {
                if (problem !== null)
                    field = "list";
                else {
                    problem = await knownSitesProblem(rules, knownSites);
                    field = "known-sites";
                }
            }
        }
        catch {
            page.setStatus("A file could not be read, so nothing was sent. Choose the files again.", true);
            return;
        }
        if ("problem" in rules || problem !== null) {
            page.setStatus(problem ?? NOT_RULES, true, field);
            return;
        }
        submitButton.disabled = true;
        const published = await publishRules(rules, list, page, knownSites);
        if (published)
            clear();
        else
            submitButton.disabled = false;
    }
    person.addEventListener("change", () => {
        signingLink.href = signingPage(person.value);
    });
    rulesFile.addEventListener("change", () => void showChosen());
    return { form, show, showUnavailable, clear, submit };
}
