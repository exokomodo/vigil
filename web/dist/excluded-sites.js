// Whether the rules ask for reports of blocked searches and labelled pages, and what is in one. And the sites that content
// analysis never looks at: which ones the rules have, and how an ally adds some. Both are part of the signed rules, so this
// page changes nothing by itself. No client reads the text or the pictures of pages yet, and index.html says so.
import { readDomain } from "./ask-access.js";
import { signSteps, stepList } from "./block-suggestions.js";
import { textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
/** `MAX_EXCLUDED_SITES` in crates/vigil-core/src/excluded_sites.rs. */
const MOST_SITES = 500;
const NOT_A_SITE = "This is not the name of a public website. Write one name on each line, such as example.com, without a star. Addresses of devices at home are always left out, so they do not belong here.";
const PROBLEMS = {
    not_a_website: NOT_A_SITE,
    shared_domain: "Anybody can have a site under this name, so this would leave out the sites of strangers too. Write the full name of the one site that you mean.",
};
const PROBLEM_UNKNOWN = "The server refuses this site for a reason that this page does not know.";
const NOTHING_TYPED = "Write at least one site first.";
const TOO_MANY = `The rules can hold at most ${MOST_SITES} sites. Check fewer at once.`;
const REPORTED = "Vigil's extension in browsers on Linux reports each blocked search for adult content or for ways around the filter, and each page that is blocked because it labels itself as adult.";
/** What a finding of the extension has. `ContentFinding` in crates/vigil-core/src/content.rs has no field for anything else. */
const IN_A_REPORT = "A report says which of these it was, when, on which device, and whether it was blocked. It never has the words, the address or name of the website, or any text or picture of the page.";
const DURING_A_PAUSE = "During a pause these can open, and are still reported. Nothing is reported from a website that an ally left out or approved for a while.";
/** Whether one entry asks for reports, and what is sent then. */
export function reportSection(entry, label) {
    const { device_ids, not_in_use_device_ids: notInUse, version, reports_findings: isOn } = entry;
    const names = (ids) => ids.map(label).join(", ");
    const on = device_ids.length === 0 ? "" : `${names(device_ids)}: `;
    if (version === null)
        return { heading: `${on}Off. There are no rules yet.`, notes: [] };
    const rules = `version ${version} of the rules`;
    const other = notInUse.length === 0 ? [] : [`Not known to use these rules, so it may be different there: ${names(notInUse)}.`];
    if (typeof isOn !== "boolean")
        return { heading: `${on}Unknown. The server did not say what ${rules} ask for.`, notes: other };
    if (!isOn)
        return { heading: `${on}Off in ${rules}. Allies do not hear about blocked searches or pages.`, notes: other };
    return { heading: `${on}On in ${rules}.`, notes: [REPORTED, IN_A_REPORT, DURING_A_PAUSE, ...other] };
}
/** The heading and the sites of one entry. */
export function excludedSection(entry, label) {
    const { device_ids, not_in_use_device_ids: notInUse, version, sites } = entry;
    const names = (ids) => ids.map(label).join(", ");
    const on = device_ids.length === 0 ? "" : `${names(device_ids)}: `;
    const notes = notInUse.length === 0
        ? []
        : [`Not known to use these rules, so the list there may be another one: ${names(notInUse)}.`];
    if (version === null)
        return { heading: `${on}There are no rules yet, so no ally added a site.`, notes: [], sites: [] };
    const rules = `version ${version} of the rules`;
    if (sites === null)
        return { heading: `${on}The server cannot read ${rules}, so the sites are unknown.`, notes, sites: [] };
    if (sites.length === 0)
        return { heading: `${on}No ally added a site in ${rules}.`, notes, sites };
    return { heading: `${on}Added in ${rules}, each with every name below it:`, notes, sites };
}
/** What somebody typed, one site on each line or between commas. Only the names of sites go to the server. */
export async function checkSites(typed, page) {
    const entries = typed.split(/[\n,]/).map((entry) => entry.trim()).filter(Boolean);
    const read = entries.map((entry) => ({ typed: entry, host: readDomain(entry) }));
    const hosts = read.flatMap(({ host }) => (host === null ? [] : [host]));
    const answers = hosts.length === 0
        ? []
        : await page.request("/api/v1/mod/excluded-sites/check", {
            method: "POST",
            body: JSON.stringify({ sites: hosts }),
        });
    if (answers.length !== hosts.length)
        throw new Error("the server did not answer for every site");
    const sites = new Set();
    const refused = [];
    let next = 0;
    for (const { typed, host } of read) {
        const answer = host === null ? { problem: "not_a_website" } : answers[next++];
        if (answer && "site" in answer)
            sites.add(answer.site);
        else {
            const problem = answer?.problem ?? "";
            refused.push({ typed, why: Object.hasOwn(PROBLEMS, problem) ? PROBLEMS[problem] : PROBLEM_UNKNOWN });
        }
    }
    return { sites: [...sites], refused };
}
/** How the ally puts the sites in the rules. */
export function addSteps(sites) {
    const names = sites.map((site) => JSON.stringify(site)).join(", ");
    return [
        {
            text: "Open the latest rules on the computer where you keep them. Use the file from before you signed it, not the signed one, and give it a policy_id that you never used before. If its part local_ai has a list named excluded_sites, add these names there and keep the others.",
            code: names,
        },
        {
            text: "Only if it has no such list: add this line right below [local_ai].",
            code: `excluded_sites = [${names}]`,
        },
        {
            text: "Only if it has no such list and the file ends in .json: add this right after the bracket that opens local_ai.",
            code: `"excluded_sites": [${names}],`,
        },
        ...signSteps("Publish policy.signed.json, together with lists.blk if you have it, under Publish Signed Rules on this page. It names each site that you added before you publish them."),
    ];
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
function listOf(items) {
    const list = document.createElement("ul");
    list.append(...items.map((item) => textEl("li", item)));
    return list;
}
/**
 * The list in the element `${view}-excluded-sites` and what is reported in `${view}-finding-reports`, for the user or for
 * a moderator.
 */
export function setupExcludedSites(view, page) {
    const box = find(`${view}-excluded-sites`);
    const reports = find(`${view}-finding-reports`);
    const users = view === "user" ? "/api/v1/user" : "/api/v1/mod/users";
    let latestLoad = 0;
    function say(aboutSites, aboutReports) {
        box.replaceChildren(textEl("p", aboutSites, "muted"));
        reports.replaceChildren(textEl("p", aboutReports, "muted"));
    }
    async function show(userId, label) {
        const thisLoad = ++latestLoad;
        say("Loading the sites…", "Loading what is reported…");
        try {
            const entries = await page.request(`${users}/${encodeURIComponent(userId)}/excluded-sites`);
            if (thisLoad !== latestLoad)
                return;
            const sections = entries.map((entry) => excludedSection(entry, label));
            reports.replaceChildren(...entries
                .map((entry) => reportSection(entry, label))
                .flatMap(({ heading, notes }) => [textEl("p", heading), ...notes.map((note) => textEl("p", note, "muted"))]));
            box.replaceChildren(...sections.flatMap(({ heading, notes, sites }) => [
                textEl("p", heading),
                ...(sites.length > 0 ? [listOf(sites)] : []),
                ...notes.map((note) => textEl("p", note, "muted")),
            ]));
        }
        catch (err) {
            if (thisLoad !== latestLoad)
                return;
            const failure = reportFailure(`${view}_excluded_sites`, err);
            say(failure, failure);
        }
    }
    function showUnavailable(aboutSites = "Not loaded, so the sites that an ally added are unknown.", aboutReports = "Not loaded, so it is unknown what is reported.") {
        latestLoad++;
        say(aboutSites, aboutReports);
    }
    return { show, showUnavailable };
}
/** The form with which a moderator checks sites and learns how to add them. */
export function setupSiteForm(page) {
    const form = find("sites-form");
    const typed = find("sites-typed");
    const result = find("sites-result");
    let latestCheck = 0;
    // An answer about other sites than those in the form would mislead.
    function forget() {
        latestCheck++;
        result.replaceChildren();
    }
    function clear() {
        form.reset();
        forget();
    }
    function parts({ sites, refused }) {
        const shown = [];
        if (refused.length > 0) {
            shown.push(textEl("h3", "Refused"), listOf(refused.map(({ typed, why }) => `${typed}: ${why}`)));
        }
        if (sites.length === 0)
            return shown;
        return [
            ...shown,
            textEl("h3", "Can be added"),
            listOf(sites.map((site) => `${site}, with every name below it`)),
            textEl("p", "This loosens the rules: nothing is reported from these sites, and once a client reads pages, it will not look at any page there. If one is a search engine, a browser extension that is connected to Vigil on Linux will not check a search there before it is sent. Nothing changed yet. Only you can add them, with your signing key. If a device has rules of its own, change those too."),
            stepList(addSteps(sites), page),
        ];
    }
    async function submit() {
        forget();
        const thisCheck = latestCheck;
        const count = typed.value.split(/[\n,]/).filter((entry) => entry.trim()).length;
        if (count === 0 || count > MOST_SITES) {
            page.setStatus(count === 0 ? NOTHING_TYPED : TOO_MANY, true, "sites");
            return;
        }
        try {
            const checked = await checkSites(typed.value, page);
            if (thisCheck !== latestCheck)
                return;
            result.replaceChildren(...parts(checked));
            const { sites, refused } = checked;
            page.setStatus(`Sites that can be added: ${sites.length}. Refused: ${refused.length}. Nothing changed yet`, refused.length > 0);
        }
        catch (err) {
            if (thisCheck === latestCheck)
                page.setStatus(reportFailure("check_sites", err), true);
        }
    }
    typed.addEventListener("input", forget);
    return { form, submit, clear };
}
