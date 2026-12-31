// The page on which an ally signs their last rules again, with new dates and the newest list of sites. It takes the
// signing key, so it may send nothing: see signing-page.ts.
import { saveRulesLink, textEl } from "./elements.js";
import { ageOf, isSignedByKey, readOldRules, renew } from "./renew-rules.js";
import { keyAtFault, randomText, signingProblem } from "./signing.js";
import { byId, startSigningPage } from "./signing-page.js";
import { signRules } from "./starter-rules.js";
import { showProblem, showStatus } from "./status.js";
const LARGEST_RULES = 2 * 1024 * 1024;
const form = byId("renew-form");
const oldFile = byId("renew-file");
const summary = byId("renew-summary");
const loss = byId("renew-loss");
const lossList = byId("renew-loss-list");
const agree = byId("renew-agree");
const exactRules = byId("renew-exact");
const key = byId("renew-key");
const result = byId("renew-result");
const saveFile = byId("renew-save");
const choices = JSON.parse(byId("rule-choices").textContent ?? "[]");
const newest = JSON.parse(byId("site-list").textContent ?? "null");
const older = JSON.parse(byId("older-lists").textContent ?? "{}");
let shown = null;
let latestRead = 0;
function say(message, isError = false) {
    showStatus(byId("renew-status"), message, isError);
}
/** Says why nothing was signed, beside the field at fault. */
function refuse(message, field = null) {
    showProblem(byId("renew-status"), form, message, field);
}
function day(unixSecs) {
    return new Date(unixSecs * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });
}
function listOf(lines) {
    const list = document.createElement("ul");
    list.append(...lines.map((line) => textEl("li", line)));
    return list;
}
function examples(renewal) {
    const parts = [
        ["Added", renewal.added],
        ["Removed", renewal.removed],
    ];
    const filled = parts.filter(([, names]) => names.length > 0);
    if (filled.length === 0)
        return [];
    const more = textEl("details", "", "details-box");
    more.append(textEl("summary", "Show some of these sites. Their names can be explicit"), ...filled.flatMap(([heading, names]) => [textEl("p", heading), listOf(names)]));
    return [more];
}
/** Shows what would be signed, or nothing without rules. */
function show(rules) {
    result.hidden = true;
    saveFile.replaceChildren();
    summary.replaceChildren();
    agree.checked = false;
    loss.hidden = true;
    exactRules.textContent = "Choose the file with your last signed rules first.";
    shown = null;
    if (!rules)
        return;
    const now = Math.floor(Date.now() / 1000);
    const renewal = renew(rules, newest, older, choices, now, randomText());
    const age = ageOf(rules, now, day);
    shown = { old: rules, renewal };
    const whom = rules.deviceId === null ? `every device of ${rules.userId}` : `the device ${rules.deviceId}`;
    const where = rules.deviceId === null ? " The console shows this ID beside the name." : "";
    summary.append(textEl("p", age.from), ...(age.warning === null ? [] : [textEl("p", age.warning, "banner banner-error")]), textEl("p", `For ${whom}.${where} Version ${renewal.version} takes the place of version ${rules.version}.`), textEl("p", `In force from ${day(renewal.startsAt)} until ${day(renewal.expiresAt)}. The old rules end ${day(rules.expiresAt)}.`), textEl("p", renewal.about), ...(renewal.changes.length > 0 ? [listOf(renewal.changes)] : []), ...examples(renewal), textEl("p", "Everything else stays as you signed it."));
    if (rules.namesKnownSites) {
        summary.append(textEl("p", "The rules also name a list of known sites. That one is not renewed here."));
    }
    lossList.replaceChildren(...renewal.losses.map((line) => textEl("li", line)));
    loss.hidden = renewal.losses.length === 0;
    exactRules.textContent = JSON.stringify(JSON.parse(renewal.payload), null, 2);
}
async function readChosen() {
    const read = ++latestRead;
    show(null);
    const file = oldFile.files?.[0];
    if (!file)
        return;
    let rules;
    try {
        rules = file.size > LARGEST_RULES ? { problem: "That file is too large for signed rules." } : readOldRules(await file.text());
    }
    catch {
        rules = { problem: "The file could not be read. Choose it again." };
    }
    if (read !== latestRead)
        return;
    if ("problem" in rules) {
        refuse(rules.problem, oldFile);
        return;
    }
    show(rules);
    say("Read what changes. Nothing is signed until you press the button.");
}
async function sign() {
    const toSign = shown;
    if (!toSign) {
        refuse("Choose the file with your last signed rules first.", oldFile);
        return;
    }
    if (toSign.renewal.losses.length > 0 && !agree.checked) {
        refuse("The new list can block less. Read what is lost, and tick the box if that is right. Nothing was signed.", agree);
        return;
    }
    try {
        if (!(await isSignedByKey(toSign.old, key.value))) {
            refuse("This key did not sign the rules in that file, or the file was changed. Nothing was signed. Use the key that you signed them with, or choose the file again. The console has a copy under What Changed in the Rules.", key);
            return;
        }
        const signed = await signRules(toSign.renewal.payload, key.value);
        // Another file was chosen while these were signed.
        if (shown !== toSign)
            return;
        saveFile.replaceChildren(saveRulesLink(signed));
        byId("renew-key-id").textContent = signed.moderator_key_id;
        key.value = "";
        result.hidden = false;
        say("The rules are signed, and your key is no longer on this page. Now save them");
        result.querySelector("h2")?.focus();
    }
    catch (err) {
        refuse(signingProblem(err, "vigilctl sign-policy"), keyAtFault(err, key));
    }
}
oldFile.addEventListener("change", () => void readChosen());
startSigningPage({ form, key, say, sign, start: () => void readChosen() });
