// The page on which an ally signs a pause that the console opened it for. It takes the signing key, so it may send
// nothing: see signing-page.ts.
import { saveLink, textEl } from "./elements.js";
import { PAUSE_LENGTHS, REASON_PROBLEMS, pauseInAddress, pausePayload, reasonProblem, signPause, } from "./sign-pause.js";
import { NOT_THE_KEY, keyAtFault, randomText, signingProblem } from "./signing.js";
import { byId, startSigningPage } from "./signing-page.js";
import { showProblem, showStatus } from "./status.js";
/** How often the times on the page follow the clock. */
const REFRESH_MS = 10_000;
const form = byId("pause-sign-form");
const steps = byId("pause-sign-steps");
const summary = byId("pause-sign-summary");
const reason = byId("pause-sign-reason");
const exactPause = byId("pause-sign-exact");
const key = byId("pause-sign-key");
const result = byId("pause-sign-result");
const saveFile = byId("pause-sign-save");
let asked = null;
function say(message, isError = false) {
    showStatus(byId("pause-sign-status"), message, isError);
}
/** Says why nothing was signed, beside the field at fault. */
function refuse(message, field = null) {
    showProblem(byId("pause-sign-status"), form, message, field);
}
function nowSecs() {
    return Math.floor(Date.now() / 1000);
}
function time(unixSecs) {
    return new Date(unixSecs * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
function showExact(payload) {
    exactPause.textContent = JSON.stringify(JSON.parse(payload), null, 2);
}
/** Shows what would be signed now. What was signed before is no longer offered. */
function show() {
    result.hidden = true;
    saveFile.replaceChildren();
    steps.hidden = asked === null;
    if (!asked)
        return;
    const now = nowSecs();
    summary.replaceChildren(textEl("p", `You sign a pause for the device ${asked.deviceId}.`), textEl("p", `It lasts ${PAUSE_LENGTHS[asked.seconds]} from the moment that you sign. If you sign now, it ends ${time(now + asked.seconds)}.`));
    showExact(pausePayload(asked, reason.value, now, randomText()));
}
/** Takes a key out of the field for the reason at once, before the page shows it or signs it. */
function readReason() {
    if (reasonProblem(reason.value) === "holds_key") {
        reason.value = "";
        refuse(REASON_PROBLEMS.holds_key, reason);
    }
    show();
}
/** Reads what the console asked for. */
function open() {
    key.value = "";
    asked = pauseInAddress(document.URL);
    show();
    if (!asked) {
        say("This page does not know which pause to sign. In the console, choose the device and the length under Pause a Device, and open this page from there. If somebody asked for the pause, open their request again.", true);
    }
}
async function sign() {
    const toSign = asked;
    const why = reason.value;
    if (!toSign)
        return;
    const problem = reasonProblem(why);
    if (problem !== null) {
        refuse(REASON_PROBLEMS[problem], reason);
        return;
    }
    try {
        const now = nowSecs();
        const signed = await signPause(toSign, why, now, randomText(), key.value);
        if (!signed) {
            refuse(NOT_THE_KEY, key);
            return;
        }
        // Something on the page changed while this was signed.
        if (asked !== toSign || reason.value !== why)
            return;
        showExact(signed.payload_jcs);
        saveFile.replaceChildren(saveLink("Save the Signed Pause", "vigil-pause.signed.json", signed));
        byId("pause-sign-until").textContent = time(now + toSign.seconds);
        byId("pause-sign-key-id").textContent = signed.moderator_key_id;
        key.value = "";
        result.hidden = false;
        say("The pause is signed, and your key is no longer on this page. Now save it");
        result.querySelector("h2")?.focus();
    }
    catch (err) {
        refuse(signingProblem(err, "vigilctl sign-grant"), keyAtFault(err, key));
    }
}
reason.addEventListener("input", readReason);
startSigningPage({
    form,
    key,
    say,
    sign,
    start: () => {
        // A browser can put an old text back.
        reason.value = "";
        open();
        window.addEventListener("hashchange", open);
        // What was signed stays as it was.
        window.setInterval(() => {
            if (result.hidden)
                show();
        }, REFRESH_MS);
    },
});
