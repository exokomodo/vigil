// What the pages have in common on which one key holder after the other signs a message: the release of a device, and a
// change of the people who can release it. They take the signing key, so they may send nothing: see signing-page.ts.
import { saveLink, textEl } from "./elements.js";
import { REASON_PROBLEMS, reasonProblem } from "./sign-pause.js";
import { addSignature, messageEnd } from "./sign-release.js";
import { NOT_THE_KEY, keyAtFault, randomText, signingProblem } from "./signing.js";
import { byId, startSigningPage } from "./signing-page.js";
import { showProblem, showStatus } from "./status.js";
/** How often the times of a new message follow the clock. */
const REFRESH_MS = 10_000;
/** Much more than a message with all its signatures has. */
const LARGEST_MESSAGE = 64 * 1024;
function nowSecs() {
    return Math.floor(Date.now() / 1000);
}
export function time(unixSecs) {
    return new Date(unixSecs * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
export function startCosignPage(kind) {
    const { prefix, words } = kind;
    const form = byId(`${prefix}-form`);
    const steps = byId(`${prefix}-steps`);
    const summary = byId(`${prefix}-summary`);
    const newPart = byId(`${prefix}-new`);
    const reason = byId(`${prefix}-reason`);
    const waitingPart = byId(`${prefix}-waiting`);
    const file = byId(`${prefix}-file`);
    const waitingSummary = byId(`${prefix}-waiting-summary`);
    const exact = byId(`${prefix}-exact`);
    const key = byId(`${prefix}-key`);
    const result = byId(`${prefix}-result`);
    const saveFile = byId(`${prefix}-save`);
    let asked = null;
    /** The text of the chosen file, which is checked again before it is signed. */
    let waiting = null;
    let latestRead = 0;
    function say(message, isError = false) {
        showStatus(byId(`${prefix}-status`), message, isError);
    }
    /** Says why nothing was signed, beside the field at fault. */
    function refuse(message, field = null) {
        showProblem(byId(`${prefix}-status`), form, message, field);
    }
    function showExact(payload) {
        exact.textContent = JSON.stringify(JSON.parse(payload), null, 2);
    }
    /** What was signed is no longer offered once something on the page changes. */
    function dropResult() {
        result.hidden = true;
        saveFile.replaceChildren();
    }
    function showNew() {
        if (asked && kind.isNew(asked))
            showExact(kind.payload(asked, reason.value, nowSecs(), randomText()));
    }
    /** Takes a key out of the field for the reason at once, before the page shows it or signs it. */
    function readReason() {
        if (reasonProblem(reason.value) === "holds_key") {
            reason.value = "";
            refuse(REASON_PROBLEMS.holds_key, reason);
        }
        dropResult();
        showNew();
    }
    function dropWaiting() {
        waiting = null;
        waitingSummary.replaceChildren();
        exact.textContent = words.chooseFirst;
    }
    async function readFile() {
        const read = ++latestRead;
        const toSign = asked;
        dropResult();
        dropWaiting();
        const chosen = file.files?.[0];
        if (!chosen || !toSign)
            return;
        let text = "";
        try {
            if (chosen.size <= LARGEST_MESSAGE)
                text = await chosen.text();
        }
        catch {
            // It is refused below like any other file without a message.
        }
        const checked = await kind.check(text, toSign, nowSecs());
        if (read !== latestRead)
            return;
        if ("problem" in checked) {
            refuse(checked.problem, file);
            return;
        }
        waiting = text;
        waitingSummary.replaceChildren(...checked.lines.map((line) => textEl("p", line)));
        showExact(checked.envelope.payload_jcs);
        say(words.compare);
    }
    /** Reads what the console asked for. */
    async function open() {
        const read = ++latestRead;
        key.value = "";
        file.value = "";
        steps.hidden = true;
        dropResult();
        dropWaiting();
        asked = kind.read(document.URL);
        if (!asked) {
            say(words.unknownAddress, true);
            return;
        }
        let described;
        try {
            described = await kind.describe(asked);
        }
        catch (err) {
            if (read === latestRead)
                say(signingProblem(err, words.newCommand), true);
            return;
        }
        if (read !== latestRead)
            return;
        const isNew = kind.isNew(asked);
        summary.replaceChildren(...described);
        newPart.hidden = !isNew;
        waitingPart.hidden = isNew;
        reason.required = isNew;
        file.required = !isNew;
        showNew();
        steps.hidden = false;
    }
    /** The message without the signature of this key, or null after it was said what is wrong. */
    async function messageToSign(toSign) {
        if (kind.isNew(toSign)) {
            const problem = reasonProblem(reason.value);
            if (problem === null) {
                return { payload_jcs: kind.payload(toSign, reason.value, nowSecs(), randomText()), signatures: [] };
            }
            refuse(REASON_PROBLEMS[problem], reason);
            return null;
        }
        if (waiting === null) {
            refuse(words.chooseFirst, file);
            return null;
        }
        const checked = await kind.check(waiting, toSign, nowSecs());
        if (!("problem" in checked))
            return checked.envelope;
        refuse(checked.problem, file);
        return null;
    }
    async function sign() {
        const toSign = asked;
        if (!toSign || steps.hidden)
            return;
        const [read, why] = [latestRead, reason.value];
        try {
            const message = await messageToSign(toSign);
            if (!message)
                return;
            const signed = await addSignature(message, toSign, key.value, kind.domain);
            if (!signed) {
                refuse(NOT_THE_KEY, key);
                return;
            }
            // Something on the page changed while this was signed.
            if (read !== latestRead || reason.value !== why)
                return;
            const end = messageEnd(signed);
            showExact(signed.payload_jcs);
            saveFile.replaceChildren(saveLink(words.saveLabel, words.fileName, signed));
            byId(`${prefix}-until`).textContent = end === null ? "an unknown time" : time(end);
            byId(`${prefix}-next`).textContent = kind.isNew(toSign) ? words.nextAfterNew : words.nextAfterWaiting;
            byId(`${prefix}-key-id`).textContent = toSign.keyId;
            key.value = "";
            result.hidden = false;
            say(words.signed);
            result.querySelector("h2")?.focus();
        }
        catch (err) {
            refuse(signingProblem(err, kind.isNew(toSign) ? words.newCommand : "vigilctl cosign"), keyAtFault(err, key));
        }
    }
    reason.addEventListener("input", readReason);
    file.addEventListener("change", () => void readFile());
    startSigningPage({
        form,
        key,
        say,
        sign,
        start: () => {
            // A browser can put an old text back.
            reason.value = "";
            void open();
            window.addEventListener("hashchange", () => void open());
            // What was signed stays as it was.
            window.setInterval(() => {
                if (result.hidden)
                    showNew();
            }, REFRESH_MS);
        },
    });
}
