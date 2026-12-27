// The page on which an ally chooses and signs the first rules for somebody. It takes the signing key, so it may send
// nothing: the signed rules leave it as a file that the ally saves, and publishes on the main page.
import { textEl } from "./elements.js";
import { KEY_PROBLEMS, KeyTextError } from "./key-text.js";
import { showStatus } from "./status.js";
import { firstRules, hasHours, isUserId, signRules, userInAddress, } from "./starter-rules.js";
function byId(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing element #${id}`);
    return el;
}
const form = byId("sign-form");
const person = byId("sign-person");
const profile = byId("sign-profile");
const summary = byId("sign-summary");
const exactRules = byId("sign-exact");
const key = byId("sign-key");
const result = byId("sign-result");
const keyId = byId("sign-key-id");
const file = byId("sign-file");
const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
const profiles = JSON.parse(byId("starter-rules").textContent ?? "[]");
let payload = null;
function say(message, isError = false) {
    showStatus(byId("sign-status"), message, isError);
}
function randomText() {
    const bytes = crypto.getRandomValues(new Uint8Array(8));
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
/** Shows what would be signed. Any change makes new rules, so what is on the page is what the key signs. */
function show() {
    result.hidden = true;
    file.replaceChildren();
    const chosen = profiles[Number(profile.value)];
    const userId = person.value.trim();
    summary.replaceChildren();
    payload = null;
    exactRules.textContent = "Enter whose rules these are first.";
    if (!chosen)
        return;
    summary.append(textEl("p", chosen.summary));
    if (hasHours(chosen)) {
        summary.append(textEl("p", `The hours are in the time zone of this browser: ${timeZone}.`));
    }
    if (!isUserId(userId))
        return;
    payload = firstRules(chosen, userId, Math.floor(Date.now() / 1000), timeZone, randomText());
    exactRules.textContent = JSON.stringify(JSON.parse(payload), null, 2);
}
async function sign() {
    if (payload === null) {
        say("Enter the ID of the person. It starts with usr_, and the console fills it in when you come from there.", true);
        return;
    }
    const toSign = payload;
    try {
        const signed = await signRules(toSign, key.value);
        // The rules on the page changed while these were signed.
        if (payload !== toSign)
            return;
        const link = document.createElement("a");
        link.href = `data:application/json,${encodeURIComponent(JSON.stringify(signed))}`;
        link.download = "vigil-rules.signed.json";
        link.className = "btn btn-primary";
        link.textContent = "Save the Signed Rules";
        file.replaceChildren(link);
        keyId.textContent = signed.moderator_key_id;
        key.value = "";
        result.hidden = false;
        say("The rules are signed, and your key is no longer on this page. Now save them");
        result.querySelector("h2")?.focus();
    }
    catch (err) {
        say(err instanceof KeyTextError
            ? KEY_PROBLEMS[err.problem]
            : "This browser cannot work with signing keys. Update it, or use vigilctl sign-policy.", true);
    }
}
let pending = false;
form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (pending)
        return;
    pending = true;
    void sign().finally(() => {
        pending = false;
    });
});
profile.addEventListener("change", show);
person.addEventListener("input", show);
window.addEventListener("pagehide", () => {
    key.value = "";
});
if (window.isSecureContext) {
    person.value = userInAddress(document.URL) ?? "";
    profile.replaceChildren(...profiles.map(({ name }, index) => new Option(name, String(index))));
    show();
    form.hidden = false;
    say("Nothing is signed until you press the button.");
}
else {
    say("Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.", true);
}
