import { KeyTextError, SIGNING_KEY_PREFIX, createSigningKey, decodeSigningKey, publicHalf, } from "./key-text.js";
const PROBLEMS = {
    empty: "Paste or fill in your key first.",
    not_a_vigil_key: `This is not a Vigil signing key. The key starts with ${SIGNING_KEY_PREFIX}`,
    wrong_kind: `This is another kind of Vigil key. A signing key starts with ${SIGNING_KEY_PREFIX}`,
    unsupported_version: "This key has a format that this page does not know.",
    truncated: "The key is cut short. Some characters at the end are missing.",
    too_long: "The key is too long. Check that it was pasted once and nothing else was.",
    mistyped: "One or more characters in the key are wrong.",
};
function byId(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing element #${id}`);
    return el;
}
const status = byId("key-status");
const steps = byId("key-steps");
const nameStep = byId("step-name");
const saveStep = byId("step-save");
const confirmStep = byId("step-confirm");
const doneStep = byId("step-done");
const nameForm = byId("name-form");
const saveForm = byId("save-form");
const confirmForm = byId("confirm-form");
const keyLabel = byId("key-label");
const saveUsername = byId("save-username");
const savePassword = byId("save-password");
const keyText = byId("key-text");
const copyKeyButton = byId("copy-key-btn");
const printButton = byId("print-sheet-btn");
const confirmUsername = byId("confirm-username");
const confirmPassword = byId("confirm-password");
const confirmShow = byId("confirm-show");
const restartButton = byId("restart-btn");
const publicKeyText = byId("public-key");
const keyIdText = byId("key-id");
const copyPublicButton = byId("copy-public-btn");
const sheet = byId("recovery-sheet");
const sheetName = byId("sheet-name");
const sheetKeyId = byId("sheet-key-id");
const sheetDate = byId("sheet-date");
const sheetKey = byId("sheet-key");
let created = null;
let keyIsOnClipboard = false;
function setStatus(message, tone = "info") {
    status.className = `banner banner-${tone}`;
    const polite = status.querySelector('[role="status"]');
    const assertive = status.querySelector('[role="alert"]');
    if (!polite || !assertive)
        throw new Error("Missing live regions of #key-status");
    polite.textContent = tone === "error" ? "" : message;
    assertive.textContent = tone === "error" ? message : "";
}
function showStep(step) {
    step.hidden = false;
    steps.replaceChildren(step);
}
function forgetKeyText() {
    for (const input of [savePassword, confirmPassword])
        input.value = "";
    for (const element of [keyText, sheetKey])
        element.textContent = "";
    sheet.hidden = true;
}
function showPasswordAsTyped(shown) {
    confirmShow.checked = shown;
    confirmPassword.type = shown ? "text" : "password";
}
function startAgain(focusHeading = false) {
    forgetKeyText();
    created = null;
    showPasswordAsTyped(false);
    setStatus("Nothing is created until you press the button.");
    showStep(nameStep);
    if (focusHeading) {
        nameStep.querySelector("h2")?.focus();
    }
}
function goToStep(step) {
    showStep(step);
    step.querySelector("h2")?.focus();
    history.replaceState(null, "", `#${step.id}`);
}
function groupsOfFour(text) {
    return (text.match(/.{1,4}/g) ?? []).join(" ");
}
function fillRecoverySheet(name, text, keyId) {
    sheetName.textContent = name;
    sheetKeyId.textContent = keyId;
    sheetDate.textContent = new Date().toLocaleDateString(undefined, { dateStyle: "long" });
    sheetKey.textContent = `${SIGNING_KEY_PREFIX} ${groupsOfFour(text.slice(SIGNING_KEY_PREFIX.length))}`;
    sheet.hidden = false;
}
async function createKey() {
    const label = keyLabel.value.trim();
    if (label === "") {
        setStatus("Give the key a name first.", "error");
        return;
    }
    const { text, ...half } = await createSigningKey();
    const name = `Vigil signing key, ${label}`;
    created = half;
    saveUsername.value = name;
    confirmUsername.value = name;
    savePassword.value = text;
    keyText.textContent = text;
    fillRecoverySheet(name, text, half.keyId);
    setStatus("Your key was created on this device.");
    goToStep(saveStep);
}
async function finishSaving() {
    if (keyIsOnClipboard) {
        keyIsOnClipboard = false;
        await navigator.clipboard.writeText("").catch(() => undefined);
    }
    forgetKeyText();
    setStatus("The key is no longer on this page. Now check your saved copy.");
    goToStep(confirmStep);
}
async function confirmKey() {
    try {
        const seed = await decodeSigningKey(confirmPassword.value);
        const half = await publicHalf(seed);
        seed.fill(0);
        if (half.publicKey !== created?.publicKey) {
            setStatus("This is a complete signing key, but not the one you just created.", "error");
            return;
        }
        forgetKeyText();
        publicKeyText.textContent = half.publicKey;
        keyIdText.textContent = half.keyId;
        setStatus("Your saved key works.", "ok");
        goToStep(doneStep);
    }
    catch (err) {
        if (!(err instanceof KeyTextError))
            throw err;
        setStatus(PROBLEMS[err.problem], "error");
    }
}
async function copyText(text, done) {
    try {
        await navigator.clipboard.writeText(text);
        setStatus(done);
        return true;
    }
    catch {
        setStatus("The browser did not allow copying. Select the text and copy it yourself.", "error");
        return false;
    }
}
function run(action) {
    action().catch(() => {
        setStatus("This browser cannot work with signing keys. Update it, or use vigilctl keygen --format text.", "error");
    });
}
function onSubmit(form, handler) {
    let pending = false;
    form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (pending)
            return;
        pending = true;
        run(() => handler().finally(() => {
            pending = false;
        }));
    });
}
onSubmit(nameForm, createKey);
onSubmit(saveForm, finishSaving);
onSubmit(confirmForm, confirmKey);
copyKeyButton.addEventListener("click", () => run(async () => {
    const copied = await copyText(keyText.textContent ?? "", "Key copied. Paste it into your password manager now.");
    keyIsOnClipboard = keyIsOnClipboard || copied;
}));
printButton.addEventListener("click", () => window.print());
confirmShow.addEventListener("change", () => showPasswordAsTyped(confirmShow.checked));
restartButton.addEventListener("click", () => startAgain(true));
copyPublicButton.addEventListener("click", () => run(async () => {
    await copyText(publicKeyText.textContent ?? "", "Public key copied.");
}));
window.addEventListener("pagehide", () => startAgain(false));
if (window.isSecureContext) {
    startAgain();
}
else {
    steps.replaceChildren();
    setStatus("Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.", "error");
}
