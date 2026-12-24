import {
  KeyTextError,
  type KeyTextProblem,
  type SigningKeyPublicHalf,
  SIGNING_KEY_PREFIX,
  createSigningKey,
  decodeSigningKey,
  publicHalf,
} from "./key-text.js";

const PROBLEMS: Record<KeyTextProblem, string> = {
  empty: "Paste or fill in your key first.",
  not_a_vigil_key: `This is not a Vigil signing key. The key starts with ${SIGNING_KEY_PREFIX}`,
  wrong_kind: `This is another kind of Vigil key. A signing key starts with ${SIGNING_KEY_PREFIX}`,
  unsupported_version: "This key has a format that this page does not know.",
  truncated: "The key is cut short. Some characters at the end are missing.",
  too_long: "The key is too long. Check that it was pasted once and nothing else was.",
  mistyped: "One or more characters in the key are wrong.",
};

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

const status = byId<HTMLDivElement>("key-status");
const steps = byId<HTMLDivElement>("key-steps");
const nameStep = byId<HTMLElement>("step-name");
const saveStep = byId<HTMLElement>("step-save");
const confirmStep = byId<HTMLElement>("step-confirm");
const doneStep = byId<HTMLElement>("step-done");

const nameForm = byId<HTMLFormElement>("name-form");
const saveForm = byId<HTMLFormElement>("save-form");
const confirmForm = byId<HTMLFormElement>("confirm-form");

const keyLabel = byId<HTMLInputElement>("key-label");
const saveUsername = byId<HTMLInputElement>("save-username");
const savePassword = byId<HTMLInputElement>("save-password");
const keyText = byId<HTMLElement>("key-text");
const copyKeyButton = byId<HTMLButtonElement>("copy-key-btn");
const printButton = byId<HTMLButtonElement>("print-sheet-btn");
const confirmUsername = byId<HTMLInputElement>("confirm-username");
const confirmPassword = byId<HTMLInputElement>("confirm-password");
const confirmShow = byId<HTMLInputElement>("confirm-show");
const restartButton = byId<HTMLButtonElement>("restart-btn");
const publicKeyText = byId<HTMLElement>("public-key");
const keyIdText = byId<HTMLElement>("key-id");
const copyPublicButton = byId<HTMLButtonElement>("copy-public-btn");

const sheet = byId<HTMLElement>("recovery-sheet");
const sheetName = byId<HTMLElement>("sheet-name");
const sheetKeyId = byId<HTMLElement>("sheet-key-id");
const sheetDate = byId<HTMLElement>("sheet-date");
const sheetKey = byId<HTMLElement>("sheet-key");

let created: SigningKeyPublicHalf | null = null;
let keyIsOnClipboard = false;

function setStatus(message: string, tone: "info" | "ok" | "error" = "info"): void {
  status.className = `banner banner-${tone}`;
  const polite = status.querySelector('[role="status"]');
  const assertive = status.querySelector('[role="alert"]');
  if (!polite || !assertive) throw new Error("Missing live regions of #key-status");
  polite.textContent = tone === "error" ? "" : message;
  assertive.textContent = tone === "error" ? message : "";
}

function showStep(step: HTMLElement): void {
  step.hidden = false;
  steps.replaceChildren(step);
}

function forgetKeyText(): void {
  for (const input of [savePassword, confirmPassword]) input.value = "";
  for (const element of [keyText, sheetKey]) element.textContent = "";
  sheet.hidden = true;
}

function showPasswordAsTyped(shown: boolean): void {
  confirmShow.checked = shown;
  confirmPassword.type = shown ? "text" : "password";
}

function startAgain(focusHeading = false): void {
  forgetKeyText();
  created = null;
  showPasswordAsTyped(false);
  setStatus("Nothing is created until you press the button.");
  showStep(nameStep);
  if (focusHeading) {
    nameStep.querySelector("h2")?.focus();
  }
}

function goToStep(step: HTMLElement): void {
  showStep(step);
  step.querySelector("h2")?.focus();
  history.replaceState(null, "", `#${step.id}`);
}

function groupsOfFour(text: string): string {
  return (text.match(/.{1,4}/g) ?? []).join(" ");
}

function fillRecoverySheet(name: string, text: string, keyId: string): void {
  sheetName.textContent = name;
  sheetKeyId.textContent = keyId;
  sheetDate.textContent = new Date().toLocaleDateString(undefined, { dateStyle: "long" });
  sheetKey.textContent = `${SIGNING_KEY_PREFIX} ${groupsOfFour(text.slice(SIGNING_KEY_PREFIX.length))}`;
  sheet.hidden = false;
}

async function createKey(): Promise<void> {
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

async function finishSaving(): Promise<void> {
  if (keyIsOnClipboard) {
    keyIsOnClipboard = false;
    await navigator.clipboard.writeText("").catch(() => undefined);
  }
  forgetKeyText();
  setStatus("The key is no longer on this page. Now check your saved copy.");
  goToStep(confirmStep);
}

async function confirmKey(): Promise<void> {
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
  } catch (err) {
    if (!(err instanceof KeyTextError)) throw err;
    setStatus(PROBLEMS[err.problem], "error");
  }
}

async function copyText(text: string, done: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    setStatus(done);
    return true;
  } catch {
    setStatus("The browser did not allow copying. Select the text and copy it yourself.", "error");
    return false;
  }
}

function run(action: () => Promise<void>): void {
  action().catch(() => {
    setStatus(
      "This browser cannot work with signing keys. Update it, or use vigilctl keygen --format text.",
      "error"
    );
  });
}

function onSubmit(form: HTMLFormElement, handler: () => Promise<void>): void {
  let pending = false;
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (pending) return;
    pending = true;
    run(() =>
      handler().finally(() => {
        pending = false;
      })
    );
  });
}

onSubmit(nameForm, createKey);
onSubmit(saveForm, finishSaving);
onSubmit(confirmForm, confirmKey);
copyKeyButton.addEventListener("click", () =>
  run(async () => {
    const copied = await copyText(keyText.textContent ?? "", "Key copied. Paste it into your password manager now.");
    keyIsOnClipboard = keyIsOnClipboard || copied;
  })
);
printButton.addEventListener("click", () => window.print());
confirmShow.addEventListener("change", () => showPasswordAsTyped(confirmShow.checked));
restartButton.addEventListener("click", () => startAgain(true));
copyPublicButton.addEventListener("click", () =>
  run(async () => {
    await copyText(publicKeyText.textContent ?? "", "Public key copied.");
  })
);
window.addEventListener("pagehide", () => startAgain(false));

if (window.isSecureContext) {
  startAgain();
} else {
  steps.replaceChildren();
  setStatus(
    "Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.",
    "error"
  );
}
