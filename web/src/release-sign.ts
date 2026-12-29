// The page on which a key holder signs the release of a device that the console opened it for. It takes the signing key, so
// it may send nothing: see signing-page.ts.

import { saveLink, textEl } from "./elements.js";
import {
  type CosignedEnvelope,
  RELEASE_LIFETIME_SECS,
  type ReleaseToSign,
  WAITING_PROBLEMS,
  addSignature,
  checkWaiting,
  readRelease,
  releaseEffects,
  releaseInAddress,
  releasePayload,
} from "./sign-release.js";
import { REASON_PROBLEMS, reasonProblem } from "./sign-pause.js";
import { randomText, signingProblem } from "./signing.js";
import { byId, startSigningPage } from "./signing-page.js";
import { showStatus } from "./status.js";

/** How often the times on the page follow the clock. */
const REFRESH_MS = 10_000;
/** Much more than a release with all its signatures has. */
const LARGEST_RELEASE = 64 * 1024;

const form = byId<HTMLFormElement>("release-sign-form");
const steps = byId<HTMLDivElement>("release-sign-steps");
const summary = byId<HTMLDivElement>("release-sign-summary");
const newPart = byId<HTMLDivElement>("release-sign-new");
const reason = byId<HTMLInputElement>("release-sign-reason");
const waitingPart = byId<HTMLDivElement>("release-sign-waiting");
const file = byId<HTMLInputElement>("release-sign-file");
const waitingSummary = byId<HTMLDivElement>("release-sign-waiting-summary");
const exact = byId<HTMLPreElement>("release-sign-exact");
const key = byId<HTMLInputElement>("release-sign-key");
const result = byId<HTMLElement>("release-sign-result");
const saveFile = byId<HTMLParagraphElement>("release-sign-save");

let asked: ReleaseToSign | null = null;
/** The text of the chosen file, which is checked again before it is signed. */
let waiting: string | null = null;
let latestRead = 0;

function say(message: string, isError = false): void {
  showStatus(byId<HTMLDivElement>("release-sign-status"), message, isError);
}

function nowSecs(): number {
  return Math.floor(Date.now() / 1000);
}

function time(unixSecs: number): string {
  return new Date(unixSecs * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function showExact(payload: string): void {
  exact.textContent = JSON.stringify(JSON.parse(payload), null, 2);
}

/** What is signed is no longer offered once something on the page changes. */
function dropResult(): void {
  result.hidden = true;
  saveFile.replaceChildren();
}

function showNew(toSign: ReleaseToSign): void {
  showExact(releasePayload(toSign, reason.value, nowSecs(), randomText()));
}

function showWaiting(toSign: ReleaseToSign): void {
  waitingSummary.replaceChildren();
  exact.textContent = "Choose the file with the release first.";
  if (waiting === null) return;
  const checked = checkWaiting(waiting, toSign, nowSecs());
  if ("problem" in checked) {
    waiting = null;
    say(WAITING_PROBLEMS[checked.problem], true);
    return;
  }
  const { envelope, message } = checked;
  const have = envelope.signatures.length;
  const missing = message.threshold - have - 1;
  waitingSummary.append(
    textEl("p", `Reason: ${message.reason}`),
    textEl("p", `It can be signed until ${time(message.expiresAt)}.`),
    textEl(
      "p",
      `Signatures in the file: ${have} of ${message.threshold}. ${missing > 0 ? `After yours, ${missing} more will be missing.` : "Yours would be the last one that is needed."} This page cannot check whether the others are genuine.`
    )
  );
  showExact(envelope.payload_jcs);
}

/** Shows what would be signed now. */
function show(): void {
  dropResult();
  steps.hidden = asked === null;
  if (!asked) return;
  summary.replaceChildren(
    textEl("p", `You sign the release of the device ${asked.deviceId}, which belongs to the person ${asked.userId}.`),
    ...releaseEffects(asked.holdersVersion).map((line, i) => {
      const paragraph = textEl("p", "");
      paragraph.append(i === 0 ? textEl("strong", line) : line);
      return paragraph;
    })
  );
  const isNew = asked.releaseId === null;
  newPart.hidden = !isNew;
  waitingPart.hidden = isNew;
  reason.required = isNew;
  file.required = !isNew;
  if (isNew) showNew(asked);
  else showWaiting(asked);
}

/** Takes a key out of the field for the reason at once, before the page shows it or signs it. */
function readReason(): void {
  if (reasonProblem(reason.value) === "holds_key") {
    reason.value = "";
    say(REASON_PROBLEMS.holds_key, true);
  }
  show();
}

async function readFile(): Promise<void> {
  const read = ++latestRead;
  waiting = null;
  show();
  const chosen = file.files?.[0];
  if (!chosen) return;
  let text = "";
  try {
    if (chosen.size <= LARGEST_RELEASE) text = await chosen.text();
  } catch {
    // It is refused below like any other file without a release.
  }
  if (read !== latestRead) return;
  waiting = text;
  say("Compare the reason and the device with what the console shows. Nothing is signed until you press the button.");
  show();
}

/** Reads what the console asked for. */
function open(): void {
  latestRead++;
  key.value = "";
  file.value = "";
  waiting = null;
  asked = releaseInAddress(document.URL);
  show();
  if (!asked) {
    say(
      "This page does not know which release to sign. In the console, go to Release a Device, and open this page from there.",
      true
    );
  }
}

/** The message without the signature of this key, or null after it was said what is wrong. */
function messageToSign(toSign: ReleaseToSign): CosignedEnvelope | null {
  if (toSign.releaseId === null) {
    const problem = reasonProblem(reason.value);
    if (problem === null) {
      return { payload_jcs: releasePayload(toSign, reason.value, nowSecs(), randomText()), signatures: [] };
    }
    say(REASON_PROBLEMS[problem], true);
    reason.focus();
    return null;
  }
  if (waiting === null) {
    say("Choose the file with the release that you saved in the console first.", true);
    file.focus();
    return null;
  }
  const checked = checkWaiting(waiting, toSign, nowSecs());
  if (!("problem" in checked)) return checked.envelope;
  say(WAITING_PROBLEMS[checked.problem], true);
  return null;
}

async function sign(): Promise<void> {
  const toSign = asked;
  if (!toSign) return;
  const message = messageToSign(toSign);
  if (!message) return;
  const [why, text] = [reason.value, waiting];
  try {
    const signed = await addSignature(message, toSign, key.value);
    if (!signed) {
      say("This is not the key of the ally who opened this page from their console, so nothing was signed.", true);
      return;
    }
    // Something on the page changed while this was signed.
    if (asked !== toSign || reason.value !== why || waiting !== text) return;
    showExact(signed.payload_jcs);
    saveFile.replaceChildren(saveLink("Save the Signed Release", "vigil-release.signed.json", signed));
    byId("release-sign-until").textContent = time(readRelease(signed)?.expiresAt ?? nowSecs() + RELEASE_LIFETIME_SECS);
    byId("release-sign-next").textContent =
      toSign.releaseId === null
        ? "Under Ask for a Release, choose the file that you saved and press Ask for This Release."
        : "Beside the release that waits, choose the file that you saved and press Sign This Release.";
    byId("release-sign-key-id").textContent = toSign.keyId;
    key.value = "";
    result.hidden = false;
    say("The release is signed, and your key is no longer on this page. Now save it");
    result.querySelector("h2")?.focus();
  } catch (err) {
    say(signingProblem(err, toSign.releaseId === null ? "vigilctl sign-release" : "vigilctl cosign"), true);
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
    open();
    window.addEventListener("hashchange", open);
    // What was signed stays as it was.
    window.setInterval(() => {
      if (result.hidden) show();
    }, REFRESH_MS);
  },
});
