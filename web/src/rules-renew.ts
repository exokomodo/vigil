// The page on which an ally signs their last rules again, with new dates and the newest list of sites. It takes the
// signing key, so it may send nothing: see rules-setup.ts.

import type { BlockChoice } from "./block-choices.js";
import { saveRulesLink, textEl } from "./elements.js";
import { type OldRules, type OlderLists, type Renewal, ageOf, isSignedByKey, readOldRules, renew } from "./renew-rules.js";
import { type SiteList, signRules, signingProblem } from "./starter-rules.js";
import { showStatus } from "./status.js";

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

const LARGEST_RULES = 2 * 1024 * 1024;

const form = byId<HTMLFormElement>("renew-form");
const oldFile = byId<HTMLInputElement>("renew-file");
const summary = byId<HTMLDivElement>("renew-summary");
const loss = byId<HTMLElement>("renew-loss");
const lossList = byId<HTMLUListElement>("renew-loss-list");
const agree = byId<HTMLInputElement>("renew-agree");
const exactRules = byId<HTMLPreElement>("renew-exact");
const key = byId<HTMLInputElement>("renew-key");
const result = byId<HTMLElement>("renew-result");
const saveFile = byId<HTMLParagraphElement>("renew-save");

const choices: BlockChoice[] = JSON.parse(byId("rule-choices").textContent ?? "[]");
const newest: SiteList | null = JSON.parse(byId("site-list").textContent ?? "null");
const older: OlderLists = JSON.parse(byId("older-lists").textContent ?? "{}");

let shown: { old: OldRules; renewal: Renewal } | null = null;
let latestRead = 0;

function say(message: string, isError = false): void {
  showStatus(byId<HTMLDivElement>("renew-status"), message, isError);
}

function randomText(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function day(unixSecs: number): string {
  return new Date(unixSecs * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });
}

function listOf(lines: string[]): HTMLUListElement {
  const list = document.createElement("ul");
  list.append(...lines.map((line) => textEl("li", line)));
  return list;
}

function examples(renewal: Renewal): HTMLElement[] {
  const parts = [
    ["Added", renewal.added],
    ["Removed", renewal.removed],
  ] as const;
  const filled = parts.filter(([, names]) => names.length > 0);
  if (filled.length === 0) return [];
  const more = textEl("details", "", "details-box");
  more.append(
    textEl("summary", "Show some of these sites. Their names can be explicit"),
    ...filled.flatMap(([heading, names]) => [textEl("p", heading), listOf(names)])
  );
  return [more];
}

/** Shows what would be signed, or nothing without rules. */
function show(rules: OldRules | null): void {
  result.hidden = true;
  saveFile.replaceChildren();
  summary.replaceChildren();
  agree.checked = false;
  loss.hidden = true;
  exactRules.textContent = "Choose the file with your last signed rules first.";
  shown = null;
  if (!rules) return;
  const now = Math.floor(Date.now() / 1000);
  const renewal = renew(rules, newest, older, choices, now, randomText());
  const age = ageOf(rules, now, day);
  shown = { old: rules, renewal };
  const whom = rules.deviceId === null ? `every device of ${rules.userId}` : `the device ${rules.deviceId}`;
  summary.append(
    textEl("p", age.from),
    ...(age.warning === null ? [] : [textEl("p", age.warning, "banner banner-error")]),
    textEl("p", `For ${whom}. Version ${renewal.version} takes the place of version ${rules.version}.`),
    textEl("p", `In force from ${day(renewal.startsAt)} until ${day(renewal.expiresAt)}. The old rules end ${day(rules.expiresAt)}.`),
    textEl("p", renewal.about),
    ...(renewal.changes.length > 0 ? [listOf(renewal.changes)] : []),
    ...examples(renewal),
    textEl("p", "Everything else stays as you signed it.")
  );
  if (rules.namesKnownSites) {
    summary.append(textEl("p", "The rules also name a list of known sites. That one is not renewed here."));
  }
  lossList.replaceChildren(...renewal.losses.map((line) => textEl("li", line)));
  loss.hidden = renewal.losses.length === 0;
  exactRules.textContent = JSON.stringify(JSON.parse(renewal.payload), null, 2);
}

async function readChosen(): Promise<void> {
  const read = ++latestRead;
  show(null);
  const file = oldFile.files?.[0];
  if (!file) return;
  let rules: OldRules | { problem: string };
  try {
    rules = file.size > LARGEST_RULES ? { problem: "That file is too large for signed rules." } : readOldRules(await file.text());
  } catch {
    rules = { problem: "The file could not be read. Choose it again." };
  }
  if (read !== latestRead) return;
  if ("problem" in rules) {
    say(rules.problem, true);
    return;
  }
  show(rules);
  say("Read what changes. Nothing is signed until you press the button.");
}

async function sign(): Promise<void> {
  const toSign = shown;
  if (!toSign) {
    say("Choose the file with your last signed rules first.", true);
    return;
  }
  if (toSign.renewal.losses.length > 0 && !agree.checked) {
    say("The new list can block less. Read what is lost, and tick the box if that is right. Nothing was signed.", true);
    agree.focus();
    return;
  }
  try {
    if (!(await isSignedByKey(toSign.old, key.value))) {
      say("This key did not sign the rules in that file, or the file was changed. Nothing was signed.", true);
      return;
    }
    const signed = await signRules(toSign.renewal.payload, key.value);
    // Another file was chosen while these were signed.
    if (shown !== toSign) return;
    saveFile.replaceChildren(saveRulesLink(signed));
    byId("renew-key-id").textContent = signed.moderator_key_id;
    key.value = "";
    result.hidden = false;
    say("The rules are signed, and your key is no longer on this page. Now save them");
    result.querySelector("h2")?.focus();
  } catch (err) {
    say(signingProblem(err), true);
  }
}

let pending = false;
form.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (pending) return;
  pending = true;
  void sign().finally(() => {
    pending = false;
  });
});
oldFile.addEventListener("change", () => void readChosen());
window.addEventListener("pagehide", () => {
  key.value = "";
});

if (window.isSecureContext) {
  form.hidden = false;
  say("Nothing is signed until you press the button.");
  void readChosen();
} else {
  say(
    "Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.",
    true
  );
}
