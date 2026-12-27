// The page on which an ally chooses and signs the first rules for somebody. It takes the signing key, so it may send
// nothing: the signed rules leave it as a file that the ally saves, and publishes on the main page.

import { saveRulesLink, textEl } from "./elements.js";
import { showStatus } from "./status.js";
import {
  type RuleChoice,
  type SiteList,
  type StarterRules,
  closesDeniedApps,
  firstRules,
  hasHours,
  isInProfile,
  isUserId,
  listText,
  signRules,
  signingProblem,
  userInAddress,
  withChoices,
  withList,
} from "./starter-rules.js";

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

const form = byId<HTMLFormElement>("sign-form");
const person = byId<HTMLInputElement>("sign-person");
const profile = byId<HTMLSelectElement>("sign-profile");
const summary = byId<HTMLDivElement>("sign-summary");
const choiceList = byId<HTMLDivElement>("sign-choices");
const exactRules = byId<HTMLPreElement>("sign-exact");
const key = byId<HTMLInputElement>("sign-key");
const result = byId<HTMLElement>("sign-result");
const keyId = byId<HTMLElement>("sign-key-id");
const file = byId<HTMLParagraphElement>("sign-file");

const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
const profiles: StarterRules[] = JSON.parse(byId("starter-rules").textContent ?? "[]");
const choices: RuleChoice[] = JSON.parse(byId("rule-choices").textContent ?? "[]");
/** Null if the server has fetched no list. */
const siteList: SiteList | null = JSON.parse(byId("site-list").textContent ?? "null");
/** Ticked at the start with every profile, whether or not the profile blocks them. */
const TICKED_AT_START = ["adult", "gambling"];
/** What closing denied apps means for the person. The first rules name no app, because the page has no field for one. */
const CLOSING = [
  "If you later deny an app by name, these rules also close it, even if it is already running. Work in it that is not saved can be lost, so tell the person before you sign.",
  "So far, only Linux computers close apps. These first rules do not deny any app by name yet.",
];
/** The box to tick for each choice, and the question to settle before it is signed. */
const boxes = new Map<string, { box: HTMLInputElement; question: HTMLElement }>();
let payload: string | null = null;

function say(message: string, isError = false): void {
  showStatus(byId<HTMLDivElement>("sign-status"), message, isError);
}

function randomText(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Where a choice works, because no choice works everywhere. */
function whereItWorks(choice: RuleChoice): string {
  if (choice.switch) return "Only browsers with Vigil's extension block this.";
  if (choice.app_category) return "Only Android phones that Vigil manages block this.";
  if (siteList) return listText(choice, siteList);
  return choice.has_list
    ? "Needs a list of sites, which these first rules do not have yet."
    : "Nothing blocks this until somebody makes a list for it.";
}

function choiceItem(choice: RuleChoice): HTMLElement {
  const box = document.createElement("input");
  box.type = "checkbox";
  box.addEventListener("change", show);
  const label = textEl("label", "", "check");
  label.append(box, ` ${choice.name}`);

  const question = textEl("p", choice.ask_first ? `Ask first: ${choice.ask_first}` : "");
  boxes.set(choice.id, { box, question });

  const more = textEl("details", "");
  more.append(
    textEl("summary", "What this blocks and what stays open"),
    textEl("p", choice.covers),
    textEl("p", `Stays open: ${choice.leaves_open}`)
  );
  const item = document.createElement("div");
  item.append(label, textEl("p", whereItWorks(choice), "muted field-note"), question, more);
  return item;
}

/** Ticks what the chosen profile blocks. */
function tickProfile(): void {
  const chosen = profiles[Number(profile.value)];
  if (!chosen) return;
  for (const choice of choices) {
    const box = boxes.get(choice.id)?.box;
    if (box) box.checked = TICKED_AT_START.includes(choice.id) || isInProfile(chosen, choice);
  }
}

/** Shows what would be signed. Any change makes new rules, so what is on the page is what the key signs. */
function show(): void {
  result.hidden = true;
  file.replaceChildren();
  for (const { box, question } of boxes.values()) question.hidden = !box.checked || !question.textContent;
  const chosen = profiles[Number(profile.value)];
  const userId = person.value.trim();
  summary.replaceChildren();
  payload = null;
  exactRules.textContent = "Enter whose rules these are first.";
  if (!chosen) return;
  summary.append(textEl("p", chosen.summary));
  if (hasHours(chosen)) {
    summary.append(textEl("p", `The hours are in the time zone of this browser: ${timeZone}.`));
  }
  if (closesDeniedApps(chosen)) summary.append(...CLOSING.map((text) => textEl("p", text)));
  if (!isUserId(userId)) return;
  const ticked = withChoices(chosen, choices, ({ id }) => boxes.get(id)?.box.checked === true);
  const rules = withList(ticked, siteList);
  payload = firstRules(rules, userId, Math.floor(Date.now() / 1000), timeZone, randomText());
  exactRules.textContent = JSON.stringify(JSON.parse(payload), null, 2);
}

async function sign(): Promise<void> {
  if (payload === null) {
    say("Enter the ID of the person. It starts with usr_, and the console fills it in when you come from there.", true);
    return;
  }
  const toSign = payload;
  try {
    const signed = await signRules(toSign, key.value);
    // The rules on the page changed while these were signed.
    if (payload !== toSign) return;
    file.replaceChildren(saveRulesLink(signed));
    keyId.textContent = signed.moderator_key_id;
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
profile.addEventListener("change", () => {
  tickProfile();
  show();
});
person.addEventListener("input", show);
window.addEventListener("pagehide", () => {
  key.value = "";
});

if (window.isSecureContext) {
  person.value = userInAddress(document.URL) ?? "";
  profile.replaceChildren(...profiles.map(({ name }, index) => new Option(name, String(index))));
  byId(siteList ? "sign-with-list" : "sign-without-list").hidden = false;
  choiceList.replaceChildren(...choices.map(choiceItem));
  tickProfile();
  show();
  form.hidden = false;
  say("Nothing is signed until you press the button.");
} else {
  say(
    "Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.",
    true
  );
}
