// The page on which an ally chooses and signs the first rules for somebody. It takes the signing key, so it may send
// nothing: the signed rules leave it as a file that the ally saves, and publishes on the main page.

import { saveRulesLink, textEl } from "./elements.js";
import { keyAtFault, randomText, signingProblem } from "./signing.js";
import { byId, startSigningPage } from "./signing-page.js";
import { showProblem, showStatus } from "./status.js";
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
  userInAddress,
  withChoices,
  withList,
} from "./starter-rules.js";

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
/** What closing denied apps means for the person. The summary of the profile names the browsers that it closes. */
const CLOSING = [
  "These rules close those browsers with every tab in them, each time that they are opened and even if they are already running. An app that you deny by name later closes too. Work that is not saved can be lost, so tell the person before you sign.",
  "So far, only Linux computers close apps. A browser that Vigil does not know, or that runs under another name, stays open.",
];
/** What the page has for each choice: the box to tick, and the question to settle before it is signed. */
const boxes = new Map<string, { item: HTMLElement; box: HTMLInputElement; question: HTMLElement }>();
let payload: string | null = null;

function say(message: string, isError = false): void {
  showStatus(byId<HTMLDivElement>("sign-status"), message, isError);
}

/** Says why nothing was signed, beside the field at fault. */
function refuse(message: string, field: HTMLElement | null = null): void {
  showProblem(byId<HTMLDivElement>("sign-status"), form, message, field);
}

/** Where a choice works, because no choice works everywhere. Null if what the page says above all boxes is all there is. */
function whereItWorks(choice: RuleChoice): string | null {
  if (choice.switch) return "Only browsers with Vigil's extension block this.";
  if (choice.app_category) return "Only Android phones that Vigil manages block this.";
  if (siteList) return listText(choice, siteList);
  return choice.has_list ? null : "Nothing blocks this until somebody makes a list for it.";
}

function addChoice(choice: RuleChoice): void {
  const box = document.createElement("input");
  box.type = "checkbox";
  box.addEventListener("change", show);
  const label = textEl("label", "", "check");
  label.append(box, ` ${choice.name}`);

  const question = textEl("p", choice.ask_first ? `Ask first: ${choice.ask_first}` : "");

  const more = textEl("details", "");
  const heading = textEl("summary", "What this blocks and what stays open");
  heading.setAttribute("aria-label", `What this blocks and what stays open: ${choice.name}`);
  more.append(
    heading,
    textEl("p", choice.covers),
    textEl("p", `Stays open: ${choice.leaves_open}`)
  );
  const item = document.createElement("div");
  const where = whereItWorks(choice);
  item.append(label, ...(where === null ? [] : [textEl("p", where, "muted field-note")]), question, more);
  boxes.set(choice.id, { item, box, question });
}

/** Ticks what the chosen profile blocks, and puts that first. */
function tickProfile(): void {
  const chosen = profiles[Number(profile.value)];
  if (!chosen) return;
  const [first, more]: [HTMLElement[], HTMLElement[]] = [[], []];
  for (const choice of choices) {
    const shown = boxes.get(choice.id);
    if (!shown) continue;
    shown.box.checked = TICKED_AT_START.includes(choice.id) || isInProfile(chosen, choice);
    (shown.box.checked ? first : more).push(shown.item);
  }
  choiceList.replaceChildren(
    textEl("h3", "What these rules start with"),
    ...first,
    textEl("h3", "More that you can block"),
    ...more
  );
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
    refuse("Enter the ID of the person. It starts with usr_, and the console fills it in when you come from there.", person);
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
    refuse(signingProblem(err, "vigilctl sign-policy"), keyAtFault(err, key));
  }
}

profile.addEventListener("change", () => {
  tickProfile();
  show();
});
person.addEventListener("input", show);
startSigningPage({
  form,
  key,
  say,
  sign,
  start: () => {
    person.value = userInAddress(document.URL) ?? "";
    profile.replaceChildren(...profiles.map(({ name }, index) => new Option(name, String(index))));
    for (const id of siteList ? ["sign-with-list", "sign-list-devices"] : ["sign-without-list"]) byId(id).hidden = false;
    choices.forEach(addChoice);
    tickProfile();
    show();
  },
});
