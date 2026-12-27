// Edits the time limits in the signed rules that an ally keeps on their own computer, and gives back a file for them to
// sign with vigilctl. The rules come from the ally's file and never from the server: a server that somebody took over
// could otherwise put its own rules in front of the ally's key. Nothing here takes a private key.

import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import {
  APP_CATEGORIES,
  BOUNDS,
  type EditableRules,
  type Limit,
  TOO_MANY,
  type TypedHours,
  type TypedLimit,
  WEEK,
  canonical,
  editableRules,
  notMeasured,
  readTyped,
  typedLimit,
  withLimits,
} from "./limit-rules.js";
import {
  type KnownDevice,
  type KnownUser,
  type PublishConsole,
  type Rules,
  type RulesComparisons,
  audienceProblem,
  compareRules,
  comparisonParts,
  readRules,
  summaryLines,
} from "./publish-rules.js";
import { canModeratorAct, localTime } from "./readable.js";
import { limitText } from "./time-use.js";

const LARGEST_RULES = 2 * 1024 * 1024;
const NOT_READ = "The file could not be read. Choose it again.";
const NO_DEVICE =
  "None of this person's devices takes rules from your key, so there is no file to sign.";
const NOT_LATEST =
  "Newer rules than the ones in your file are in force, so there is no file to sign. Choose the file with the latest signed rules, and make your changes there.";
const NOT_COMPARED = "Without knowing what changes, there is no file to sign. Your changes are still here. Try again.";

const DAY_LABELS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

interface Chosen {
  rules: Rules;
  editable: EditableRules;
  fileName: string;
}

/** Why the new rules must not be signed. */
export function refusal({ comparisons }: RulesComparisons): string | null {
  if (comparisons.length === 0) return NO_DEVICE;
  // A higher version than the latest one would undo what the newer rules say.
  return comparisons.every(({ is_outdated }) => is_outdated) ? NOT_LATEST : null;
}

/** The names of the file to sign and the signed one. The version keeps them apart from the ones before. */
export function fileNames(version: number): { unsigned: string; signed: string } {
  return { unsigned: `rules-v${version}.json`, signed: `rules-v${version}.signed.json` };
}

/** The command that signs the new rules. It says first what they change, on the ally's own computer. */
export function signCommand(version: number, oldFile: string, namesList: boolean): string {
  const { unsigned, signed } = fileNames(version);
  const old = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(oldFile) ? oldFile : "PATH-TO-YOUR-LATEST-SIGNED-RULES";
  const list = namesList ? "--category-list lists.blk " : "";
  return `vigilctl sign-policy --policy ${unsigned} --replaces "${old}" ${list}--key="PATH-TO-YOUR-KEY-FILE" --out ${signed}`;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function checkbox(id: string, label: string, value: string, isChecked: boolean): HTMLLabelElement {
  const box = document.createElement("input");
  box.type = "checkbox";
  box.id = id;
  box.name = id;
  box.value = value;
  box.checked = isChecked;
  const el = textEl("label", "", "check");
  el.append(box, label);
  return el;
}

function timeField(id: string, label: string, value: string): HTMLLabelElement {
  const input = document.createElement("input");
  input.type = "time";
  input.id = id;
  input.name = id;
  input.value = value;
  const el = textEl("label", label);
  el.append(input);
  return el;
}

function checkedValues(box: HTMLElement): string[] {
  return Array.from(box.querySelectorAll<HTMLInputElement>("input[type=checkbox]:checked"), ({ value }) => value);
}

function randomPolicyId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return `pol_${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

export function setupLimitsEditor(page: Pick<PublishConsole, "request" | "setStatus">) {
  const file = find<HTMLInputElement>("limits-file");
  const now = find<HTMLDivElement>("limits-now");
  const form = find<HTMLFormElement>("limit-form");
  const heading = find<HTMLHeadingElement>("limit-heading");
  const id = find<HTMLInputElement>("limit-id");
  const categories = find<HTMLFieldSetElement>("limit-categories");
  const apps = find<HTMLTextAreaElement>("limit-apps");
  const minutes = find<HTMLInputElement>("limit-minutes");
  const websites = find<HTMLSelectElement>("limit-websites");
  const hoursBox = find<HTMLDivElement>("limit-hours");
  const opens = find<HTMLInputElement>("limit-opens");
  const rest = find<HTMLInputElement>("limit-break");
  const mode = find<HTMLSelectElement>("limit-mode");
  const problemBox = find<HTMLParagraphElement>("limit-problem");
  const result = find<HTMLDivElement>("limits-result");

  let users: KnownUser[] = [];
  let devices: KnownDevice[] = [];
  let moderatorId: string | null = null;
  let chosen: Chosen | null = null;
  let limits: Limit[] = [];
  // The limit in the form, or `null` for a new one.
  let editing: Limit | null = null;
  let rows: { box: HTMLElement; kept?: TypedHours["kept"] }[] = [];
  let nextRow = 0;
  let latestRead = 0;
  let latestReview = 0;

  function isChanged(): boolean {
    return chosen !== null && canonical(limits) !== canonical(chosen.editable.limits);
  }

  // An answer about other limits than those on the page would mislead.
  function forgetReview(): void {
    latestReview++;
    result.replaceChildren();
  }

  function closeForm(): void {
    form.hidden = true;
    editing = null;
  }

  function clear(): void {
    latestRead++;
    file.value = "";
    chosen = null;
    limits = [];
    closeForm();
    forgetReview();
    now.replaceChildren();
  }

  async function readChosen(source: File): Promise<Chosen | { problem: string }> {
    if (source.size > LARGEST_RULES) return { problem: NOT_READ };
    const rules = readRules(await source.text(), Math.floor(Date.now() / 1000));
    if ("problem" in rules) return rules;
    const problem = audienceProblem(rules, users, devices);
    if (problem !== null) return { problem };
    const editable = editableRules(rules.envelope.payload_jcs);
    return "problem" in editable ? editable : { rules, editable, fileName: source.name };
  }

  async function open(): Promise<void> {
    const source = file.files?.[0];
    const read = ++latestRead;
    chosen = null;
    limits = [];
    closeForm();
    forgetReview();
    now.replaceChildren();
    if (!source) return;
    const answer = await readChosen(source).catch(() => ({ problem: NOT_READ }));
    if (read !== latestRead) return;
    if ("problem" in answer) {
      now.replaceChildren(textEl("p", answer.problem));
      return;
    }
    chosen = answer;
    limits = answer.editable.limits;
    render();
  }

  function row(limit: Limit): HTMLElement {
    const says = document.createElement("div");
    says.append(textEl("strong", limit.id), textEl("p", limitText({ ...limit, mode: limit.mode ?? "strict" })));
    const note = notMeasured(limit);
    if (note !== null) says.append(textEl("p", note, "muted"));
    const edit = button("Edit", () => openForm(limit));
    edit.setAttribute("aria-label", `Edit the limit ${limit.id}`);
    const remove = button("Remove", () => {
      change(limits.filter((other) => other !== limit));
      page.setStatus(`The limit ${limit.id} is taken out here. Nothing changes on a device until you sign and publish the rules`);
    });
    remove.setAttribute("aria-label", `Remove the limit ${limit.id}`);
    const actions = textEl("div", "", "actions");
    actions.append(edit, remove);
    const el = textEl("div", "", "card-row held-row");
    el.append(says, actions);
    return el;
  }

  function render(): void {
    if (chosen === null) return;
    const { rules, editable } = chosen;
    const actions = textEl("div", "", "actions held-start");
    actions.append(button("Add a Limit", () => openForm(null)));
    if (isChanged()) {
      actions.append(
        button("Undo All Changes", () => change(editable.limits)),
        button("Show What Changes", review, true)
      );
    }
    now.replaceChildren(
      textEl("p", `Your file has ${summaryLines(rules, users, devices)[0].replace(/^V/, "v")} These rules end on ${localTime(rules.expiresAt)}, and changing a limit does not make them last longer.`),
      ...(limits.length === 0 ? [textEl("p", "There is no time limit in these rules.")] : limits.map(row)),
      actions
    );
  }

  function change(next: Limit[]): void {
    limits = next;
    closeForm();
    forgetReview();
    render();
    now.querySelector("button")?.focus();
  }

  function renumber(): void {
    rows.forEach(({ box }, index) => {
      const legend = box.querySelector("legend");
      if (legend) legend.textContent = `Blocked hours ${index + 1}`;
    });
  }

  function addHours(hours: TypedHours): HTMLElement {
    const name = `limit-hours-${nextRow++}`;
    const box = textEl("fieldset", "", "check-group");
    const added = { box, kept: hours.kept };
    const remove = button("Take These Hours Out", () => {
      rows = rows.filter((other) => other !== added);
      box.remove();
      renumber();
      find<HTMLButtonElement>("limit-add-hours").focus();
    });
    box.append(
      document.createElement("legend"),
      ...WEEK.map((day, at) => checkbox(`${name}-${day}`, DAY_LABELS[at], day, hours.days.includes(day))),
      timeField(`${name}-from`, "From", hours.from),
      timeField(`${name}-to`, "Until", hours.to),
      remove
    );
    rows.push(added);
    hoursBox.append(box);
    renumber();
    return box;
  }

  function openForm(limit: Limit | null): void {
    if (limit === null && limits.length >= BOUNDS.limits) {
      page.setStatus(TOO_MANY, true);
      return;
    }
    forgetReview();
    editing = limit;
    const typed = typedLimit(limit ?? undefined);
    heading.textContent = limit === null ? "A New Limit" : `Change the Limit ${limit.id}`;
    id.value = typed.id;
    // Devices and the comparison know a limit by its name, so with another name it would be another limit.
    find<HTMLDivElement>("limit-id-box").hidden = limit !== null;
    categories.replaceChildren(
      textEl("legend", "Kinds of apps"),
      ...APP_CATEGORIES.map((name) => checkbox(`limit-category-${name}`, name, name, typed.categories.includes(name)))
    );
    apps.value = typed.apps;
    minutes.value = typed.minutesADay;
    websites.value = typed.countsWebsites ? "yes" : "no";
    opens.value = typed.opensADay;
    rest.value = typed.breakMinutes;
    mode.value = typed.onlyWarns ? "soft" : "strict";
    rows = [];
    hoursBox.replaceChildren();
    typed.hours.forEach(addHours);
    problemBox.textContent = "";
    form.hidden = false;
    (limit === null ? id : minutes).focus();
  }

  function typedNow(): TypedLimit {
    return {
      id: id.value,
      categories: checkedValues(categories),
      apps: apps.value,
      minutesADay: minutes.value,
      countsWebsites: websites.value === "yes",
      hours: rows.map(({ box, kept }) => {
        const [from, to] = Array.from(box.querySelectorAll<HTMLInputElement>("input[type=time]"));
        return { days: checkedValues(box), from: from.value, to: to.value, kept };
      }),
      opensADay: opens.value,
      breakMinutes: rest.value,
      onlyWarns: mode.value === "soft",
    };
  }

  async function submit(): Promise<void> {
    const old = editing;
    const read = readTyped(typedNow(), limits.filter((other) => other !== old), old ?? undefined);
    if ("problem" in read) {
      problemBox.textContent = read.problem;
      return;
    }
    const saved = read.limit;
    change(old === null ? [...limits, saved] : limits.map((other) => (other === old ? saved : other)));
    page.setStatus(`The limit ${saved.id} is changed here. Nothing changes on a device until you sign and publish the rules`);
  }

  function codeBox(code: string): HTMLElement {
    const box = textEl("div", "", "held-secret");
    box.append(
      textEl("code", code),
      button("Copy", async () => {
        try {
          await navigator.clipboard.writeText(code);
          page.setStatus("Copied");
        } catch {
          page.setStatus("This browser did not allow copying. Select the text instead", true);
        }
      })
    );
    return box;
  }

  function save(text: string, name: string): void {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    link.download = name;
    link.click();
    // Some browsers start the download only after this turn.
    setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
  }

  function signSteps({ rules, fileName }: Chosen, policy: Record<string, unknown>): HTMLElement {
    const version = rules.version + 1;
    const { unsigned, signed } = fileNames(version);
    const namesList = rules.list !== null;
    const list = textEl("ol", "", "held-flow");
    const download = textEl("li", `Save ${unsigned} in the folder where you keep your rules. It is not signed yet, so no device takes it.`);
    const actions = textEl("div", "", "actions");
    actions.append(button("Save the New Rules", () => save(`${JSON.stringify(policy, null, 2)}\n`, unsigned), true));
    download.append(actions);
    const lists = namesList ? " lists.blk is the list of sites that you published with these rules." : "";
    const sign = textEl(
      "li",
      `Sign it there. Put the path of your key file in first, or replace --key with --key-cmd if a password manager holds the key.${lists} The command says again what gets looser and stricter, compared with your own file. Do not publish the result if it names a change that you did not make. If it says that it does not know a setting, get a newer vigilctl and sign again, because the setting would be lost.`
    );
    sign.append(codeBox(signCommand(version, fileName, namesList)));
    const publish = `Publish ${signed}${namesList ? " together with lists.blk" : ""} below, under Publish Signed Rules. Keep it, because the next change starts from it.`;
    list.append(download, sign, textEl("li", publish));
    return list;
  }

  async function review(): Promise<void> {
    if (chosen === null) return;
    closeForm();
    forgetReview();
    const thisReview = latestReview;
    const { rules, editable } = chosen;
    const policy = withLimits(editable, limits, randomPolicyId());
    const next = { ...rules, envelope: { ...rules.envelope, payload_jcs: canonical(policy) } };
    result.replaceChildren(textEl("p", "Comparing the new rules with the ones in force…", "muted"));
    let answer: RulesComparisons;
    try {
      answer = await compareRules(next, page);
    } catch (err) {
      const why = reportFailure("compare_rules", err);
      if (thisReview === latestReview) result.replaceChildren(textEl("p", why), textEl("p", NOT_COMPARED));
      return;
    }
    if (thisReview !== latestReview) return;
    const refused = refusal(answer);
    result.replaceChildren(
      ...comparisonParts(answer, devices),
      ...(refused === null
        ? [textEl("h3", "Sign the New Rules"), signSteps({ rules, editable, fileName: chosen.fileName }, policy)]
        : [textEl("p", refused)])
    );
  }

  /** Takes over who the moderator can sign for. What they changed stays, unless somebody else signed in. */
  function show(signedInId: string, knownUsers: KnownUser[], knownDevices: KnownDevice[]): void {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    moderatorId = signedInId;
    // The rules in force may have changed, also by publishing these, so an earlier comparison no longer counts.
    forgetReview();
    users = knownUsers;
    devices = knownDevices;
    file.disabled = !users.some(({ role }) => canModeratorAct(role));
    const problem = chosen && audienceProblem(chosen.rules, users, devices);
    if (!problem) return;
    clear();
    now.replaceChildren(textEl("p", problem));
  }

  function showUnavailable(): void {
    forgetReview();
    file.disabled = true;
  }

  file.addEventListener("change", () => void open());
  find<HTMLButtonElement>("limit-add-hours").addEventListener("click", () => {
    if (rows.length >= BOUNDS.windows) {
      problemBox.textContent = `A limit can have at most ${BOUNDS.windows} rows of blocked hours.`;
      return;
    }
    addHours({ days: [], from: "", to: "" }).querySelector("input")?.focus();
  });
  find<HTMLButtonElement>("limit-cancel").addEventListener("click", closeForm);
  return { form, submit, show, showUnavailable, clear };
}
