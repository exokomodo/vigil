// Edits the time limits in the signed rules that an ally keeps on their own computer. `rules-file.ts` reads the file and
// gives back one to sign.

import { button, problemLine, textEl } from "./elements.js";
import {
  APP_CATEGORIES,
  BOUNDS,
  type Limit,
  TOO_MANY,
  type TypedHours,
  type TypedLimit,
  WEEK,
  canonical,
  nextVersion,
  notMeasured,
  readLimits,
  readTyped,
  typedLimit,
  withLimits,
} from "./limit-rules.js";
import type { PublishConsole } from "./publish-rules.js";
import { type OpenedRules, setupRulesFile } from "./rules-file.js";
import { limitText } from "./time-use.js";

const DAY_LABELS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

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

export function setupLimitsEditor(page: Pick<PublishConsole, "request" | "setStatus">) {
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
  const showProblem = problemLine(find<HTMLParagraphElement>("limit-problem"));
  const fields = { id, apps, minutes, opens, rest };

  let opened: OpenedRules | null = null;
  // The limits in the file, and with what was changed here.
  let before: Limit[] = [];
  let limits: Limit[] = [];
  // The limit in the form, or `null` for a new one.
  let editing: Limit | null = null;
  let rows: { box: HTMLElement; kept?: TypedHours["kept"] }[] = [];
  let nextRow = 0;

  const file = setupRulesFile("limits", page, {
    open: (rules) => {
      const read = readLimits(rules.policy);
      if ("problem" in read) return read.problem;
      opened = rules;
      before = limits = read.limits;
      render();
      return null;
    },
    close: () => {
      opened = null;
      before = limits = [];
      closeForm();
    },
  });

  function isChanged(): boolean {
    return canonical(limits) !== canonical(before);
  }

  function closeForm(): void {
    form.hidden = true;
    editing = null;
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
    if (opened === null) return;
    const actions = textEl("div", "", "actions held-start");
    actions.append(button("Add a Limit", () => openForm(null)));
    if (isChanged()) {
      actions.append(
        button("Undo All Changes", () => change(before)),
        button("Show What Changes", review, true)
      );
    }
    file.now.replaceChildren(
      file.describe(opened, "changing a limit"),
      ...(limits.length === 0 ? [textEl("p", "There is no time limit in these rules.")] : limits.map(row)),
      actions
    );
  }

  function change(next: Limit[]): void {
    limits = next;
    closeForm();
    file.forgetReview();
    render();
    file.now.querySelector("button")?.focus();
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
    file.forgetReview();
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
    showProblem("");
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
      showProblem(read.problem, read.field && fields[read.field]);
      return;
    }
    const saved = read.limit;
    change(old === null ? [...limits, saved] : limits.map((other) => (other === old ? saved : other)));
    page.setStatus(`The limit ${saved.id} is changed here. Nothing changes on a device until you sign and publish the rules`);
  }

  async function review(): Promise<void> {
    if (opened === null) return;
    closeForm();
    await file.review(nextVersion(withLimits(opened.policy, limits)));
  }

  find<HTMLButtonElement>("limit-add-hours").addEventListener("click", () => {
    if (rows.length >= BOUNDS.windows) {
      showProblem(`A limit can have at most ${BOUNDS.windows} rows of blocked hours.`);
      return;
    }
    addHours({ days: [], from: "", to: "" }).querySelector("input")?.focus();
  });
  find<HTMLButtonElement>("limit-cancel").addEventListener("click", closeForm);
  return { form, submit, show: file.show, showUnavailable: file.showUnavailable, clear: file.clear };
}
