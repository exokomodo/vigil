// The user suggests something to block, and an ally answers. A suggestion changes no rules by itself: the ally
// adds it with vigilctl and signs with their own key. It has nothing to do with requests for access.

import { type BlockChoice, askFirstHtml, choiceWithId, knownChoices } from "./block-choices.js";
import { button, textEl } from "./elements.js";
import { deletedEntriesHtml, emptyListText, type EntriesDeleted } from "./end-dates.js";
import { reportFailure } from "./failure-messages.js";
import { keepWork } from "./kept-work.js";
import { canModeratorAct, escapeHtml, timeHtml } from "./readable.js";

export interface BlockSuggestion {
  id: string;
  user_id: string;
  choice_id: string;
  note: string | null;
  status: string;
  answered_by: string | null;
  answer_reason: string | null;
  created_at: number;
  answered_at: number | null;
}

export interface SuggestConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
}

interface Person {
  id: string;
  display_name: string;
  role: string;
}

export interface Step {
  text: string;
  code?: string;
}

const STATUSES: Record<string, [string, string]> = {
  open: ["Waiting for an answer", "badge-info"],
  done: ["Marked as added", "badge-ok"],
  declined: ["Declined", "badge-warn"],
};

const NOTHING_CHOSEN = "Choose what you want blocked. Nothing was sent.";
const NO_REASON = "Write a word of why, so that they know what you think. Nothing was sent.";

function userPath(userId: string): string {
  return `/api/v1/user/${encodeURIComponent(userId)}/block-suggestions`;
}

function moderatorPath(userId: string): string {
  return `/api/v1/mod/users/${encodeURIComponent(userId)}/block-suggestions`;
}

/** The plain name of a choice, or its ID if this page does not know it. */
export function suggestedName(choiceId: string): string {
  return choiceWithId(choiceId)?.name ?? choiceId;
}

function badgeHtml(status: string): string {
  const [label, tone] = Object.hasOwn(STATUSES, status) ? STATUSES[status] : [status, "badge-bad"];
  return `<span class="badge ${tone}">${escapeHtml(label)}</span>`;
}

function detailsHtml(suggestion: BlockSuggestion): string {
  const { note, answer_reason, answered_at, answered_by } = suggestion;
  const answered =
    answered_at === null
      ? ""
      : ` · Answered ${timeHtml(answered_at)}${answered_by ? ` by ${escapeHtml(answered_by)}` : ""}`;
  return `
    <strong>${escapeHtml(suggestedName(suggestion.choice_id))}</strong>
    ${note ? `<p>${escapeHtml(note)}</p>` : ""}
    ${answer_reason ? `<p><strong>Why not:</strong> ${escapeHtml(answer_reason)}</p>` : ""}
    <p class="muted">Suggested ${timeHtml(suggestion.created_at)}${answered}</p>`;
}

function rowHtml(suggestion: BlockSuggestion): string {
  return `
    <div class="card-row">
      <div>${detailsHtml(suggestion)}</div>
      ${badgeHtml(suggestion.status)}
    </div>`;
}

export function ownSuggestionsHtml(suggestions: BlockSuggestion[], deleted?: EntriesDeleted): string {
  const ended = deletedEntriesHtml("suggestions", deleted);
  if (suggestions.length > 0) return suggestions.map(rowHtml).join("") + ended;
  const text = emptyListText("You have not suggested anything yet.", [deleted?.suggestions]);
  return `<p class="muted">${escapeHtml(text)}</p>${ended}`;
}

export function choiceOptionsHtml(choices: BlockChoice[]): string {
  return choices
    .map((choice) => `<option value="${escapeHtml(choice.id)}">${escapeHtml(choice.name)}</option>`)
    .join("");
}

/** `vigilctl block` never changes the file that it reads, so rules about apps go into another one. */
function rulesFile(choice: BlockChoice): string {
  return choice.app_category ? "policy-apps.toml" : "policy.toml";
}

const fetchCommand = (file: string): string =>
  `vigilctl fetch-lists --policy ${file} --policy-out policy-next.json --out lists.blk`;
const SIGN =
  'vigilctl sign-policy --policy policy-next.json --category-list lists.blk --key="PATH-TO-YOUR-KEY-FILE" --out policy.signed.json';

/** The command that writes first rules with a choice, or `null` if an ID does not belong in a command. */
export function newRulesCommand(choice: BlockChoice, userId: string): string | null {
  if (!/^usr_[A-Za-z0-9_-]+$/.test(userId) || !/^[a-z0-9-]+$/.test(choice.id)) return null;
  return `vigilctl init-policy --user-id="${userId}" --block ${choice.id} --out ${rulesFile(choice)}`;
}

/** What to change in rules that exist already. */
export function changeStep(choice: BlockChoice): Step {
  if (choice.app_category) {
    return {
      text: "Open a terminal on the computer where you keep the latest rules. Use the file from before you signed it, not the signed one. If it has another name, put it in place of policy.toml. This command writes the next version with a rule that blocks these apps all day, every day. Look at which of these apps are on the phone. For each one that Vigil may not know, add --app with its package name, such as --app com.example.bets. In Google Play that is the part after id= in the address of the app's page.",
      code: `vigilctl block ${choice.id} --policy policy.toml --out ${rulesFile(choice)}`,
    };
  }
  const where = choice.switch
    ? { text: "Under safesearch, set this to true.", code: choice.switch }
    : {
        text: "Under categories, add this to the list named deny.",
        code: choice.categories.map((category) => JSON.stringify(category)).join(", "),
      };
  return {
    text: `Open the latest rules on the computer where you keep them. Use the file from before you signed it, not the signed one, and give it a policy_id that you never used before. ${where.text}`,
    code: where.code,
  };
}

const withoutLists = (file: string): string =>
  `If your file has another name, put it in place of ${file}. If the rules deny no categories, skip this step, keep the policy_id that you just gave the file, raise policy_version by one yourself, and in the next one sign ${file} without --category-list.`;

/** How changed rules are signed. `last` says how to publish them, and `note` what to know before the lists are fetched. */
export function signSteps(last: string, file = "policy.toml", note = withoutLists(file)): Step[] {
  return [
    {
      text: `Get the lists of sites. This also raises policy_version. A newer vigilctl sets another new policy_id too, and that is fine. ${note}`,
      code: fetchCommand(file),
    },
    {
      text: "Sign the rules. Put the path of your key file in first, or replace --key with --key-cmd if a password manager holds the key.",
      code: SIGN,
    },
    { text: last },
  ];
}

/** What to do with the file once the choice is in it. */
export function publishSteps(choice: BlockChoice): Step[] {
  const file = rulesFile(choice);
  const noList =
    choice.switch || choice.app_category || choice.has_list
      ? ""
      : " There is no recommended list for this choice yet, so nothing blocks it until you make one with vigilctl compile-lists.";
  const withoutSites = choice.app_category
    ? `If the rules deny no categories, skip this step, and in the next one sign ${file} without --category-list.`
    : withoutLists(file);
  return signSteps(
    "Publish policy.signed.json together with lists.blk under Publish Signed Rules on this page. It shows what the rules change before you publish them. Then mark the suggestion as done.",
    file,
    withoutSites + noList
  );
}

export async function suggestBlock(
  userId: string,
  choiceId: string,
  note: string,
  page: SuggestConsole
): Promise<{ sent: boolean; text: string }> {
  if (!choiceId) {
    page.setStatus(NOTHING_CHOSEN, true);
    return { sent: false, text: NOTHING_CHOSEN };
  }
  try {
    await page.request<BlockSuggestion>(userPath(userId), {
      method: "POST",
      body: JSON.stringify({ choice_id: choiceId, note: note.trim() }),
    });
  } catch (err) {
    const text = reportFailure("suggest_block", err);
    page.setStatus(text, true);
    return { sent: false, text };
  }
  const text = `Your suggestion was saved, and your ally can see it: ${suggestedName(choiceId)}`;
  page.setStatus(text);
  return { sent: true, text };
}

/** Decline a suggestion for `reason`, or mark it as done if that is `null`. Returns whether it was stored. */
export async function answerSuggestion(
  suggestion: BlockSuggestion,
  reason: string | null,
  page: SuggestConsole
): Promise<boolean> {
  const why = reason?.trim();
  if (why === "") {
    page.setStatus(NO_REASON, true);
    return false;
  }
  const path = `${moderatorPath(suggestion.user_id)}/${encodeURIComponent(suggestion.id)}/answer`;
  try {
    await page.request<BlockSuggestion>(path, {
      method: "POST",
      body: JSON.stringify(
        why === undefined ? { status: "done" } : { status: "declined", reason: why }
      ),
    });
  } catch (err) {
    page.setStatus(reportFailure("answer_suggestion", err), true);
    return false;
  }
  const name = suggestedName(suggestion.choice_id);
  page.setStatus(why === undefined ? `Marked as done: ${name}` : `Declined: ${name}`);
  return true;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function stepEl(step: Step, page: Pick<SuggestConsole, "setStatus">): HTMLElement {
  const item = textEl("li", step.text);
  if (step.code !== undefined) item.append(codeBox(step.code, page));
  return item;
}

function codeBox(code: string, page: Pick<SuggestConsole, "setStatus">): HTMLElement {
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

/** Numbered steps, with a button that copies each piece of code. */
export function stepList(steps: Step[], page: Pick<SuggestConsole, "setStatus">): HTMLElement {
  const list = document.createElement("ol");
  list.append(...steps.map((step) => stepEl(step, page)));
  return list;
}

/** The user's form and their earlier suggestions. */
export function setupOwnSuggestions(page: SuggestConsole) {
  const form = find<HTMLFormElement>("user-suggest-form");
  const choice = find<HTMLSelectElement>("user-suggest-choice");
  const note = find<HTMLTextAreaElement>("user-suggest-note");
  const askFirst = find<HTMLDivElement>("user-suggest-ask-first");
  const submitButton = find<HTMLButtonElement>("user-suggest-btn");
  const result = find<HTMLParagraphElement>("user-suggest-result");
  const list = find<HTMLDivElement>("user-suggestions-list");
  let userId: string | null = null;
  let entriesDeleted: EntriesDeleted | undefined;
  let latestLoad = 0;
  choice.addEventListener("change", showAskFirst);

  function showAskFirst(): void {
    const chosen = choiceWithId(choice.value);
    askFirst.innerHTML = chosen ? askFirstHtml(chosen) : "";
  }

  async function show(shownUser: string, deleted?: EntriesDeleted): Promise<void> {
    const thisLoad = ++latestLoad;
    entriesDeleted = deleted;
    userId = shownUser;
    const previous = choice.value;
    const choices = knownChoices();
    choice.innerHTML = `<option value="">${choices.length > 0 ? "Choose one…" : "Not loaded"}</option>${choiceOptionsHtml(choices)}`;
    if (choices.some(({ id }) => id === previous)) choice.value = previous;
    showAskFirst();
    submitButton.disabled = choices.length === 0;
    list.innerHTML = `<p class="muted">Loading your suggestions…</p>`;
    try {
      const suggestions = await page.request<BlockSuggestion[]>(userPath(shownUser));
      if (thisLoad === latestLoad) list.innerHTML = ownSuggestionsHtml(suggestions, deleted);
    } catch (err) {
      if (thisLoad !== latestLoad) return;
      list.innerHTML = `<p class="muted">${escapeHtml(reportFailure("load_own_suggestions", err))}</p>`;
    }
  }

  function showUnavailable(): void {
    latestLoad++;
    userId = null;
    result.hidden = true;
    submitButton.disabled = true;
    list.innerHTML = `<p class="muted">Not loaded, so the state of your suggestions is unknown.</p>`;
  }

  function clear(): void {
    form.reset();
    showAskFirst();
    result.hidden = true;
  }

  async function submit(): Promise<void> {
    if (userId === null) return;
    const sender = userId;
    result.hidden = true;
    const answer = await suggestBlock(sender, choice.value, note.value, page);
    if (userId !== sender) return;
    result.textContent = answer.sent ? `${answer.text}.` : answer.text;
    result.hidden = false;
    if (!answer.sent) return;
    form.reset();
    await show(sender, entriesDeleted);
  }

  return { form, show, showUnavailable, clear, submit };
}

/** What the people that a moderator supports suggested, with the steps to add it. */
export function setupSuggestionAnswers(page: SuggestConsole) {
  const list = find<HTMLDivElement>("suggestions-list");
  const work = keepWork(list);
  let latestLoad = 0;

  async function show(people: Person[], deleted?: EntriesDeleted[]): Promise<void> {
    const thisLoad = ++latestLoad;
    if (people.length === 0) {
      list.innerHTML = `<p class="muted">No assigned protected users yet.</p>`;
      return;
    }
    let isWhole = true;
    const sections = await Promise.all(
      people.map(async (person) => {
        try {
          return section(person, await page.request<BlockSuggestion[]>(moderatorPath(person.id)));
        } catch (err) {
          isWhole = false;
          return personSection(person, [
            textEl("p", reportFailure("load_suggestions", err), "muted"),
          ]);
        }
      })
    );
    if (thisLoad === latestLoad) {
      work.take();
      list.replaceChildren(...sections);
      work.putBack(isWhole);
    }

    function section(person: Person, suggestions: BlockSuggestion[]): HTMLElement {
      const open = suggestions.filter(({ status }) => status === "open");
      const answered = suggestions.filter(({ status }) => status !== "open");
      const parts: HTMLElement[] = open.map((suggestion) =>
        openRow(suggestion, person, () => void show(people, deleted))
      );
      if (open.length === 0) parts.push(textEl("p", "No suggestion waits for an answer.", "muted"));
      if (answered.length > 0) {
        const earlier = textEl("details", "", "details-box");
        earlier.innerHTML = `<summary>Answered earlier (${answered.length})</summary>${answered.map(rowHtml).join("")}`;
        parts.push(earlier);
      }
      const ended = document.createElement("div");
      ended.innerHTML = deletedEntriesHtml("suggestions", deleted?.find(({ user_id }) => user_id === person.id));
      parts.push(ended);
      return personSection(person, parts);
    }
  }

  function personSection(person: Person, parts: HTMLElement[]): HTMLElement {
    const box = document.createElement("div");
    box.append(textEl("h3", person.display_name), ...parts);
    return box;
  }

  function openRow(suggestion: BlockSuggestion, person: Person, reload: () => void): HTMLElement {
    const row = textEl("div", "", "card-row");
    row.innerHTML = `<div>${detailsHtml(suggestion)}</div>`;
    if (!canModeratorAct(person.role)) {
      row.append(textEl("span", "You can only read this. An ally who can act may answer.", "muted"));
      return row;
    }
    const panel = answerPanel(suggestion, person, reload);
    panel.id = `suggestion-panel-${suggestion.id}`;
    panel.dataset.work = suggestion.id;
    panel.hidden = true;
    const toggle = button("Add or Decline", () => {
      panel.hidden = !panel.hidden;
      toggle.setAttribute("aria-expanded", String(!panel.hidden));
      if (!panel.hidden) panel.focus();
    });
    toggle.setAttribute("aria-expanded", "false");
    toggle.setAttribute("aria-controls", panel.id);
    toggle.setAttribute(
      "aria-label",
      `Add or decline ${suggestedName(suggestion.choice_id)} for ${person.display_name}`
    );
    row.append(toggle, panel);
    return row;
  }

  function answerPanel(
    suggestion: BlockSuggestion,
    person: Person,
    reload: () => void
  ): HTMLElement {
    const panel = textEl("div", "", "approve-panel form-stack");
    const name = suggestedName(suggestion.choice_id);
    panel.setAttribute("role", "region");
    panel.setAttribute("aria-label", `Answer the suggestion ${name} from ${person.display_name}`);
    panel.tabIndex = -1;

    const reason = document.createElement("textarea");
    reason.rows = 2;
    reason.maxLength = 500;
    const reasonLabel = textEl("label", "If you decline, why");
    reasonLabel.append(reason);

    const answer = async (why: string | null): Promise<void> => {
      if (await answerSuggestion(suggestion, why, page)) reload();
    };
    const actions = textEl("div", "", "actions");
    actions.append(
      button("Mark as Done", () => answer(null), true),
      button("Decline", () => answer(reason.value))
    );
    panel.append(
      ...howToAdd(suggestion, person),
      textEl("p", `${person.display_name} sees your answer. Neither button changes any rules.`, "muted"),
      reasonLabel,
      actions
    );
    return panel;
  }

  function howToAdd(suggestion: BlockSuggestion, person: Person): HTMLElement[] {
    const choice = choiceWithId(suggestion.choice_id);
    if (!choice) {
      return [
        textEl(
          "p",
          "This page does not know this choice, so it cannot say how to add it. vigilctl block-choices lists what there is."
        ),
      ];
    }
    const steps = stepList([changeStep(choice), ...publishSteps(choice)], page);
    const parts: HTMLElement[] = [
      textEl(
        "p",
        `Only you can add this, with your signing key. If one of ${person.display_name}'s devices has rules of its own, change those too.`
      ),
      steps,
    ];
    if (choice.ask_first) {
      const askFirst = document.createElement("div");
      askFirst.innerHTML = askFirstHtml(choice);
      parts.unshift(askFirst);
    }
    const command = newRulesCommand(choice, person.id);
    if (command !== null) {
      parts.push(
        textEl(
          "p",
          "If there are no rules yet, this command writes the first ones, from the standard starter profile with this choice. Then go on with step 2. Do not use it to replace rules, because it leaves out what you changed in them."
        ),
        codeBox(command, page)
      );
    }
    return parts;
  }

  function showUnavailable(): void {
    latestLoad++;
    work.take();
    list.innerHTML = `<p class="muted">Not loaded, so it is unknown whether anybody suggested something.</p>`;
  }

  return { show, showUnavailable, clear: work.clear };
}
