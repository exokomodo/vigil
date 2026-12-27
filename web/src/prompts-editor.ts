// The form with which an ally chooses the prompts on the page for blocked searches. It changes the signed rules in the
// ally's own file, which they sign again themselves.

import { textEl } from "./elements.js";
import { nextVersion } from "./limit-rules.js";
import {
  NOT_VALID,
  PROMPTS,
  type PromptRules,
  type TypedPrompts,
  USUAL,
  isSame,
  neverGentler,
  promptText,
  readPrompts,
  readTypedPrompts,
  typedPrompts,
  unknownPrompts,
  withPrompts,
} from "./prompt-rules.js";
import type { PublishConsole } from "./publish-rules.js";
import { type OpenedRules, setupRulesFile } from "./rules-file.js";

const NOT_CHANGED = "This is what your file says already, so there is nothing to sign.";
const EDIT_ELSEWHERE = "The prompts stay as they are and cannot be edited here. Change them with a text editor and vigilctl.";

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupPromptsEditor(page: Pick<PublishConsole, "request" | "setStatus">) {
  const form = find<HTMLFormElement>("prompts-form");
  const how = find<HTMLSelectElement>("prompts-how");
  const own = find<HTMLDivElement>("prompts-own");
  const steps = ["first", "second", "third", "later"].map((time) => find<HTMLSelectElement>(`prompts-${time}`));
  const windowMinutes = find<HTMLInputElement>("prompts-window");
  const delaySeconds = find<HTMLInputElement>("prompts-delay");
  const problemBox = find<HTMLParagraphElement>("prompts-problem");
  const fields = { steps: steps[0], windowMinutes, delaySeconds };

  let opened: OpenedRules | null = null;
  // What the file says. `null` is as usual.
  let before: PromptRules | null = null;

  const file = setupRulesFile("prompts", page, {
    open: (rules) => {
      const read = readPrompts(rules.policy.interrupts);
      if (read === undefined) return `${NOT_VALID} ${EDIT_ELSEWHERE}`;
      const saying = read === null ? "The prompts in it are as usual." : promptText(read);
      const shown = [file.describe(rules, "changing the prompts"), textEl("p", saying)];
      if (read !== null && unknownPrompts(read).length > 0) {
        file.now.replaceChildren(
          ...shown,
          textEl("p", `A device that does not know a prompt shows the firmest one instead, for that time and every later one. ${EDIT_ELSEWHERE}`)
        );
        return null;
      }
      opened = rules;
      before = read;
      file.now.replaceChildren(...shown);
      how.value = read === null ? "usual" : "own";
      fill(typedPrompts(read ?? USUAL));
      form.hidden = false;
      return null;
    },
    close: () => {
      opened = null;
      before = null;
      form.hidden = true;
      problemBox.textContent = "";
    },
  });

  function fill(typed: TypedPrompts): void {
    steps.forEach((select, time) => (select.value = typed.steps[time]));
    windowMinutes.value = typed.windowMinutes;
    delaySeconds.value = typed.delaySeconds;
    update();
  }

  /** Raises what would be gentler than the time before, and lets nobody choose it. */
  function update(): void {
    own.hidden = how.value !== "own";
    const chosen = neverGentler(steps.map(({ value }) => value));
    steps.forEach((select, time) => {
      select.value = chosen[time];
      const least = time === 0 ? 0 : PROMPTS.indexOf(chosen[time - 1]);
      for (const option of Array.from(select.options)) option.disabled = PROMPTS.indexOf(option.value) < least;
    });
  }

  // A problem or a comparison about other prompts than those in the form would mislead.
  function changed(): void {
    update();
    problemBox.textContent = "";
    file.forgetReview();
  }

  function readForm(): PromptRules | null | undefined {
    if (how.value !== "own") return null;
    const read = readTypedPrompts({
      steps: steps.map(({ value }) => value),
      windowMinutes: windowMinutes.value,
      delaySeconds: delaySeconds.value,
    });
    if ("prompts" in read) return read.prompts;
    problemBox.textContent = read.problem;
    fields[read.field].focus();
    return undefined;
  }

  async function submit(): Promise<void> {
    if (opened === null) return;
    problemBox.textContent = "";
    file.forgetReview();
    const chosen = readForm();
    if (chosen === undefined) return;
    // Taking the section out is a change of the file, even if it says what is usual.
    if (chosen === null ? before === null : isSame(chosen, before ?? USUAL)) {
      problemBox.textContent = NOT_CHANGED;
      return;
    }
    await file.review(nextVersion(withPrompts(opened.policy, chosen)));
  }

  form.addEventListener("input", changed);
  return { form, submit, show: file.show, showUnavailable: file.showUnavailable, clear: file.clear };
}
