// The form with which an ally chooses how many days a person waits before they can leave Vigil alone. It changes the signed
// rules in the ally's own file, which they sign again themselves.

import { textEl } from "./elements.js";
import { NOT_VALID, PROBLEM, USUAL_DAYS, exitWaitText, readExitWait, readTypedDays, withExitWait } from "./exit-wait.js";
import { nextVersion } from "./limit-rules.js";
import type { PublishConsole } from "./publish-rules.js";
import { type OpenedRules, setupRulesFile } from "./rules-file.js";

const NOT_CHANGED = "This is what your file says already, so there is nothing to sign.";
const EDIT_ELSEWHERE = "They cannot be edited here. Change them with a text editor and vigilctl.";

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupExitWaitEditor(page: Pick<PublishConsole, "request" | "setStatus">) {
  const form = find<HTMLFormElement>("exit-wait-form");
  const days = find<HTMLInputElement>("exit-wait-days");
  const problemBox = find<HTMLParagraphElement>("exit-wait-problem");

  let opened: { rules: OpenedRules; before: number } | null = null;

  const file = setupRulesFile("exit-wait", page, {
    open: (rules) => {
      const { exit_wait_days: value } = rules.policy;
      const read = readExitWait(value);
      if (read === undefined) return `${NOT_VALID} ${EDIT_ELSEWHERE}`;
      const before = read ?? USUAL_DAYS;
      opened = { rules, before };
      const saying = exitWaitText(value) ?? `They set no wait before leaving alone, which means the usual ${USUAL_DAYS} days.`;
      file.now.replaceChildren(file.describe(rules, "changing the wait"), textEl("p", saying));
      days.value = String(before);
      form.hidden = false;
      return null;
    },
    close: () => {
      opened = null;
      form.hidden = true;
      problemBox.textContent = "";
    },
  });

  async function submit(): Promise<void> {
    if (opened === null) return;
    problemBox.textContent = "";
    file.forgetReview();
    const chosen = readTypedDays(days.value);
    if (chosen === undefined) {
      problemBox.textContent = PROBLEM;
      days.focus();
      return;
    }
    if (chosen === opened.before) {
      problemBox.textContent = NOT_CHANGED;
      return;
    }
    await file.review(nextVersion(withExitWait(opened.rules.policy, chosen)));
  }

  // A problem or a comparison about other days than those in the form would mislead.
  form.addEventListener("input", () => {
    problemBox.textContent = "";
    file.forgetReview();
  });
  return { form, submit, show: file.show, showUnavailable: file.showUnavailable, clear: file.clear };
}
