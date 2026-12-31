// The form with which an ally chooses solo-exit settings (enabled or two-key release only, wait days, and optional
// offline exit without the server). It changes the signed rules in the ally's own file, which they sign again
// themselves.

import { problemLine, textEl } from "./elements.js";
import {
  DEFAULT_SOLO_EXIT,
  NOT_VALID,
  PROBLEM,
  type SoloExitConfig,
  USUAL_DAYS,
  readSoloExit,
  readTypedDays,
  soloExitText,
  withSoloExit,
} from "./exit-wait.js";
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

function sameConfig(a: SoloExitConfig, b: SoloExitConfig): boolean {
  return a.enabled === b.enabled && (!a.enabled || (a.days === b.days && a.withoutServer === b.withoutServer));
}

export function setupExitWaitEditor(page: Pick<PublishConsole, "request" | "setStatus">) {
  const form = find<HTMLFormElement>("exit-wait-form");
  const enabled = find<HTMLInputElement>("exit-wait-enabled");
  const days = find<HTMLInputElement>("exit-wait-days");
  const withoutServer = find<HTMLInputElement>("exit-wait-without-server");
  const showProblem = problemLine(find<HTMLParagraphElement>("exit-wait-problem"));

  let opened: { rules: OpenedRules; before: SoloExitConfig } | null = null;

  function syncControls(): void {
    const on = enabled.checked;
    days.disabled = !on;
    withoutServer.disabled = !on;
    if (!on) withoutServer.checked = false;
  }

  const file = setupRulesFile("exit-wait", page, {
    open: (rules) => {
      const read = readSoloExit(rules.policy);
      if (read === undefined) return `${NOT_VALID} ${EDIT_ELSEWHERE}`;
      const before = read ?? DEFAULT_SOLO_EXIT;
      opened = { rules, before };
      const saying =
        soloExitText(rules.policy) ??
        `They set no solo-exit rules, which means leaving alone is allowed after the usual ${USUAL_DAYS} days and leaving without the server is off.`;
      file.now.replaceChildren(file.describe(rules, "changing the solo-exit rules"), textEl("p", saying));
      enabled.checked = before.enabled;
      days.value = String(before.days);
      withoutServer.checked = before.withoutServer;
      syncControls();
      form.hidden = false;
      return null;
    },
    close: () => {
      opened = null;
      form.hidden = true;
      showProblem("");
    },
  });

  async function submit(): Promise<void> {
    if (opened === null) return;
    showProblem("");
    file.forgetReview();
    let chosen: SoloExitConfig;
    if (!enabled.checked) {
      chosen = { enabled: false, days: USUAL_DAYS, withoutServer: false };
    } else {
      const parsedDays = readTypedDays(days.value);
      if (parsedDays === undefined) {
        showProblem(PROBLEM, days);
        return;
      }
      chosen = { enabled: true, days: parsedDays, withoutServer: withoutServer.checked };
    }
    if (sameConfig(chosen, opened.before)) {
      showProblem(NOT_CHANGED);
      return;
    }
    await file.review(nextVersion(withSoloExit(opened.rules.policy, chosen)));
  }

  enabled.addEventListener("change", () => {
    syncControls();
    showProblem("");
    file.forgetReview();
  });
  // A problem or a comparison about other settings than those in the form would mislead.
  form.addEventListener("input", () => {
    showProblem("");
    file.forgetReview();
  });
  return { form, submit, show: file.show, showUnavailable: file.showUnavailable, clear: file.clear };
}
