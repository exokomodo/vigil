// The plain words for what can be blocked. They come from data/block-choices.toml through the server.

import { type CategoryCoverage, escapeHtml } from "./readable.js";

export interface BlockChoice {
  id: string;
  name: string;
  categories: string[];
  covers: string;
  leaves_open: string;
  has_list: boolean;
}

let known: BlockChoice[] = [];

export function rememberChoices(choices: BlockChoice[]): void {
  known = choices;
}

/** The names of the choices that `categories` belong to. A category without a choice stays as written. */
export function categoryNames(categories: string[]): string[] {
  const names = categories.map((category) => {
    const choice = known.find((known) => known.categories.includes(category));
    if (!choice) return category;
    // Only a part of what the choice stands for would otherwise look like all of it.
    const parts = choice.categories.filter((part) => categories.includes(part));
    return parts.length === choice.categories.length
      ? choice.name
      : `${choice.name} (only ${parts.join(", ")})`;
  });
  return [...new Set(names)];
}

/** The same report with the categories that nothing blocks in plain words. */
export function inPlainWords(coverage: CategoryCoverage): CategoryCoverage {
  const { report } = coverage;
  return report
    ? { ...coverage, report: { ...report, not_blocked: categoryNames(report.not_blocked) } }
    : coverage;
}

/** What can be blocked, for people who do not know the names of categories. */
export function blockChoicesHtml(choices: BlockChoice[]): string {
  return choices
    .map(
      (choice) => `
        <article class="profile-card">
          <h3>${escapeHtml(choice.name)}</h3>
          <p>${escapeHtml(choice.covers)}</p>
          <p><strong>Stays open:</strong> ${escapeHtml(choice.leaves_open)}</p>
          <p>${
            choice.has_list
              ? `<span class="badge badge-ok">List available</span>`
              : `<span class="badge badge-warn">No list yet</span> Nothing blocks this until somebody makes a list for it.`
          }</p>
          <p class="muted">Name in the rules: <code>${escapeHtml(choice.categories.join(", "))}</code></p>
        </article>`
    )
    .join("");
}
