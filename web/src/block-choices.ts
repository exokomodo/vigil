// The plain words for what can be blocked. They come from data/block-choices.toml through the server.

import { type CategoryCoverage, escapeHtml } from "./readable.js";

export interface BlockChoice {
  id: string;
  name: string;
  categories: string[];
  /** The setting below `safesearch` that this choice turns on, if it is not about categories. */
  switch?: string;
  /** The kind of app that this choice blocks at every hour, if it is about apps and not about websites. */
  app_category?: string;
  covers: string;
  leaves_open: string;
  /** What the ally and the user should settle before the rules are signed. */
  ask_first?: string;
  has_list: boolean;
}

let known: BlockChoice[] = [];

export function rememberChoices(choices: BlockChoice[]): void {
  known = choices;
}

/** The choices that were loaded. Empty if they could not be. */
export function knownChoices(): BlockChoice[] {
  return known;
}

export function choiceWithId(id: string): BlockChoice | undefined {
  return known.find((choice) => choice.id === id);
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
  if (!report) return coverage;
  const plain = { ...report, not_blocked: categoryNames(report.not_blocked) };
  if (report.incomplete) plain.incomplete = categoryNames(report.incomplete);
  return { ...coverage, report: plain };
}

function listHtml(choice: BlockChoice): string {
  if (choice.switch) {
    return `<span class="badge badge-ok">No list needed</span> Vigil's browser extension blocks this.`;
  }
  if (choice.app_category) {
    return `<span class="badge badge-ok">No list needed</span> Vigil brings a short list of apps. An app that is not on it has to be named.`;
  }
  return choice.has_list
    ? `<span class="badge badge-ok">List available</span>`
    : `<span class="badge badge-warn">No list yet</span> Nothing blocks this until somebody makes a list for it.`;
}

/** The question to settle before the rules are signed, or nothing if the choice has none. */
export function askFirstHtml(choice: BlockChoice): string {
  return choice.ask_first ? `<p><strong>Ask first:</strong> ${escapeHtml(choice.ask_first)}</p>` : "";
}

function nameInRules(choice: BlockChoice): string {
  if (choice.app_category) return `category:${choice.app_category}`;
  return choice.switch ? `safesearch.${choice.switch}` : choice.categories.join(", ");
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
          ${askFirstHtml(choice)}
          <p>${listHtml(choice)}</p>
          <p class="muted">Name in the rules: <code>${escapeHtml(nameInRules(choice))}</code></p>
        </article>`
    )
    .join("");
}
