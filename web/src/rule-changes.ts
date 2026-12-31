// Shows a user and their allies what each published version of the user's rules changed. The server compares the versions. What it could not
// compare is shown as unknown, never as a version that changed nothing.

import { button, saveRulesLink, textEl } from "./elements.js";
import { soloExitText } from "./exit-wait.js";
import { reportFailure } from "./failure-messages.js";
import type { SignedEnvelope } from "./grant-text.js";
import { NOT_VALID, promptText, readPrompts } from "./prompt-rules.js";
import { NOT_COMPARED, type RuleChange, type RuleSection, effectSections } from "./publish-rules.js";
import { localTime } from "./readable.js";

export interface VersionComparison {
  device_ids: string[];
  previous_version: number | null;
  /** `compared`, `no_earlier_policy`, `not_used`, `unreadable` or `too_long`. */
  outcome: string;
  // Only with `compared`.
  changes?: RuleChange[];
  not_compared?: string[];
}

export interface PublishedVersion {
  policy_id: string;
  version: number;
  /** The only device that it is for, or `null` for all. */
  device_id: string | null;
  published_at: number;
  published_by: string | null;
  not_before: number | null;
  expires_at: number | null;
  /** The section with the prompts for blocked searches. Not there if they are as usual or cannot be read. */
  interrupts?: unknown;
  /** The days to wait before leaving alone. Not there if the rules set none or cannot be read. */
  exit_wait_days?: unknown;
  /** Whether leaving alone is enabled. Not there if unset or cannot be read. */
  solo_exit_enabled?: unknown;
  /** Whether leaving alone without the server is allowed. Not there if unset or cannot be read. */
  solo_exit_without_server?: unknown;
  comparisons: VersionComparison[];
  /** Devices that take rules from another ally only. */
  other_key_device_ids: string[];
}

export interface RuleHistoryPage {
  /** Newest first. */
  versions: PublishedVersion[];
  older: number;
  next_before: number | null;
}

export interface RuleHistoryConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
}

type Label = (deviceId: string) => string;

const UNKNOWN: Record<string, string> = {
  no_earlier_policy: "There are no earlier rules from the same key to compare with, so what changed is unknown.",
  unreadable: "The server could not read this version or the one before, so what changed is unknown.",
  too_long: "This version or the one before is too long for the server to compare, so what changed is unknown.",
};

function names(ids: string[], label: Label): string {
  return ids.map(label).join(", ");
}

/** Says in a word or two what kinds of change a version has, with what was loosened first. */
export function changeBadges(version: PublishedVersion): [string, string][] {
  const has = (effect: RuleChange["effect"]) =>
    version.comparisons.some(({ changes }) => changes?.some((change) => change.effect === effect));
  const isUnknown = version.comparisons.some(
    ({ outcome, changes, not_compared }) =>
      outcome !== "not_used" && (outcome !== "compared" || !changes || !not_compared || not_compared.length > 0)
  );
  const badges: [string, string][] = [];
  if (has("loosens")) badges.push(["Loosened", "badge-warn"]);
  if (isUnknown || has("unclear") || version.comparisons.length === 0) {
    badges.push([badges.length > 0 || has("tightens") ? "Partly unknown" : "Unknown", "badge-info"]);
  }
  if (has("tightens")) badges.push(["Tightened", "badge-ok"]);
  if (badges.length > 0) return badges;
  const isUsed = version.comparisons.some(({ outcome }) => outcome === "compared");
  return [[isUsed ? "No difference found" : "Not used", "badge-info"]];
}

/** What a version changed for some devices: a sentence, then what was loosened, what is unknown and what was tightened. */
export function comparisonSections(comparison: VersionComparison, label: Label): RuleSection[] {
  const { device_ids, previous_version, outcome, changes, not_compared } = comparison;
  const on = device_ids.length === 0 ? "" : `${names(device_ids, label)}: `;
  const statement = (text: string) => [{ heading: `${on}${text}`, lines: [] }];
  if (outcome === "not_used") {
    return statement(`This version is not used, because version ${previous_version} was there already.`);
  }
  if (outcome !== "compared" || !changes || !not_compared) {
    return statement(
      Object.hasOwn(UNKNOWN, outcome) ? UNKNOWN[outcome] : "What this version changed is unknown."
    );
  }
  const sections = effectSections(changes);
  if (not_compared.length > 0) {
    const isLoosened = changes.some(({ effect }) => effect === "loosens");
    sections.splice(isLoosened ? 1 : 0, 0, { heading: NOT_COMPARED, lines: not_compared });
  }
  const compared = `Compared with version ${previous_version}, the one before.`;
  return [
    ...statement(sections.length > 0 ? compared : `${compared} The server found no difference in what is blocked, limited or reported.`),
    ...sections,
  ];
}

/** When a version applies, for which devices, and what else to know about it. */
export function versionNotes(version: PublishedVersion, label: Label): string[] {
  const { device_id, not_before, expires_at, interrupts, other_key_device_ids: others } = version;
  const notes = [
    device_id === null ? "For all devices." : `Only for ${label(device_id)}.`,
    not_before === null || expires_at === null
      ? "When it begins and ends is unknown."
      : `It begins ${localTime(not_before)} and ends ${localTime(expires_at)}.`,
  ];
  const prompts = readPrompts(interrupts);
  if (prompts !== null) notes.push(prompts === undefined ? NOT_VALID : promptText(prompts));
  const exitWait = soloExitText({
    exit_wait_days: version.exit_wait_days,
    solo_exit_enabled: version.solo_exit_enabled,
    solo_exit_without_server: version.solo_exit_without_server,
  });
  if (exitWait !== null) notes.push(exitWait);
  if (others.length > 0) {
    notes.push(`It does not reach these devices, which take rules from another ally: ${names(others, label)}.`);
  }
  return notes;
}

/** Which version it is, and when and by whom it was published. */
export function versionTitle({ version, published_at, published_by }: PublishedVersion): string {
  const signer = published_by === null ? "with a key that this server does not know" : `by ${published_by}`;
  return `Version ${version}, published ${localTime(published_at)}, signed ${signer}`;
}

/** Finds the newest version for each audience and signer in a list that is newest first, also across its pages. Only those are worth renewing. */
export function newestVersions(): (version: PublishedVersion) => boolean {
  const seen = new Set<string>();
  return ({ device_id, published_by }) => {
    const before = seen.size;
    return seen.add(JSON.stringify([device_id, published_by])).size > before;
  };
}

function versionElement(version: PublishedVersion, label: Label): HTMLDetailsElement {
  const box = textEl("details", "", "details-box");
  const summary = textEl("summary", `${versionTitle(version)} `);
  for (const [text, tone] of changeBadges(version)) {
    summary.append(textEl("span", text, `badge ${tone}`), " ");
  }
  box.append(summary, textEl("p", versionNotes(version, label).join(" "), "muted"));
  for (const { heading, lines } of version.comparisons.flatMap((one) => comparisonSections(one, label))) {
    if (lines.length === 0) {
      box.append(textEl("p", heading));
      continue;
    }
    const list = document.createElement("ul");
    list.append(...lines.map((line) => textEl("li", line)));
    box.append(textEl("h3", heading), list);
  }
  return box;
}

/** The list in the element `${view}-rule-changes`, for the user or for a moderator. */
export function setupRuleChanges(view: "user" | "mod", page: RuleHistoryConsole) {
  const found = document.getElementById(`${view}-rule-changes`);
  if (!found) throw new Error(`Missing required element #${view}-rule-changes`);
  const box = found;
  const users = view === "user" ? "/api/v1/user" : "/api/v1/mod/users";
  let latestLoad = 0;

  function say(text: string): void {
    box.replaceChildren(textEl("p", text, "muted"));
  }

  /** The button that saves the signed file of a version, and what the file is for. */
  function signedFile(userId: string, { policy_id, version }: PublishedVersion): HTMLElement[] {
    const save = button("Save the Signed File", async () => {
      try {
        const path = `${users}/${encodeURIComponent(userId)}/policies/${encodeURIComponent(policy_id)}/signed`;
        saveRulesLink(await page.request<SignedEnvelope>(path)).click();
      } catch (err) {
        page.setStatus(reportFailure("mod_signed_rules", err), true);
      }
    });
    save.setAttribute("aria-label", `Save the signed file of version ${version}`);
    const why = textEl("p", "Did you sign this version and lose your file? Save it here to ", "muted");
    const renew = textEl("a", "renew the rules");
    renew.href = "/rules-renew";
    why.append(
      renew,
      ". That page checks with your key that nobody changed the file. The forms that change time limits, prompts and the wait before leaving alone do not check this. For those, use only a file that you kept yourself."
    );
    return [why, save];
  }

  async function show(userId: string, label: Label): Promise<void> {
    const thisLoad = ++latestLoad;
    const path = `${users}/${encodeURIComponent(userId)}/policy-changes`;
    say("Loading what changed in the rules…");
    let first: RuleHistoryPage;
    try {
      first = await page.request<RuleHistoryPage>(path);
    } catch (err) {
      if (thisLoad === latestLoad) say(reportFailure(`${view}_rule_changes`, err));
      return;
    }
    if (thisLoad !== latestLoad) return;
    if (first.versions.length === 0) {
      say("No rules have been published yet.");
      return;
    }
    box.replaceChildren();
    const isNewest = newestVersions();
    const newest = append(first);
    if (newest) newest.open = true;

    /** Adds a page and returns its first version. */
    function append({ versions, older, next_before }: RuleHistoryPage): HTMLDetailsElement | undefined {
      const added = versions.map((version) => {
        const element = versionElement(version, label);
        if (view === "mod" && isNewest(version)) element.append(...signedFile(userId, version));
        return element;
      });
      box.append(...added);
      if (next_before === null) return added[0];
      const more = button(`Show Older (${older})`, async () => {
        try {
          const next = await page.request<RuleHistoryPage>(`${path}?before=${next_before}`);
          if (thisLoad !== latestLoad) return;
          more.remove();
          append(next)?.querySelector("summary")?.focus();
        } catch (err) {
          if (thisLoad === latestLoad) page.setStatus(reportFailure(`${view}_older_rule_changes`, err), true);
        }
      });
      more.setAttribute("aria-label", `Show older versions of the rules (${older})`);
      box.append(more);
      return added[0];
    }
  }

  function showUnavailable(why = "Not loaded, so what changed in the rules is unknown."): void {
    latestLoad++;
    say(why);
  }

  return { show, showUnavailable };
}
