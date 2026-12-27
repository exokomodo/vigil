// Publishes rules that a moderator signed with vigilctl or on the page for the first rules, and the compiled list of sites that they name.
// The devices check the signature and the list again. Nothing here takes a private key.

import { categoryNames } from "./block-choices.js";
import { textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type SignedEnvelope, holdsPrivateKey, parseObject, readEnvelope } from "./grant-text.js";
import { canModeratorAct, deviceLabels, localTime } from "./readable.js";

export interface KnownUser {
  id: string;
  display_name: string;
  role: string;
}

export interface KnownDevice {
  id: string;
  user_id: string;
  name: string;
}

export interface Rules {
  envelope: SignedEnvelope;
  userId: string;
  deviceId: string | null;
  version: number;
  startsAt: number;
  expiresAt: number;
  denied: string[];
  // Digest of the list without which the denied categories cannot be checked.
  list: string | null;
  allowedSites: number;
  blockedSites: number;
  /** Which searches are turned off: "image", "video". */
  searchesOff: string[];
}

export interface RuleChange {
  effect: "loosens" | "unclear" | "tightens";
  text: string;
}

/** A heading with sentences under it. Without any, the heading is a sentence itself. */
export interface RuleSection {
  heading: string;
  lines: string[];
}

/** The new rules next to the latest ones for some devices. */
export interface RulesComparison {
  device_ids: string[];
  /** Those of them that did not report using the older rules. */
  not_in_use_device_ids: string[];
  version: number | null;
  /** The devices keep the older rules, because the new ones have no higher version. */
  is_outdated: boolean;
  changes: RuleChange[];
  /** Settings that the server does not know. */
  not_compared: string[];
}

export interface RulesComparisons {
  comparisons: RulesComparison[];
  /** Devices that take rules from another ally only. */
  other_key_device_ids: string[];
}

export interface PublishConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
}

// What the server takes at most.
const LARGEST_RULES = 2 * 1024 * 1024;
const LARGEST_LIST = 64 * 1024 * 1024;

const LIST_HEADER = 64;
const LIST_MAGIC = "VBLK0001";

const NO_RULES = "Choose the file with the signed rules first.";
const PRIVATE_KEY =
  "That file looks like a private key, not signed rules. It was not sent. Never choose your key here.";
const NOT_RULES =
  "That file does not hold signed rules, so nothing was sent. Choose the one that you saved after signing.";
const EXPIRED = "These rules have already expired, so nothing was sent. Give them a later end and sign them again.";
const NOT_YOURS = "These rules are for someone you are not an ally of, so nothing was sent.";
const ONLY_VIEWER = "You can only read this person's record, so you cannot publish rules for them.";
const OTHER_DEVICE = "These rules are for a device that this person does not have, so nothing was sent.";
const LIST_MISSING =
  "These rules name a list of sites. Choose that file too. Without it, the devices would keep their old rules.";
const LIST_NOT_USED =
  "These rules name no list of sites, so the devices would not use the one you chose. Put its digest in the rules and sign them again, or take the list out.";
const NOT_A_LIST = "That is not a list of sites that vigilctl made, so nothing was sent.";
const OTHER_LIST =
  "That is not the list that these rules name, so nothing was sent. Choose the list that was made together with them, or put the digest of this one in the rules and sign them again.";

function objectOf(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? Object.fromEntries(Object.entries(value)) : {};
}

function countOf(value: unknown): number {
  return Array.isArray(value) ? value.length : 0;
}

/** What signed rules say, or why they cannot be published. */
export function readRules(text: string, nowSecs: number): Rules | { problem: string } {
  const envelope = readEnvelope(text);
  if (!envelope) return { problem: holdsPrivateKey(text) ? PRIVATE_KEY : NOT_RULES };
  const policy = parseObject(envelope.payload_jcs) ?? {};
  const { policy_id, user_id, device_id = null, policy_version, not_before, expires_at } = policy;
  if (
    typeof policy_id !== "string" ||
    typeof user_id !== "string" ||
    (device_id !== null && typeof device_id !== "string") ||
    typeof policy_version !== "number" ||
    typeof not_before !== "number" ||
    typeof expires_at !== "number"
  ) {
    return { problem: NOT_RULES };
  }
  if (expires_at <= nowSecs) return { problem: EXPIRED };
  const categories = objectOf(policy.categories);
  const deny: unknown[] = Array.isArray(categories.deny) ? categories.deny : [];
  const digest = categories.list_bundle_sha256;
  const domains = objectOf(policy.domains);
  const safesearch = objectOf(policy.safesearch);
  return {
    envelope,
    userId: user_id,
    deviceId: device_id,
    version: policy_version,
    startsAt: not_before,
    expiresAt: expires_at,
    denied: deny.map(String),
    list: typeof digest === "string" && deny.length > 0 ? digest.trim().toLowerCase() : null,
    allowedSites: countOf(domains.allow),
    blockedSites: countOf(domains.deny),
    searchesOff: ["image", "video"].filter((kind) => safesearch[`block_${kind}_search`] === true),
  };
}

/** Why these rules cannot be published for the people and devices that the moderator sees. */
export function audienceProblem(
  rules: Rules,
  users: KnownUser[],
  devices: KnownDevice[]
): string | null {
  const user = users.find(({ id }) => id === rules.userId);
  if (!user) return NOT_YOURS;
  if (!canModeratorAct(user.role)) return ONLY_VIEWER;
  const known = devices.some(({ id, user_id }) => id === rules.deviceId && user_id === user.id);
  return rules.deviceId === null || known ? null : OTHER_DEVICE;
}

/** The digest in the header of a compiled list, or `null` if it is something else. */
export function listDigest(header: Uint8Array): string | null {
  const magic = String.fromCharCode(...header.slice(0, LIST_MAGIC.length));
  if (header.length < LIST_HEADER || magic !== LIST_MAGIC) return null;
  return Array.from(header.slice(32, LIST_HEADER), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function listProblem(rules: Rules, list: Blob | null): Promise<string | null> {
  if (rules.list === null) return list ? LIST_NOT_USED : null;
  if (!list) return LIST_MISSING;
  if (list.size > LARGEST_LIST) return "That list is larger than 64 MB, so nothing was sent.";
  const digest = listDigest(new Uint8Array(await list.slice(0, LIST_HEADER).arrayBuffer()));
  if (digest === null) return NOT_A_LIST;
  return digest === rules.list ? null : OTHER_LIST;
}

/** What the moderator is about to publish, one sentence each. */
export function summaryLines(rules: Rules, users: KnownUser[], devices: KnownDevice[]): string[] {
  const user = users.find(({ id }) => id === rules.userId)?.display_name ?? rules.userId;
  const device = devices.find(({ id }) => id === rules.deviceId)?.name ?? rules.deviceId;
  const denied = categoryNames(rules.denied).join(", ");
  return [
    `Version ${rules.version}, for ${device === null ? `every device of ${user}` : `${device}, a device of ${user}`}.`,
    `In force from ${localTime(rules.startsAt)} until ${localTime(rules.expiresAt)}.`,
    rules.denied.length === 0
      ? "No category of sites is blocked."
      : rules.list === null
        ? `Meant to be blocked: ${denied}. The rules name no list of sites, so nothing blocks these yet.`
        : `Blocked: ${denied}. The rules name a list of sites, which you have to choose below.`,
    `Sites named in the rules: ${rules.allowedSites} allowed, ${rules.blockedSites} blocked.`,
    rules.searchesOff.length === 0
      ? "Image and video search stay on."
      : `Turned off: ${rules.searchesOff.join(" and ")} search, in browsers that have Vigil's extension connected.`,
  ];
}

export const NOT_COMPARED = "Not compared, because this server does not know these settings";

const EFFECTS: [RuleChange["effect"], string][] = [
  ["loosens", "Loosens"],
  ["unclear", "Vigil cannot tell whether these loosen or tighten"],
  ["tightens", "Tightens"],
];

function deviceNames(ids: string[], devices: KnownDevice[]): string {
  return ids.map(deviceLabels(devices)).join(", ");
}

/** A section for each kind of change that there is, what is loosened first. */
export function effectSections(changes: RuleChange[]): RuleSection[] {
  return EFFECTS.map(([effect, heading]) => ({
    heading,
    lines: changes.filter((change) => change.effect === effect).map(({ text }) => text),
  })).filter(({ lines }) => lines.length > 0);
}

/** What the new rules change: a heading and its sentences for each kind of change, what they loosen first. */
export function changeSections(
  comparison: RulesComparison,
  devices: KnownDevice[]
): RuleSection[] {
  const { version, device_ids, not_in_use_device_ids: notInUse } = comparison;
  const onDevices = device_ids.length === 0 ? "" : ` on ${deviceNames(device_ids, devices)}`;
  const sections = effectSections(comparison.changes);
  if (comparison.not_compared.length > 0) {
    sections.unshift({
      heading: NOT_COMPARED,
      lines: comparison.not_compared,
    });
  }
  const statements = [
    version === null
      ? `There are no earlier rules${onDevices} to compare with.`
      : `Compared with version ${version}, the latest rules${onDevices}.`,
  ];
  if (comparison.is_outdated) {
    statements.push("These rules need a higher version. Until then, the latest ones stay in force there.");
  }
  if (notInUse.length > 0) {
    statements.push(
      `Not known to use the latest rules: ${deviceNames(notInUse, devices)}. More or less than this can change there.`
    );
  }
  if (version !== null && sections.length === 0) statements.push("Nothing changes that Vigil can compare.");
  return [{ heading: statements.join(" "), lines: [] }, ...sections];
}

/** Asks what the rules change. Sends them without the signature, so that nobody can use them before they are published. */
export async function compareRules(rules: Rules, page: Pick<PublishConsole, "request">): Promise<RulesComparisons> {
  return page.request<RulesComparisons>("/api/v1/mod/policies/compare", {
    method: "POST",
    // The text is put in as it was signed, because parsing it here could round a large number.
    body: `{"policy":${rules.envelope.payload_jcs}}`,
  });
}

/** Uploads the list first, so that no device is told to use a list that the server does not have. */
export async function publishRules(
  rules: Rules,
  list: Blob | null,
  page: PublishConsole
): Promise<boolean> {
  if (list) {
    page.setStatus("Uploading the list of sites. This can take a minute");
    try {
      await page.request(`/api/v1/mod/users/${encodeURIComponent(rules.userId)}/category-lists`, {
        method: "POST",
        body: list,
      });
    } catch (err) {
      page.setStatus(reportFailure("upload_list", err), true);
      return false;
    }
  }
  try {
    await page.request("/api/v1/mod/policies", {
      method: "POST",
      body: JSON.stringify(rules.envelope),
    });
  } catch (err) {
    page.setStatus(reportFailure("publish_rules", err), true);
    return false;
  }
  await page.reload(
    `Published version ${rules.version} of the rules. The table of devices shows this version once a device uses it`
  );
  return true;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function comparisonParts(answer: RulesComparisons, devices: KnownDevice[]): HTMLElement[] {
  const parts = answer.comparisons.flatMap((comparison) =>
    changeSections(comparison, devices).flatMap(({ heading, lines }) => {
      if (lines.length === 0) return [textEl("p", heading)];
      const list = document.createElement("ul");
      list.append(...lines.map((line) => textEl("li", line)));
      return [textEl("h3", heading), list];
    })
  );
  if (answer.other_key_device_ids.length > 0) {
    const names = deviceNames(answer.other_key_device_ids, devices);
    parts.push(textEl("p", `Rules from your key do not reach these devices, which take them from another ally: ${names}.`));
  }
  const note =
    "Not every device enforces every setting. The server made this comparison. To make it yourself, use vigilctl compare-policies.";
  return [...parts, textEl("p", note, "muted")];
}

/** The page on which the first rules of a person are signed. A browser does not send what is after `#`. */
export function signingPage(userId: string): string {
  return `/rules-setup${userId === "" ? "" : `#${encodeURIComponent(userId)}`}`;
}

export function setupPublishRules(page: PublishConsole) {
  const form = find<HTMLFormElement>("rules-form");
  const rulesFile = find<HTMLInputElement>("rules-file");
  const listFile = find<HTMLInputElement>("rules-list-file");
  const submitButton = find<HTMLButtonElement>("rules-submit-btn");
  const summary = find<HTMLDivElement>("rules-summary");
  const person = find<HTMLSelectElement>("rules-person");
  const signingLink = find<HTMLAnchorElement>("rules-sign-link");
  let users: KnownUser[] = [];
  let devices: KnownDevice[] = [];
  let moderatorId: string | null = null;
  let latestRead = 0;
  let comparing = false;

  async function readChosen(): Promise<Rules | { problem: string }> {
    const file = rulesFile.files?.[0];
    if (!file) return { problem: NO_RULES };
    if (file.size > LARGEST_RULES) return { problem: NOT_RULES };
    const rules = readRules(await file.text(), Math.floor(Date.now() / 1000));
    if ("problem" in rules) return rules;
    const problem = audienceProblem(rules, users, devices);
    return problem === null ? rules : { problem };
  }

  async function showChosen(): Promise<void> {
    const read = ++latestRead;
    comparing = false;
    summary.replaceChildren();
    if (!rulesFile.files?.length) return;
    const rules = await readChosen().catch(() => ({ problem: NOT_RULES }));
    if (read !== latestRead) return;
    if ("problem" in rules) {
      summary.replaceChildren(textEl("p", rules.problem));
      return;
    }
    const list = document.createElement("ul");
    list.append(...summaryLines(rules, users, devices).map((line) => textEl("li", line)));
    const changes = document.createElement("div");
    changes.append(textEl("p", "Comparing these rules with the ones in force…", "muted"));
    summary.replaceChildren(list, changes);
    let parts: HTMLElement[];
    comparing = true;
    try {
      parts = comparisonParts(await compareRules(rules, page), devices);
    } catch (err) {
      parts = [
        textEl("p", reportFailure("compare_rules", err)),
        textEl("p", "Before you publish them, compare them yourself with vigilctl compare-policies.", "muted"),
      ];
    }
    if (read !== latestRead) return;
    comparing = false;
    changes.replaceChildren(...parts);
  }

  function clear(): void {
    latestRead++;
    comparing = false;
    form.reset();
    summary.replaceChildren();
  }

  /** Offers the people whom the moderator may sign rules for. */
  function setPeople(whenNone: string): void {
    const previous = person.value;
    const own = users.filter(({ role }) => canModeratorAct(role));
    const options = own.map(({ id, display_name }) => new Option(display_name, id));
    person.replaceChildren(...(options.length > 0 ? options : [new Option(whenNone, "")]));
    if (own.some(({ id }) => id === previous)) person.value = previous;
    signingLink.href = signingPage(person.value);
  }

  /** Takes over who the moderator can publish for. Another moderator does not see what the last one chose. */
  function show(signedInId: string, knownUsers: KnownUser[], knownDevices: KnownDevice[]): void {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    moderatorId = signedInId;
    users = knownUsers;
    devices = knownDevices;
    setPeople("Add a person first");
    submitButton.disabled = !users.some(({ role }) => canModeratorAct(role));
    void showChosen();
  }

  function showUnavailable(): void {
    latestRead++;
    comparing = false;
    summary.replaceChildren();
    users = [];
    devices = [];
    setPeople("Not loaded");
    submitButton.disabled = true;
  }

  async function submit(): Promise<void> {
    if (comparing) {
      page.setStatus("The rules are still being compared, so nothing was sent. Publish them when you have seen what they change.", true);
      return;
    }
    const list = listFile.files?.[0] ?? null;
    let rules: Rules | { problem: string };
    let problem: string | null;
    try {
      rules = await readChosen();
      problem = "problem" in rules ? rules.problem : await listProblem(rules, list);
    } catch {
      page.setStatus("A file could not be read, so nothing was sent. Choose the files again.", true);
      return;
    }
    if ("problem" in rules || problem !== null) {
      page.setStatus(problem ?? NOT_RULES, true);
      return;
    }
    submitButton.disabled = true;
    const published = await publishRules(rules, list, page);
    if (published) clear();
    else submitButton.disabled = false;
  }

  person.addEventListener("change", () => {
    signingLink.href = signingPage(person.value);
  });
  rulesFile.addEventListener("change", () => void showChosen());
  return { form, show, showUnavailable, clear, submit };
}
