// Reads the signed rules that an ally keeps on their own computer, for the forms that change one part of them, and gives
// back a file for the ally to sign with vigilctl. The rules come from the ally's file and never from the server: a server
// that somebody took over could otherwise put its own rules in front of the ally's key. Nothing here takes a private key.

import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type Fields, canonical, exactPolicy } from "./limit-rules.js";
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

const LARGEST_RULES = 2 * 1024 * 1024;
const NOT_READ = "The file could not be read. Choose it again.";
const NO_DEVICE =
  "None of this person's devices takes rules from your key, so there is no file to sign.";
const NOT_LATEST =
  "Newer rules than the ones in your file are in force, so there is no file to sign. Choose the file with the latest signed rules, and make your changes there.";
const NOT_COMPARED = "Without knowing what changes, there is no file to sign. Your changes are still here. Try again.";

/** The rules in the file that the ally chose. */
export interface OpenedRules {
  rules: Rules;
  /** Every setting, also those that nobody here knows. */
  policy: Fields;
  fileName: string;
}

/** The part of the page that changes the rules. */
export interface RulesEditor {
  /** Shows the rules, or says why they cannot be edited here. */
  open: (opened: OpenedRules) => string | null;
  /** Forgets the rules and what was changed. */
  close: () => void;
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

/** The file to choose, what is in it, and what the changes do: `${form}-file`, `${form}-now` and `${form}-result`. */
export function setupRulesFile(
  form: "limits" | "prompts" | "exit-wait",
  page: Pick<PublishConsole, "request" | "setStatus">,
  editor: RulesEditor
) {
  const file = find<HTMLInputElement>(`${form}-file`);
  const now = find<HTMLDivElement>(`${form}-now`);
  const result = find<HTMLDivElement>(`${form}-result`);

  let users: KnownUser[] = [];
  let devices: KnownDevice[] = [];
  let moderatorId: string | null = null;
  let opened: OpenedRules | null = null;
  let latestRead = 0;
  let latestReview = 0;

  // An answer about other rules than those on the page would mislead.
  function forgetReview(): void {
    latestReview++;
    result.replaceChildren();
  }

  function close(): void {
    latestRead++;
    opened = null;
    editor.close();
    forgetReview();
    now.replaceChildren();
  }

  function clear(): void {
    file.value = "";
    close();
  }

  async function read(source: File): Promise<OpenedRules | { problem: string }> {
    if (source.size > LARGEST_RULES) return { problem: NOT_READ };
    const rules = readRules(await source.text(), Math.floor(Date.now() / 1000));
    if ("problem" in rules) return rules;
    const problem = audienceProblem(rules, users, devices);
    if (problem !== null) return { problem };
    const exact = exactPolicy(rules.envelope.payload_jcs);
    return "problem" in exact ? exact : { rules, policy: exact.policy, fileName: source.name };
  }

  async function open(): Promise<void> {
    const source = file.files?.[0];
    close();
    const thisRead = latestRead;
    if (!source) return;
    const answer = await read(source).catch(() => ({ problem: NOT_READ }));
    if (thisRead !== latestRead) return;
    opened = "problem" in answer ? null : answer;
    const problem = "problem" in answer ? answer.problem : editor.open(answer);
    if (problem === null) return;
    opened = null;
    now.replaceChildren(textEl("p", problem));
  }

  /** Which rules are in the file. `change` is what the form does to them, such as "changing a limit". */
  function describe({ rules }: OpenedRules, change: string): HTMLElement {
    const which = summaryLines(rules, users, devices)[0].replace(/^V/, "v");
    return textEl("p", `Your file has ${which} These rules end on ${localTime(rules.expiresAt)}, and ${change} does not make them last longer.`);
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

  function signSteps({ rules, fileName }: OpenedRules, policy: Fields): HTMLElement {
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

  /** Shows what `policy` changes, and how to sign it. It is the next version of the opened rules. */
  async function review(policy: Fields): Promise<void> {
    if (opened === null) return;
    forgetReview();
    const thisReview = latestReview;
    const { rules } = opened;
    const next = { ...rules, envelope: { ...rules.envelope, payload_jcs: canonical(policy) } };
    const steps = signSteps(opened, policy);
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
      ...(refused === null ? [textEl("h3", "Sign the New Rules"), steps] : [textEl("p", refused)])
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
    const problem = opened && audienceProblem(opened.rules, users, devices);
    if (!problem) return;
    clear();
    now.replaceChildren(textEl("p", problem));
  }

  function showUnavailable(): void {
    forgetReview();
    file.disabled = true;
  }

  file.addEventListener("change", () => void open());
  return { now, describe, forgetReview, review, show, showUnavailable, clear };
}
