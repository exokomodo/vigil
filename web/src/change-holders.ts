// The card with which moderators change who can release a device, and sign a change that another one asked for. They sign on
// a page that cannot send their key, or with vigilctl. Nothing here takes a private key, and nothing is sent before they
// confirm it.

import { readKeys } from "./add-device.js";
import type { AnswerConsole } from "./answer-request.js";
import { commandBox, KEY_STAYS, type RefusedWords, takeFile } from "./approve-panel.js";
import { type SentNotices, sendCosigned, signPanel } from "./cosign-panel.js";
import { markField, textEl } from "./elements.js";
import {
  askChangeProblem,
  CHANGE,
  changeLines,
  changeQuestion,
  type ChangeCheck,
  type ChangeFacts,
  type ChangeProblem,
  changeState,
  type ChangeState,
  checkCosignedChange,
  checkNewChange,
  COSIGN_CHANGE_COMMAND,
  handInNote,
  keyIds,
  newSetProblem,
  personWith,
  SAVED_CHANGE_NAME,
  signHoldersCommand,
} from "./holders-text.js";
import { keepWork } from "./kept-work.js";
import { canModeratorAct, type DeviceState, deviceLabels, isSetupClosed, localTime } from "./readable.js";
import type { LoadedRequests } from "./release-device.js";
import type { ReleaseKeys } from "./release-keys.js";
import {
  askerOf,
  type CollectedRequest,
  type ReleasableDevice,
  releasesToShow,
  signableUntil,
  signedBy,
} from "./release-text.js";
import {
  type ChangeToSign,
  changeEffects,
  changePage,
  compareSets,
  type HolderSet,
  LEAST_SIGNATURES,
  readChange,
  setProblem,
} from "./sign-holders.js";

type Device = ReleasableDevice & DeviceState;

interface Person {
  id: string;
  display_name: string;
  role: string;
}

const PROBLEMS: Record<ChangeProblem, string> = {
  empty: "Choose the file with the signed change first, or paste the signed text.",
  private_key:
    "That looks like a private key, not a signed change. It was not sent, and it was removed from this page. Your key does not belong here.",
  not_a_change:
    "That is not a signed change of the key holders, so nothing was sent. Choose the file that you saved after signing, or copy the whole signed text again, from { to }.",
  other_device: "That change is for another device, so nothing was sent. Sign one for the device that is chosen here.",
  other_change: "That is not the change that waits here, so nothing was sent. Save the message again and sign that one.",
  other_set:
    "That change names other keys, or another number of signatures, than are chosen here, so nothing was sent. Sign the one that is chosen here.",
  not_the_next:
    "The people who can release this device changed since that was signed, or it has the wrong version, so the device would not accept it. Nothing was sent. Sign a new one from here.",
  not_signed_by_you:
    "Your signature is not in it, so nothing was sent. Take what you got after signing, not the file that you saved before, and sign with the key that belongs to your account here.",
  expired: "That change has already expired, so nothing was sent. A new one has to be signed.",
};
const REFUSED: RefusedWords = { unreadable: PROBLEMS.not_a_change, private_key: PROBLEMS.private_key };

const SENT: SentNotices = {
  complete: "Signed. That was the last signature needed. The old key holders count until the device reports the new ones",
  asked: "Asked for the change. Nothing changes on the device until everybody who has to has signed",
  signed: "Signed. Nothing changes on the device until everybody who has to has signed",
};
const UNKNOWN = "It is not known whether a change waits for signatures, because it could not be loaded.";
const NO_PAGE = "The page for signing cannot be opened for this change. Sign with vigilctl, as below.";

/** Sends a checked change after the moderator confirmed it. Returns whether it was accepted. */
export function sendChange(
  checked: ChangeCheck,
  path: string,
  question: string,
  action: "ask_holders" | "sign_holders",
  page: AnswerConsole
): Promise<ChangeProblem | "cancelled" | "failed" | "sent"> {
  if ("problem" in checked) {
    page.setStatus(PROBLEMS[checked.problem], true, "signed_change");
    return Promise.resolve(checked.problem);
  }
  return sendCosigned(checked.envelope, path, question, action, SENT, page);
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function option(value: string, text: string): HTMLOptionElement {
  const el = textEl("option", text);
  el.value = value;
  return el;
}

const nowSecs = (): number => Math.floor(Date.now() / 1000);
const setOf = ({ threshold, holders }: ReleaseKeys): HolderSet => ({ threshold, keys: holders });

/** Every key of the new set in full, because names and IDs come from the server and a signer has to compare the key. */
function keyList(present: HolderSet, next: HolderSet, facts: ChangeFacts): HTMLElement {
  const { added, removed } = compareSets(present.keys, next.keys);
  const list = textEl("ul", "");
  for (const key of [...next.keys, ...removed]) {
    const item = textEl("li", "");
    const what = removed.includes(key) ? "Removed" : added.includes(key) ? "Added" : "Stays";
    item.append(textEl("strong", what), ` ${personWith(key, facts)} `, textEl("code", key, "key-text"));
    list.append(item);
  }
  return list;
}

function effectLines(present: HolderSet, next: HolderSet, facts: ChangeFacts): HTMLElement[] {
  const last = changeLines(present, next, facts).at(-1) ?? "";
  return [last, ...changeEffects(present, next)].map((line) => textEl("p", line));
}

export function setupChangeHolders(page: AnswerConsole) {
  const form = find<HTMLFormElement>("holders-form");
  const list = find<HTMLDivElement>("holders-list");
  const deviceSelect = find<HTMLSelectElement>("holders-device");
  const problem = find<HTMLParagraphElement>("holders-problem");
  const steps = find<HTMLDivElement>("holders-steps");
  const present = find<HTMLFieldSetElement>("holders-present");
  const added = find<HTMLTextAreaElement>("holders-added");
  const threshold = find<HTMLInputElement>("holders-threshold");
  const setProblemLine = find<HTMLParagraphElement>("holders-set-problem");
  const signSteps = find<HTMLDivElement>("holders-sign-steps");
  const summary = find<HTMLDivElement>("holders-summary");
  const signLink = find<HTMLAnchorElement>("holders-sign-link");
  const signNote = find<HTMLParagraphElement>("holders-sign-note");
  const reason = find<HTMLInputElement>("holders-reason");
  const command = find<HTMLDivElement>("holders-command");
  const signed = find<HTMLTextAreaElement>("holders-signed");
  const taken = takeFile(find<HTMLInputElement>("holders-file"), signed, REFUSED, page);

  const work = keepWork(list);
  let moderatorId: string | null = null;
  let people: Person[] = [];
  let devices: Device[] = [];
  let releaseKeys: ReleaseKeys[] = [];
  let loaded: LoadedRequests | null = null;
  /** What is chosen now and could be signed, or null. */
  let asked: ChangeToSign | null = null;
  /** The set that the ticks stand for. */
  let tickedFor = "";
  let latestLoad = 0;
  let latestChoice = 0;

  const personName = (userId: string): string => people.find((p) => p.id === userId)?.display_name ?? userId;
  const keysOf = (deviceId: string): ReleaseKeys | undefined => releaseKeys.find((k) => k.device_id === deviceId);

  /** `moreKeys` are those that the device does not name. */
  async function factsOf(device: { id: string; user_id: string }, moreKeys: string[]): Promise<ChangeFacts | null> {
    if (!loaded) return null;
    const facts = await loaded.factsOf(device.id, device.user_id);
    return { ...facts, now: nowSecs(), ids: await keyIds([...(facts.keys?.holders ?? []), ...moreKeys]) };
  }

  function rowOf(entry: CollectedRequest, facts: ChangeFacts, state: ChangeState): HTMLElement {
    const { request } = entry;
    const label = deviceLabels(devices)(request.device_id);
    const person = personName(request.user_id);
    const text = textEl("div", "");
    const title = textEl("p", "");
    title.append(textEl("strong", `${label} of ${person}`), " ", textEl("code", request.device_id));
    const status = textEl("p", "");
    status.append(textEl("span", state.title, `badge ${state.badge}`), ` ${state.text}`);
    text.append(
      title,
      status,
      textEl("p", `${askerOf(entry, facts)} asked on ${localTime(request.created_at)}. Reason: ${request.reason}`)
    );
    if (request.status === "pending") {
      const until = signableUntil(entry);
      text.append(
        textEl(
          "p",
          `Signed by: ${signedBy(entry, facts)}. ${until < facts.now ? "It ended" : "It can be signed until"} ${localTime(until)}.`,
          "muted"
        )
      );
    }
    const message = entry.envelope ? readChange(entry.envelope) : null;
    const now = facts.keys && setOf(facts.keys);
    // Once the device moved on, what it has now says nothing about what this changed.
    if (message && now && state.isOpen) {
      text.append(keyList(now, message, facts));
      if (request.status === "pending") text.append(...effectLines(now, message, facts));
    }
    const row = textEl("div", "", "card-row");
    row.append(text);
    const { toSign } = state;
    const { keys, ownKeyId: keyId } = facts;
    if (!toSign || !keys || !now || keyId === undefined) return row;
    row.append(
      signPanel(
        {
          requestId: request.id,
          envelope: toSign.envelope,
          address: changePage({
            isNew: false,
            deviceId: request.device_id,
            userId: request.user_id,
            keyId,
            present: { ...now, version: keys.version },
            next: toSign.message,
          }),
          noPage: NO_PAGE,
          compare: [
            "Compare what you are shown there with this page. If the device is not ",
            textEl("code", request.device_id),
            ", the person is not ",
            textEl("code", request.user_id),
            ", or a key or the reason is another one, do not sign it, and tell your allies. Compare every added key with a copy from its owner too, because the server could show you a wrong one on both.",
          ],
          saveAs: SAVED_CHANGE_NAME,
          command: COSIGN_CHANGE_COMMAND,
          noun: "change",
          region: `Sign the change of who can release ${label}`,
          refused: REFUSED,
        },
        (pasted) =>
          sendChange(
            checkCosignedChange(pasted, toSign.envelope, { ...facts, now: nowSecs() }),
            `/api/v1/mod/quorum/${encodeURIComponent(request.id)}/approve`,
            changeQuestion(false, label, person, toSign.message, now, facts),
            "sign_holders",
            page
          ),
        page
      )
    );
    return row;
  }

  function showCommand(): void {
    const line = asked && signHoldersCommand(asked, reason.value);
    command.replaceChildren(
      ...(line === null
        ? [textEl("p", "Write the reason to see the command that signs it.", "muted")]
        : [
            textEl("p", KEY_STAYS),
            commandBox(line, page),
            textEl("p", "Paste everything it prints below. It is a signed change, not your key."),
          ])
    );
  }

  function showLink(toSign: ChangeToSign): void {
    const address = changePage(toSign);
    signLink.hidden = address === null;
    if (address === null) signLink.removeAttribute("href");
    else signLink.href = address;
    signNote.textContent =
      address === null
        ? NO_PAGE
        : `It opens in a new tab and asks for the reason and your signing key. It cannot send your key anywhere. It calls this device ${toSign.deviceId} and the person ${toSign.userId}. Save or copy what you signed there, and then come back to this tab.`;
  }

  function showProblem(text: string | null): void {
    problem.textContent = text ?? "";
    problem.hidden = text === null;
    steps.hidden = true;
    signSteps.hidden = true;
    asked = null;
  }

  function showSetProblem(text: string, next: HolderSet): void {
    setProblemLine.textContent = text;
    const wrong = setProblem(next);
    markField(threshold, setProblemLine, wrong === "bad_threshold");
    markField(added, setProblemLine, wrong === "not_a_key" || wrong === "twice");
    signSteps.hidden = true;
    asked = null;
  }

  function clearSetProblem(): void {
    setProblemLine.textContent = "";
    markField(threshold, setProblemLine, false);
    markField(added, setProblemLine, false);
  }

  /** Reads what is ticked and written, and shows what it would change. */
  async function showSet(): Promise<void> {
    const choice = ++latestChoice;
    const device = devices.find((d) => d.id === deviceSelect.value);
    const keys = device && keysOf(device.id);
    if (!device || !keys) return;
    const now = setOf(keys);
    const ticked = Array.from(present.querySelectorAll("input")).filter((box) => box.checked).map((box) => box.value);
    const more = readKeys(added.value);
    // A key that this page cannot read is refused in the same words as one that the device could not.
    const next = { threshold: Number(threshold.value), keys: [...ticked, ...(more ?? [added.value])] };
    const facts = await factsOf(device, more ?? []);
    if (choice !== latestChoice || !facts) return;
    const wrong = newSetProblem(now, next, facts);
    if (wrong !== null) {
      showSetProblem(wrong, next);
      return;
    }
    asked = {
      isNew: true,
      deviceId: device.id,
      userId: device.user_id,
      keyId: facts.ownKeyId ?? "",
      present: { ...now, version: keys.version },
      next,
    };
    clearSetProblem();
    const note = handInNote(compareSets(now.keys, next.keys).added, facts);
    summary.replaceChildren(
      keyList(now, next, facts),
      ...effectLines(now, next, facts),
      ...(note === null ? [] : [textEl("p", note)])
    );
    showLink(asked);
    showCommand();
    signSteps.hidden = false;
  }

  function showPresent(keys: ReleaseKeys, facts: ChangeFacts): void {
    const shown = JSON.stringify([keys.device_id, keys.version, keys.threshold, keys.holders]);
    // Loading the page again does not undo what was ticked.
    if (shown === tickedFor) return;
    tickedFor = shown;
    taken.drop();
    added.value = "";
    threshold.value = String(Math.max(keys.threshold, LEAST_SIGNATURES));
    present.replaceChildren(
      textEl("legend", "These can release it now. Untick whoever should not any more."),
      ...keys.holders.map((key) => {
        const box = textEl("input", "");
        box.type = "checkbox";
        box.name = "kept_holder";
        box.value = key;
        box.checked = true;
        const label = textEl("label", "", "check");
        label.append(box, textEl("span", personWith(key, facts)));
        return label;
      })
    );
  }

  async function showChosen(): Promise<void> {
    const choice = ++latestChoice;
    const device = devices.find((d) => d.id === deviceSelect.value);
    if (!device) {
      showProblem(null);
      return;
    }
    showProblem("Loading who can release this device…");
    const facts = await factsOf(device, []);
    if (choice !== latestChoice) return;
    const entries = loaded?.entries;
    if (!facts || !entries) {
      showProblem(UNKNOWN);
      return;
    }
    const wrong = askChangeProblem(device.id, facts);
    if (wrong !== null || !facts.keys) {
      showProblem(wrong);
      return;
    }
    const states = await Promise.all(
      entries.filter((e) => e.request.device_id === device.id && e.request.action === CHANGE).map(stateOf)
    );
    if (choice !== latestChoice) return;
    if (states.some((s) => s?.state.isOpen)) {
      showProblem("A change of who can release this device is under way already. It is under Changes.");
      return;
    }
    showProblem(null);
    showPresent(facts.keys, facts);
    steps.hidden = false;
    await showSet();
  }

  async function stateOf(entry: CollectedRequest): Promise<{ facts: ChangeFacts; state: ChangeState } | null> {
    const { device_id: id, user_id } = entry.request;
    const message = entry.envelope ? readChange(entry.envelope) : null;
    const facts = await factsOf({ id, user_id }, message?.keys ?? []);
    return facts && { facts, state: changeState(entry, facts) };
  }

  function resetForm(): void {
    latestChoice++;
    form.reset();
    taken.drop();
    tickedFor = "";
    present.replaceChildren();
    summary.replaceChildren();
    command.replaceChildren();
    showProblem(null);
  }

  function clear(): void {
    latestLoad++;
    loaded = null;
    work.clear();
    resetForm();
  }

  /**
   * `loading` is what the card for releases loads about the same requests. Another moderator does not see what the last one
   * wrote.
   */
  async function show(
    signedInId: string,
    knownPeople: Person[],
    knownDevices: Device[],
    knownKeys: ReleaseKeys[],
    loading: Promise<LoadedRequests | null>
  ): Promise<void> {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    const load = ++latestLoad;
    latestChoice++;
    moderatorId = signedInId;
    people = knownPeople;
    devices = knownDevices;
    releaseKeys = knownKeys;
    loaded = null;

    const chosen = deviceSelect.value;
    const roles = new Map(people.map((p) => [p.id, p.role]));
    const labels = deviceLabels(devices);
    const choices = devices.filter(
      (d) => d.deadman_state !== "unenrolled" && !isSetupClosed(d) && canModeratorAct(roles.get(d.user_id))
    );
    deviceSelect.disabled = true;
    deviceSelect.replaceChildren(
      option("", choices.length > 0 ? "Choose a device…" : "No device that you may act for"),
      ...choices.map((d) => option(d.id, `${labels(d.id)} of ${personName(d.user_id)}`))
    );
    deviceSelect.value = choices.some((d) => d.id === chosen) ? chosen : "";
    showProblem(null);
    work.take();
    list.replaceChildren(textEl("p", "Loading changes…", "muted"));

    const answer = await loading;
    if (load !== latestLoad || answer === null) return;
    loaded = answer;
    deviceSelect.disabled = choices.length === 0;
    if (answer.entries === undefined) {
      list.replaceChildren(textEl("p", UNKNOWN));
    } else {
      const rows = await Promise.all(
        releasesToShow(answer.entries, devices, nowSecs(), CHANGE).map(async (entry) => {
          const known = await stateOf(entry);
          return known && rowOf(entry, known.facts, known.state);
        })
      );
      if (load !== latestLoad) return;
      const shown = rows.filter((row) => row !== null);
      list.replaceChildren(
        ...(shown.length > 0 ? shown : [textEl("p", "No change waits for signatures.", "muted")])
      );
      work.putBack();
    }
    await showChosen();
  }

  function showUnavailable(): void {
    latestLoad++;
    latestChoice++;
    loaded = null;
    devices = [];
    work.take();
    list.replaceChildren(textEl("p", UNKNOWN));
    deviceSelect.replaceChildren(option("", "Devices could not be loaded"));
    deviceSelect.disabled = true;
    showProblem(null);
  }

  async function submit(): Promise<void> {
    await taken.ready();
    const device = devices.find((d) => d.id === deviceSelect.value);
    const toSign = asked;
    if (!device || !toSign || signSteps.hidden) {
      page.setStatus("Choose a device, and what should change, first.", true, device ? undefined : "device");
      return;
    }
    const choice = latestChoice;
    const facts = await factsOf(device, toSign.next.keys);
    if (choice !== latestChoice || !facts) return;
    const checked = checkNewChange(signed.value, toSign, facts);
    const result = await sendChange(
      checked,
      `/api/v1/mod/devices/${encodeURIComponent(device.id)}/key-holders`,
      // The signed message is asked about, because that is what the others read.
      "problem" in checked
        ? ""
        : changeQuestion(true, deviceLabels(devices)(device.id), personName(device.user_id), checked.message, toSign.present, facts),
      "ask_holders",
      page
    );
    if (result === "private_key") taken.drop();
    // The list is still loading then, so only the form is emptied.
    if (result === "sent") resetForm();
  }

  /** What was signed is for the set before. */
  function changeSet(): void {
    taken.drop();
    void showSet();
  }

  deviceSelect.addEventListener("change", () => {
    taken.drop();
    void showChosen();
  });
  present.addEventListener("change", changeSet);
  added.addEventListener("input", changeSet);
  threshold.addEventListener("input", changeSet);
  reason.addEventListener("input", showCommand);
  return { form, show, showUnavailable, clear, submit };
}
