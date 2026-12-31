// The card with which moderators ask for the release of a device, and sign a release that another one asked for.
// They sign on a page that cannot send their key, or with vigilctl. Nothing here takes a private key, and nothing is sent
// before they confirm it.

import type { AnswerConsole } from "./answer-request.js";
import { commandBox, KEY_STAYS, type RefusedWords, takeFile } from "./approve-panel.js";
import { textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { type SentNotices, sendCosigned, signPanel } from "./cosign-panel.js";
import { keepWork } from "./kept-work.js";
import type { KeyHolders, KeyProof } from "./key-checks.js";
import { canModeratorAct, type DeviceState, deviceLabels, isSetupClosed, localTime } from "./readable.js";
import type { ReleaseKeys } from "./release-keys.js";
import {
  askProblem,
  checkCosigned,
  askerOf,
  checkNewRelease,
  type CollectedRequest,
  COSIGN_COMMAND,
  holderNames,
  type ReleasableDevice,
  type ReleaseCheck,
  type ReleaseFacts,
  type ReleaseProblem,
  type ReleaseState,
  releasesToShow,
  releaseState,
  SAVED_NAME,
  signableUntil,
  signatureCount,
  signedBy,
  signReleaseCommand,
} from "./release-text.js";
import { readRelease, releasePage } from "./sign-release.js";

type Device = ReleasableDevice & DeviceState;

interface Person {
  id: string;
  display_name: string;
  role: string;
}

/** What the server said about every request. `entries` is `undefined` if that could not be loaded. */
export interface LoadedRequests {
  entries: CollectedRequest[] | undefined;
  factsOf: (deviceId: string, userId: string) => Promise<ReleaseFacts>;
}

const PROBLEMS: Record<ReleaseProblem, string> = {
  empty: "Choose the file with the signed release first, or paste the signed text.",
  private_key:
    "That looks like a private key, not a signed release. It was not sent, and it was removed from this page. Your key does not belong here.",
  not_a_release:
    "That is not a signed release, so nothing was sent. Choose the file that you saved after signing, or copy the whole signed text again, from { to }.",
  other_device:
    "That release is for another device, so nothing was sent. Sign one for the device that is chosen here.",
  other_release:
    "That is not the release that waits here, so nothing was sent. Save the message again and sign that one.",
  holders_changed:
    "That release names other key holders than the device has now, so the device would not accept it. Nothing was sent. Sign a new one from here.",
  too_few_signatures:
    "That release asks for fewer signatures than the device does, so the device would not accept it. Nothing was sent. Sign a new one from here.",
  not_signed_by_you:
    "Your signature is not in it, so nothing was sent. Take what you got after signing, not the file that you saved before, and sign with the key that belongs to your account here.",
  expired: "That release has already expired, so nothing was sent. A new one has to be signed.",
};
const REFUSED: RefusedWords = { unreadable: PROBLEMS.not_a_release, private_key: PROBLEMS.private_key };

const FINAL =
  "This is final. The device then stops filtering and reporting, and nobody can take it back.";
const FINAL_MANAGED =
  "Only a management profile protects this device, so it checks no signature itself. With enough of them, an ally can have the profile removed, which ends the protection. Nobody can take a signature back.";
const SENT: SentNotices = {
  complete: "Signed. That was the last signature needed. The device still counts as protected until it confirms the release",
  asked: "Asked for the release. Nothing changes on the device until enough key holders have signed",
  signed: "Signed. Nothing changes on the device until enough key holders have signed",
};
const UNKNOWN = "It is not known whether a release waits for signatures, because it could not be loaded.";

export function askQuestion(device: string, person: string, reason: string, threshold: number, isManaged = false): string {
  return `Ask to release ${device} of ${person}?\n\nReason: ${reason}\n\nIt needs ${threshold} signatures, and yours is one of them. ${isManaged ? FINAL_MANAGED : FINAL}`;
}

export function signQuestion(device: string, person: string, reason: string, isLast: boolean, isManaged = false): string {
  const effect = isLast
    ? `Yours is the last signature.${isManaged ? "" : " The device is released at its next contact."}`
    : "More key holders have to sign after you.";
  return `Sign the release of ${device} of ${person}?\n\nReason: ${reason}\n\n${effect} ${isManaged ? FINAL_MANAGED : FINAL}`;
}

/** Sends a checked release after the moderator confirmed it. Returns whether it was accepted. */
export function sendRelease(
  checked: ReleaseCheck,
  path: string,
  question: string,
  action: "ask_release" | "sign_release",
  page: AnswerConsole
): Promise<ReleaseProblem | "cancelled" | "failed" | "sent"> {
  if ("problem" in checked) {
    page.setStatus(PROBLEMS[checked.problem], true, "signed_release");
    return Promise.resolve(checked.problem);
  }
  return sendCosigned(checked.envelope, path, question, action, SENT, page);
}

const NO_PAGE = "The page for signing cannot be opened for this release. Sign with vigilctl, as below.";
const SIGN_WORDS = {
  noPage: NO_PAGE,
  saveAs: SAVED_NAME,
  command: COSIGN_COMMAND,
  noun: "release" as const,
  refused: REFUSED,
};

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

export function setupReleaseDevice(page: AnswerConsole) {
  const form = find<HTMLFormElement>("release-form");
  const list = find<HTMLDivElement>("release-list");
  const deviceSelect = find<HTMLSelectElement>("release-device");
  const problem = find<HTMLParagraphElement>("release-problem");
  const steps = find<HTMLDivElement>("release-steps");
  const reason = find<HTMLInputElement>("release-reason");
  const command = find<HTMLDivElement>("release-command");
  const signed = find<HTMLTextAreaElement>("release-signed");
  const signLink = find<HTMLAnchorElement>("release-sign-link");
  const signNote = find<HTMLParagraphElement>("release-sign-note");
  const taken = takeFile(find<HTMLInputElement>("release-file"), signed, REFUSED, page);

  const work = keepWork(list);
  let moderatorId: string | null = null;
  let people: Person[] = [];
  let devices: Device[] = [];
  let releaseKeys: ReleaseKeys[] = [];
  let ownKeyId: string | undefined;
  // `undefined` until it is known. The person's record shows who looked, so only what is needed is loaded.
  let entries: CollectedRequest[] | undefined;
  let holders = new Map<string, Promise<KeyHolders | undefined>>();
  let latestLoad = 0;
  let latestChoice = 0;

  function loadHolders(userId: string): Promise<KeyHolders | undefined> {
    let known = holders.get(userId);
    if (!known) {
      known = page
        .request<KeyHolders>(`/api/v1/mod/users/${encodeURIComponent(userId)}/key-checks`)
        // Each place that needs them then says that this is unknown.
        .catch(() => undefined);
      holders.set(userId, known);
    }
    return known;
  }

  async function factsOf(deviceId: string, userId: string): Promise<ReleaseFacts> {
    const known = await loadHolders(userId);
    return {
      now: nowSecs(),
      moderatorId: moderatorId ?? "",
      role: people.find((p) => p.id === userId)?.role,
      ownKeyId,
      keys: releaseKeys.find((k) => k.device_id === deviceId),
      known,
    };
  }

  const personName = (userId: string): string => people.find((p) => p.id === userId)?.display_name ?? userId;

  function rowOf(entry: CollectedRequest, facts: ReleaseFacts, state: ReleaseState): HTMLElement {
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
          `${signatureCount(entry) ?? "It is not shown here how many signatures count."} Signed by: ${signedBy(entry, facts)}. ${until < facts.now ? "It ended" : "It can be signed until"} ${localTime(until)}.`,
          "muted"
        )
      );
    }
    const row = textEl("div", "", "card-row");
    row.append(text);
    const { toSign, isLast } = state;
    if (toSign) {
      const { keys, ownKeyId: keyId } = facts;
      const releaseId = readRelease(toSign)?.releaseId;
      const address =
        keys && keyId !== undefined && releaseId !== undefined
          ? releasePage({
              deviceId: request.device_id,
              userId: request.user_id,
              holdersVersion: keys.version,
              threshold: keys.threshold,
              keyId,
              releaseId,
            })
          : null;
      row.append(
        signPanel(
          {
            requestId: request.id,
            envelope: toSign,
            address,
            compare: [
              "Compare what you are shown there with this page. If the device is not ",
              textEl("code", request.device_id),
              ", the person is not ",
              textEl("code", request.user_id),
              " or the reason is another one, do not sign it, and tell your allies.",
            ],
            ...SIGN_WORDS,
            region: `Sign the release of ${label}`,
          },
          (pasted) =>
            sendRelease(
              checkCosigned(pasted, toSign, { ...facts, now: nowSecs() }),
              `/api/v1/mod/quorum/${encodeURIComponent(request.id)}/approve`,
              signQuestion(label, person, request.reason, isLast, keys?.version === 0),
              "sign_release",
              page
            ),
          page
        )
      );
    }
    return row;
  }

  function showCommand(): void {
    const keys = releaseKeys.find((k) => k.device_id === deviceSelect.value);
    const line = keys ? signReleaseCommand(deviceSelect.value, keys, reason.value) : null;
    command.replaceChildren(
      ...(line === null
        ? [textEl("p", "Write the reason to see the command that signs it.", "muted")]
        : [textEl("p", KEY_STAYS), commandBox(line, page), textEl("p", "Paste everything it prints below. It is a signed release, not your key.")])
    );
  }

  /** The link to the page that signs a new release of this device. */
  function showLink(device: Device, { keys, ownKeyId: keyId }: ReleaseFacts): void {
    const address =
      keys && keyId !== undefined
        ? releasePage({
            deviceId: device.id,
            userId: device.user_id,
            holdersVersion: keys.version,
            threshold: keys.threshold,
            keyId,
            releaseId: null,
          })
        : null;
    signLink.hidden = address === null;
    if (address === null) signLink.removeAttribute("href");
    else signLink.href = address;
    signNote.textContent =
      address === null
        ? NO_PAGE
        : `It opens in a new tab and asks for the reason and your signing key. It cannot send your key anywhere. It calls this device ${device.id} and the person ${device.user_id}. Save or copy what you signed there, and then come back to this tab.`;
  }

  function showProblem(text: string | null): void {
    problem.textContent = text ?? "";
    problem.hidden = text === null;
    steps.hidden = true;
  }

  async function showChosen(): Promise<void> {
    const choice = ++latestChoice;
    const device = devices.find((d) => d.id === deviceSelect.value);
    if (!device) {
      showProblem(null);
      return;
    }
    showProblem("Loading who can release this device…");
    const facts = await factsOf(device.id, device.user_id);
    if (choice !== latestChoice) return;
    let reasonNot = askProblem(device.id, facts);
    if (reasonNot === null && entries === undefined) reasonNot = UNKNOWN;
    if (
      reasonNot === null &&
      entries?.some((e) => e.request.device_id === device.id && e.request.action === "unenroll" && releaseState(e, facts).isOpen)
    ) {
      reasonNot = "A release of this device is under way already. It is under Releases.";
    }
    showProblem(reasonNot);
    if (reasonNot !== null) return;
    const others = holderNames(device.id, facts).filter((name) => name !== "you");
    problem.textContent = `This device needs ${facts.keys?.threshold} signatures. Besides you, these can sign: ${others.join(", ")}.`;
    problem.hidden = false;
    steps.hidden = false;
    showLink(device, facts);
    showCommand();
  }

  function resetForm(): void {
    latestChoice++;
    form.reset();
    taken.drop();
    command.replaceChildren();
    showProblem(null);
  }

  function clear(): void {
    latestLoad++;
    work.clear();
    resetForm();
  }

  /**
   * Shows the card, and returns what it loaded for the card about the key holders, or null if something newer is loading.
   * Another moderator does not see what the last one wrote.
   */
  async function show(
    signedInId: string,
    knownPeople: Person[],
    knownDevices: Device[],
    knownKeys: ReleaseKeys[]
  ): Promise<LoadedRequests | null> {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    const load = ++latestLoad;
    latestChoice++;
    moderatorId = signedInId;
    people = knownPeople;
    devices = knownDevices;
    releaseKeys = knownKeys;
    entries = undefined;
    ownKeyId = undefined;
    holders = new Map();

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
    list.replaceChildren(textEl("p", "Loading releases…", "muted"));

    const [quorum, proof] = await Promise.allSettled([
      page.request<CollectedRequest[]>("/api/v1/mod/quorum"),
      page.request<KeyProof>("/api/v1/mod/key-checks"),
    ]);
    if (load !== latestLoad) return null;
    if (proof.status === "fulfilled") ownKeyId = proof.value.key_id;
    deviceSelect.disabled = choices.length === 0;
    if (quorum.status === "rejected") {
      list.replaceChildren(textEl("p", reportFailure("load_releases", quorum.reason)));
      await showChosen();
      return { entries, factsOf };
    }
    entries = quorum.value;
    const rows = await Promise.all(
      releasesToShow(entries, devices, nowSecs()).map(async (entry) => {
        const facts = await factsOf(entry.request.device_id, entry.request.user_id);
        return rowOf(entry, facts, releaseState(entry, facts));
      })
    );
    if (load !== latestLoad) return null;
    list.replaceChildren(...(rows.length > 0 ? rows : [textEl("p", "No release waits for signatures.", "muted")]));
    work.putBack();
    await showChosen();
    return { entries, factsOf };
  }

  function showUnavailable(): void {
    latestLoad++;
    latestChoice++;
    entries = undefined;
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
    if (!device || steps.hidden) {
      page.setStatus("Choose a device that you can release first.", true, "device");
      return;
    }
    const choice = latestChoice;
    const facts = await factsOf(device.id, device.user_id);
    if (choice !== latestChoice) return;
    const checked = checkNewRelease(signed.value, device.id, facts);
    // The signed reason is asked about, because that is the one that the others read.
    const result = await sendRelease(
      checked,
      `/api/v1/mod/devices/${encodeURIComponent(device.id)}/unenroll-quorum`,
      "problem" in checked
        ? ""
        : askQuestion(deviceLabels(devices)(device.id), personName(device.user_id), checked.message.reason, checked.message.threshold, checked.message.holdersVersion === 0),
      "ask_release",
      page
    );
    if (result === "private_key") taken.drop();
    // The list is still loading then, so only the form is emptied.
    if (result === "sent") resetForm();
  }

  deviceSelect.addEventListener("change", () => {
    taken.drop();
    void showChosen();
  });
  reason.addEventListener("input", showCommand);
  return { form, show, showUnavailable, clear, submit };
}
