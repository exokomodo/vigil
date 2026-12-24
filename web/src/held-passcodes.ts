// Guides a moderator through creating, setting and recording a passcode that the user must not know.
// The passcode is only in memory and in one element of the page. Never put it in a request, a URL,
// storage, a log or an input: a password manager could offer a saved input value at sign-in.

import { reportFailure } from "./failure-messages.js";
import { createPasscode, type PasscodeKind } from "./passcode.js";
import { isoTime, localDay, timeTitle } from "./readable.js";

interface DeviceItem {
  id: string;
  user_id: string;
  name: string;
  platform: string;
  deadman_state: string;
}

interface UserItem {
  id: string;
  display_name: string;
}

interface HeldPasscode {
  id: string;
  device_id: string;
  kind: string;
  holder_id: string;
  holder_name: string;
  held_since: number;
  confirmed_at: number;
  handover_to: string | null;
  holder_may_act: boolean;
  may_manage: boolean;
  check_due: boolean;
}

interface Partner {
  moderator_id: string;
  display_name: string;
}

interface HeldPasscodesResponse {
  passcodes: HeldPasscode[];
  partners: Partner[];
}

export interface HeldPasscodesConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
}

interface Guide {
  kind: PasscodeKind;
  noun: string;
  strength: string;
  caveats: string[];
  steps: string[];
  replaceSteps: string[];
}

interface Flow {
  device: DeviceItem;
  guide: Guide;
  previous: HeldPasscode | undefined;
  entryTitle: string;
  step: number;
  passcode: string;
}

const ADMINISTRATOR_STRENGTH =
  "This password is long enough that nobody can guess it. It can still be read over your shoulder.";

const GUIDES: Record<string, Guide> = {
  ios: {
    kind: "screen_time_passcode",
    noun: "Screen Time passcode",
    strength:
      "A Screen Time passcode has only 4 digits, so there are 10,000 possible ones. That is weak on its own: it can be guessed with enough tries, or seen while you type it.",
    caveats: [
      "An Apple Account can reset it. When you set the passcode, the device offers to add an Apple Account for passcode recovery. Whoever can sign in to that account can reset the passcode, so it must never be the user's account.",
      "If you add no account and lose the passcode, Apple says that you cannot remove or reset it. Save it before you set it.",
      "For a child in a Family Sharing group, Apple lets the organizer or a parent set and reset this passcode from their own device. Use that instead.",
    ],
    steps: [
      "Take the iPhone or iPad. Sit where the user can see neither screen.",
      "Open Settings, then Screen Time. On version 27 or later, tap Passcode & Management.",
      "Tap Lock Screen Time Settings, and enter the 4 digits twice.",
      "When it asks for an Apple Account for passcode recovery, enter your own or skip it. Do not use the user's.",
      "Leave Settings and open it again. Check that changing Screen Time settings asks for the passcode and that yours works. Then close Settings and give the device back.",
    ],
    replaceSteps: [
      "Take the iPhone or iPad. Sit where the user can see neither screen.",
      "Open Settings, then Screen Time. On version 27 or later, tap Passcode & Management.",
      "Tap Change Screen Time Passcode. Follow the prompts for the current passcode and the new 4 digits.",
      "When it asks for an Apple Account for passcode recovery, enter your own or skip it. An account that was added before must not stay behind if someone else can use it.",
      "Leave Settings and open it again. Check that changing Screen Time settings asks for the passcode and that the new one works. Then close Settings and give the device back.",
    ],
  },
  macos: {
    kind: "administrator_password",
    noun: "administrator password",
    strength: ADMINISTRATOR_STRENGTH,
    caveats: [
      "It protects nothing while the user has an administrator account of their own.",
      "A Mac login password can be reset from macOS Recovery. If FileVault is on, that can ask for its recovery key. Hold that key yourself too, and do not let the user's Apple Account unlock the disk.",
      "Someone who erases the Mac removes your account along with everything else on it.",
    ],
    steps: [
      "Sign in to the Mac as an administrator. Sit where the user can see neither screen.",
      "Open the Apple menu, System Settings, then Users & Groups. Click Add User.",
      "Next to New User, choose Administrator. Name the account after yourself and enter the password twice. Leave the hint empty.",
      "Sign in to the new account once, to check that the password works.",
      "In Users & Groups, click the Info button next to the user's account and turn off “Allow this user to administer this computer”. Do the same for every other account except yours.",
      "Sign out of your account before you give the Mac back.",
    ],
    replaceSteps: [
      "Sign in to the administrator account with the current password. Sit where the user can see neither screen.",
      "Open the Apple menu, System Settings, then Users & Groups. Click the Info button next to the account, then Change.",
      "Enter the current password, then the new one twice. Leave the hint empty.",
      "Check in the same list that no other account is an administrator.",
      "Sign out, and sign in once to check that the new password works. Then sign out again.",
    ],
  },
  windows: {
    kind: "administrator_password",
    noun: "administrator password",
    strength: ADMINISTRATOR_STRENGTH,
    caveats: [
      "It protects nothing while the user has an administrator account of their own.",
      "The security questions of a local account can reset its password from the sign-in screen. Do not give answers that the user knows or can find out.",
      "If the drive is not encrypted, someone who has the computer can get at its files without a password. If BitLocker or device encryption is on, its recovery key may be in the Microsoft account that set the computer up. Find out who can sign in to that account.",
      "Someone who resets the computer removes your account along with the programs and settings on it.",
    ],
    steps: [
      "Sign in to Windows as an administrator. Sit where the user can see neither screen.",
      "Open Settings, Accounts, then Other users. Some versions call it Family & other users.",
      "Add an account. Choose “I don't have this person's sign-in information”, then “Add a user without a Microsoft account”.",
      "Name the account after yourself and enter the password. Answer the security questions with random text, and save the answers with the password.",
      "Select the new account, then Change account type, and choose Administrator.",
      "Sign in to the new account once, to check that the password works.",
      "From your account, change the user's account type to Standard User. Do the same for every other administrator account except yours. Then sign out.",
    ],
    replaceSteps: [
      "Sign in to the administrator account with the current password. Sit where the user can see neither screen.",
      "Open Settings, Accounts, then Sign-in options. Select Password, then Change.",
      "Enter the current password, then the new one. Leave no hint that helps the user.",
      "If a former holder knows the answers to its security questions, they can still reset the password. Then make a new administrator account for yourself instead, and remove this one.",
      "Under Other users, check that no other account is an administrator.",
      "Sign out, and sign in once to check that the new password works. Then sign out again.",
    ],
  },
  linux: {
    kind: "administrator_password",
    noun: "administrator password",
    strength: ADMINISTRATOR_STRENGTH,
    caveats: [
      "It protects nothing while the user's account has administrator rights.",
      "Someone at the keyboard may be able to go around it. On Ubuntu, recovery mode in the boot menu can open a root command line, and root can set any password.",
      "These steps are for Ubuntu with its standard desktop. Other systems name things differently.",
    ],
    steps: [
      "Sign in as an administrator. Sit where the user can see neither screen.",
      "Open Settings and find Users. Unlock the page with the password that is in use now.",
      "Add a user named after yourself, make it an administrator, and set the password.",
      "Sign in to the new account once, to check that the password works.",
      "From your account, remove administrator rights from the user's account and from every other account except yours. This takes effect the next time they sign in.",
      "Sign out of every account before you give the computer back.",
    ],
    replaceSteps: [
      "Sign in to the administrator account with the current password. Sit where the user can see neither screen.",
      "Open Settings and find Users. Select the account, then its password.",
      "Enter the current password, then the new one twice.",
      "Check in the same place that no other account is an administrator.",
      "Sign out, and sign in once to check that the new password works. Then sign out again.",
    ],
  },
};

const KIND_LABELS: Record<string, string> = {
  screen_time_passcode: "Screen Time passcode",
  administrator_password: "Administrator password",
};

const LAST_STEP = 4;
const NON_BREAKING_SPACE = "\u00a0";

export function setupHeldPasscodes({ request, setStatus }: HeldPasscodesConsole) {
  const list = find("held-list");
  const flowBox = find("held-flow");
  const form = find<HTMLFormElement>("held-form");
  const deviceSelect = find<HTMLSelectElement>("held-device");
  const startButton = find<HTMLButtonElement>("held-start-btn");

  let moderatorId = "";
  let devices: DeviceItem[] = [];
  let users: UserItem[] = [];
  let answers = new Map<string, HeldPasscodesResponse | null>();
  let latestLoad = 0;
  let flow: Flow | null = null;

  const passcodePath = (deviceId: string, kind: string): string =>
    `/api/v1/mod/devices/${encodeURIComponent(deviceId)}/held-passcodes/${encodeURIComponent(kind)}`;

  const userName = (userId: string): string =>
    users.find((user) => user.id === userId)?.display_name ?? userId;

  const heldFor = (device: DeviceItem): HeldPasscode | undefined =>
    answers.get(device.user_id)?.passcodes.find((held) => held.device_id === device.id);

  async function load(
    ownId: string,
    allUsers: UserItem[],
    allDevices: DeviceItem[]
  ): Promise<void> {
    const thisLoad = ++latestLoad;
    const userIds = [...new Set(allDevices.map((device) => device.user_id))];
    const loaded = await Promise.all(
      userIds.map(async (userId) => {
        const path = `/api/v1/mod/users/${encodeURIComponent(userId)}/held-passcodes`;
        const answer = await request<HeldPasscodesResponse>(path).catch((err) => {
          reportFailure("load_held_passcodes", err);
          return null;
        });
        return [userId, answer] as const;
      })
    );
    if (thisLoad !== latestLoad) return;
    moderatorId = ownId;
    users = allUsers;
    devices = allDevices;
    answers = new Map(loaded);
    renderList();
    renderDevices();
  }

  const reload = (): Promise<void> => load(moderatorId, users, devices);

  function showUnavailable(): void {
    latestLoad++;
    answers = new Map();
    devices = [];
    list.replaceChildren(textEl("p", "Could not load who holds passcodes.", "muted"));
    renderDevices();
  }

  function renderDevices(): void {
    const previous = deviceSelect.value;
    const eligible = devices.filter(
      (device) =>
        GUIDES[device.platform] !== undefined &&
        device.deadman_state !== "unenrolled" &&
        (answers.get(device.user_id)?.partners.length ?? 0) > 0
    );
    deviceSelect.replaceChildren(
      new Option(eligible.length > 0 ? "Choose a device…" : "No device to set a passcode on", ""),
      ...eligible.map((device) => new Option(`${device.name}, ${userName(device.user_id)}`, device.id))
    );
    if (eligible.some((device) => device.id === previous)) {
      deviceSelect.value = previous;
    }
    startButton.disabled = eligible.length === 0;
  }

  function renderList(): void {
    const rows = [...answers].flatMap(([userId, answer]) => {
      if (answer === null) {
        return [textEl("p", `Could not load who holds passcodes for ${userName(userId)}.`)];
      }
      return answer.passcodes.map((held) => renderHeld(userId, held, answer.partners));
    });
    if (rows.length === 0) {
      rows.push(textEl("p", "No passcode is recorded as held.", "muted"));
    }
    list.replaceChildren(...rows);
  }

  function renderHeld(userId: string, held: HeldPasscode, partners: Partner[]): HTMLElement {
    const device = devices.find((item) => item.id === held.device_id);
    const isHolder = held.holder_id === moderatorId;
    const deviceName = device?.name ?? held.device_id;
    const partnerName = (id: string): string =>
      partners.find((partner) => partner.moderator_id === id)?.display_name ?? id;

    const summary = textEl(
      "div",
      `${userName(userId)}'s device. Held by ${isHolder ? "you" : held.holder_name} since `,
      "muted"
    );
    summary.append(dayEl(held.held_since), ". Last confirmed ", dayEl(held.confirmed_at), ".");
    const about = document.createElement("div");
    about.append(
      textEl("strong", `${KIND_LABELS[held.kind] ?? held.kind} on ${deviceName}`),
      summary
    );
    const notes: string[] = [];
    if (device?.deadman_state === "unenrolled") {
      notes.push("This device was released. Remove the passcode from it, then remove this record.");
    }
    if (!held.holder_may_act) {
      notes.push(
        `${held.holder_name} can no longer act for ${userName(userId)}. A primary moderator should hand this over.`
      );
    }
    if (held.handover_to === moderatorId) {
      notes.push(
        `You are to take over. Get the current passcode from ${held.holder_name}, then set a new one below.`
      );
    } else if (held.handover_to !== null) {
      notes.push(`Waiting for ${partnerName(held.handover_to)} to set a new passcode.`);
    }
    if (held.check_due) {
      notes.push(
        isHolder
          ? "It is six months since you confirmed this. Look it up in your password manager, try it on the device, then confirm."
          : "It is six months since the holder confirmed this. Ask them to check it."
      );
    }
    about.append(...notes.map((note) => textEl("p", note)));

    const actions = document.createElement("div");
    actions.className = "actions";
    if (held.check_due) {
      actions.append(textEl("span", "CHECK DUE", "badge badge-warn"));
    }
    const path = passcodePath(held.device_id, held.kind);
    if (isHolder && partners.length > 0) {
      const confirmBtn = button("I Still Have It", () =>
        change(`${path}/confirm`, { method: "POST" }, "Confirmed that you still hold the passcode")
      );
      confirmBtn.setAttribute("aria-label", `I still have the passcode for ${deviceName}`);
      actions.append(confirmBtn);
    }
    const others = partners.filter((partner) => partner.moderator_id !== held.holder_id);
    if (held.may_manage && others.length > 0) {
      actions.append(...handoverControls(held, deviceName, path, others));
    }
    if (held.may_manage) {
      const removeBtn = button("Remove Record", async () => {
        const question = `Remove this record? It does not change the passcode on ${deviceName}. Reminders stop.`;
        if (window.confirm(question)) {
          await change(path, { method: "DELETE" }, "Removed the record");
        }
      });
      removeBtn.setAttribute("aria-label", `Remove passcode record for ${deviceName}`);
      actions.append(removeBtn);
    }

    const row = document.createElement("div");
    row.className = "card-row held-row";
    row.append(about, actions);
    return row;
  }

  function handoverControls(
    held: HeldPasscode,
    deviceName: string,
    path: string,
    others: Partner[]
  ): HTMLElement[] {
    const send = (id: string, done: string): Promise<void> =>
      change(
        `${path}/handover`,
        { method: "PUT", body: JSON.stringify({ to_moderator_id: id }) },
        done
      );
    if (held.handover_to !== null) {
      const cancelBtn = button("Cancel Handover", () =>
        send(held.holder_id, "Cancelled the handover")
      );
      cancelBtn.setAttribute("aria-label", `Cancel handover for ${deviceName}`);
      return [cancelBtn];
    }
    const select = document.createElement("select");
    select.setAttribute("aria-label", `Hand over passcode for ${deviceName} to`);
    select.append(
      new Option("Hand over to…", ""),
      ...others.map((partner) => new Option(partner.display_name, partner.moderator_id))
    );
    const handOver = button("Hand Over", async () => {
      const name = select.selectedOptions[0]?.text;
      if (!select.value || !name) {
        setStatus("Choose who takes over first", true);
        return;
      }
      await send(
        select.value,
        `${name} can now take over. Give them the current passcode in person. The record stays as it is until they set a new one`
      );
    });
    handOver.setAttribute("aria-label", `Hand over passcode for ${deviceName}`);
    return [select, handOver];
  }

  async function change(path: string, init: RequestInit, done: string): Promise<void> {
    try {
      await request<unknown>(path, init);
      setStatus(done);
    } catch (err) {
      setStatus(reportFailure("change_held_passcode", err), true);
    }
    await reload();
  }

  function start(): void {
    const device = devices.find((item) => item.id === deviceSelect.value);
    const guide = device && GUIDES[device.platform];
    if (!device || !guide) {
      setStatus("Choose a device first", true);
      return;
    }
    const previous = heldFor(device);
    if (previous && previous.holder_id !== moderatorId && previous.handover_to !== moderatorId) {
      setStatus(
        `${previous.holder_name} holds this passcode. They, or a primary moderator, have to hand it over to you first`,
        true
      );
      return;
    }
    flow = {
      device,
      guide,
      previous,
      entryTitle: `Vigil: ${guide.noun} for ${device.name} (${userName(device.user_id)})`,
      step: 1,
      passcode: "",
    };
    form.hidden = true;
    renderFlow();
  }

  function endFlow(restoreFocus = false): void {
    flow = null;
    flowBox.replaceChildren();
    flowBox.hidden = true;
    form.hidden = false;
    if (restoreFocus) {
      (startButton.disabled ? deviceSelect : startButton).focus();
    }
  }

  function goTo(step: number): void {
    if (flow === null) return;
    flow.step = step;
    renderFlow();
  }

  function renderFlow(): void {
    if (flow === null) return;
    const content = [beforeStep, saveStep, setStep, recordStep][flow.step - 1]?.(flow) ?? [];
    const heading = textEl("h3", `Step ${flow.step} of ${LAST_STEP}: ${stepTitle(flow.step)}`);
    heading.tabIndex = -1;
    flowBox.replaceChildren(heading, ...content);
    flowBox.hidden = false;
    heading.focus();
  }

  function stepTitle(step: number): string {
    return ["Before you start", "Save it", "Set it on the device", "Record it"][step - 1] ?? "";
  }

  function navigation(next: HTMLElement, back: number | null): HTMLElement {
    const actions = document.createElement("div");
    actions.className = "actions";
    actions.append(next);
    if (back !== null) {
      actions.append(button("Back", () => goTo(back)));
    }
    actions.append(
      button("Cancel", () => {
        const wasCreated = flow !== null && flow.passcode !== "";
        endFlow(true);
        setStatus(
          wasCreated
            ? "Cancelled. The new passcode was discarded here and nothing was recorded. If you already set it on the device, keep your saved copy"
            : "Cancelled. Nothing was recorded"
        );
      })
    );
    return actions;
  }

  function beforeStep(current: Flow): HTMLElement[] {
    const { guide, device, previous } = current;
    const points = [
      `Use your own phone or computer for this page, not ${device.name}. Nobody but you should see it.`,
      `Have ${device.name} and your password manager at hand. ${userName(device.user_id)} should know and agree that you are doing this.`,
    ];
    if (previous) {
      points.push(
        `You need the current ${guide.noun}${previous.holder_id === moderatorId ? "" : ` from ${previous.holder_name}`}. Do not delete it until the new one works.`
      );
    }
    return [
      bulletList(points),
      textEl("h4", "What this cannot do"),
      bulletList([guide.strength, ...guide.caveats]),
      navigation(
        button(
          `Create ${guide.noun}`,
          () => {
            current.passcode = createPasscode(guide.kind);
            goTo(2);
          },
          true
        ),
        null
      ),
    ];
  }

  function saveStep(current: Flow): HTMLElement[] {
    const { guide, entryTitle } = current;
    const titleBox = document.createElement("div");
    titleBox.className = "held-secret";
    titleBox.append(
      textEl("code", entryTitle),
      button("Copy Title", () => copy(entryTitle, "Copied the title"))
    );
    return [
      textEl("p", "Add a new entry to your password manager by hand, with this title:"),
      titleBox,
      textEl("p", `Save this ${guide.noun} in it:`),
      passcodeBox(current),
      textEl(
        "p",
        "Leave the website of the entry empty. If it names this console, your password manager may offer the passcode when you sign in here. Do not share the entry with the user, or save it where they can sign in.",
        "muted"
      ),
      textEl(
        "p",
        "It was created in this browser. It is not sent to Vigil, and it is gone when you leave or reload this page.",
        "muted"
      ),
      navigation(
        button("I Have Saved It", () => goTo(3), true),
        null
      ),
    ];
  }

  function setStep(current: Flow): HTMLElement[] {
    const { guide, previous } = current;
    const steps = document.createElement("ol");
    steps.append(
      ...(previous ? guide.replaceSteps : guide.steps).map((step) => textEl("li", step))
    );
    return [
      passcodeBox(current),
      steps,
      navigation(
        button("It Works on the Device", () => goTo(4), true),
        2
      ),
    ];
  }

  function recordStep(current: Flow): HTMLElement[] {
    const { device, guide, previous } = current;
    const points = [
      `Vigil will record that you hold the ${guide.noun} for ${device.name}, from now on. It does not record the passcode.`,
      "Vigil has not checked that it is set. It takes your word for it.",
      `After six months without a confirmation, Vigil sends a reminder to the alert channels of everyone assigned to ${userName(device.user_id)}.`,
    ];
    if (previous) {
      points.push("The old passcode no longer works, so its entry can be deleted.");
    }
    const save = button(
      "Record That I Hold It",
      async () => {
        try {
          await request<unknown>(passcodePath(device.id, guide.kind), { method: "POST" });
        } catch (err) {
          setStatus(reportFailure("record_held_passcode", err), true);
          return;
        }
        if (flow === current) {
          endFlow(true);
        }
        setStatus(`Recorded that you hold the ${guide.noun} for ${device.name}`);
        await reload();
      },
      true
    );
    return [bulletList(points), navigation(save, 3)];
  }

  function passcodeBox(current: Flow): HTMLElement {
    const box = document.createElement("div");
    box.className = "held-secret";
    const code = textEl("code", "");
    code.id = "held-passcode";
    let shown = true;
    const toggle = button("Hide", () => {
      shown = !shown;
      render();
    });
    toggle.setAttribute("aria-controls", "held-passcode");
    const render = (): void => {
      code.textContent = shown ? current.passcode : "Hidden";
      toggle.textContent = shown ? "Hide" : "Show";
      toggle.setAttribute("aria-expanded", String(shown));
      toggle.setAttribute(
        "aria-label",
        `${shown ? "Hide" : "Show"} ${current.guide.noun}`
      );
    };
    render();
    box.append(code, toggle);
    if (current.guide.kind === "administrator_password") {
      box.append(
        button("Copy", () =>
          copy(current.passcode, "Copied. Clear the clipboard after you have saved it")
        )
      );
    }
    return box;
  }

  async function copy(text: string, done: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      setStatus(done);
    } catch {
      setStatus("This browser did not allow copying. Select the text instead", true);
    }
  }

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    start();
  });
  window.addEventListener("pagehide", () => endFlow(false));

  return { load, showUnavailable };
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required element #${id}`);
  }
  return el as T;
}

export function textEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text: string,
  className = ""
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return el;
}

function bulletList(items: string[]): HTMLElement {
  const el = document.createElement("ul");
  el.append(...items.map((item) => textEl("li", item)));
  return el;
}

export function button(
  label: string,
  action: () => void | Promise<void>,
  isPrimary = false
): HTMLButtonElement {
  const el = textEl("button", label, isPrimary ? "btn btn-primary" : "btn");
  el.type = "button";
  el.addEventListener("click", () => {
    if (el.getAttribute("aria-busy") === "true") return;
    el.setAttribute("aria-busy", "true");
    void Promise.resolve(action()).finally(() => el.removeAttribute("aria-busy"));
  });
  return el;
}

function dayEl(ts: number): HTMLTimeElement {
  const el = textEl("time", localDay(ts).replaceAll(" ", NON_BREAKING_SPACE));
  el.dateTime = isoTime(ts);
  el.title = timeTitle(ts);
  return el;
}
