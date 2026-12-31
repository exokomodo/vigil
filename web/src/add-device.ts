// Adds a person to protect, and writes the settings with which a computer of theirs joins Vigil.

import {
  LONGEST_NAME,
  NOT_A_DEVICE_NAME,
  type NamedDevice,
  readDeviceName,
  suggestDeviceName,
} from "./device-names.js";
import { reportFailure } from "./failure-messages.js";
import { type KnownUser } from "./publish-rules.js";
import { canModeratorAct, escapeHtml, timeHtml } from "./readable.js";
import { oneLostKeyLocks } from "./sign-holders.js";

export interface AddConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
  // Loads the dashboard and shows the notice once it is loaded, so the result stays visible.
  reload: (notice: string) => Promise<void>;
}

interface EnrollmentToken {
  enrollment_token: string;
  moderator_pk_b64: string;
  expires_at: number;
}

/** What goes into the settings file of a device. The token in it is a secret. */
export interface DeviceSettings {
  text: string;
  expiresAt: number;
  /** Everybody who can help to release the device, with the moderator who adds it. */
  holders: number;
}

// The settings name no threshold, so the device uses this one: MIN_RELEASE_THRESHOLD in vigil-core.
const RELEASE_THRESHOLD = 2;

const NO_NAME = "Enter a name of at most 100 characters.";
const NO_PERSON = "Choose who the device belongs to first.";
const NOT_A_KEY =
  "Your public key has 43 letters, digits, hyphens or underscores. Copy it from where you keep it.";
const NOT_OTHER_KEYS =
  "Each key of another person has 43 letters, digits, hyphens or underscores. Put every key on a line of its own.";
const SAME_KEY = "One of the other keys is your own, or is there twice. Each has to belong to a different person.";
const OTHER_KEY =
  "That is not the public key that this server has for your account, so no settings are shown. Check that you copied the public key and not the private one. If you did, do not set up a device, and ask the person who runs the server.";

const NOT_ENCRYPTED =
  "You opened this page without https, so the computer would send its reports unencrypted. Open the console at its https address, then try again.";
const BAD_TOKEN = "The server's answer was not a token for a device, so no settings are shown. Tell the person who runs the server.";

/** Whether a device may be given this address. Plain http is only for trying Vigil out on one computer. */
export function usableOrigin(origin: string): boolean {
  const { protocol, hostname } = new URL(origin);
  return protocol === "https:" || ["127.0.0.1", "localhost", "[::1]"].includes(hostname);
}

/** A value for the settings file. systemd and a shell both read what is between the quotes as it was typed. */
function quoted(value: string): string {
  return `"${value.replace(/["\\$`]/g, "\\$&")}"`;
}

/** The keys in `text`, one for each line or separated by commas. */
export function readKeys(text: string): string[] | null {
  const keys = text.split(/[\s,]+/).filter((key) => key !== "");
  return keys.every((key) => /^[A-Za-z0-9_-]{43}$/.test(key)) ? keys : null;
}

export async function addPerson(name: string, page: AddConsole): Promise<boolean> {
  const displayName = name.trim();
  if (displayName === "" || [...displayName].length > LONGEST_NAME) {
    page.setStatus(NO_NAME, true, "person_name");
    return false;
  }
  try {
    await page.request("/api/v1/mod/users", {
      method: "POST",
      body: JSON.stringify({ display_name: displayName }),
    });
  } catch (err) {
    page.setStatus(reportFailure("add_person", err), true);
    return false;
  }
  await page.reload(`Added ${displayName}. You are responsible for them now. Next, publish rules and add a device`);
  return true;
}

/**
 * Gets a token for a new device, and writes its settings with the key that the moderator entered. The key
 * that the server names is only compared with it: a device has to learn the key from the moderator.
 */
export async function prepareDevice(
  userId: string,
  nameText: string,
  ownKeyText: string,
  otherKeysText: string,
  origin: string,
  page: AddConsole
): Promise<DeviceSettings | null> {
  const name = readDeviceName(nameText);
  const [ownKey, ...more] = readKeys(ownKeyText) ?? [];
  const others = readKeys(otherKeysText);
  let problem: [message: string, field?: string] | null = null;
  if (!usableOrigin(origin)) problem = [NOT_ENCRYPTED];
  else if (!userId) problem = [NO_PERSON, "person"];
  else if (name === null) problem = [NOT_A_DEVICE_NAME, "device_name"];
  else if (ownKey === undefined || more.length > 0) problem = [NOT_A_KEY, "public_key"];
  else if (others === null) problem = [NOT_OTHER_KEYS, "other_public_keys"];
  else if (new Set([ownKey, ...others]).size !== others.length + 1) problem = [SAME_KEY, "other_public_keys"];
  if (problem !== null || name === null || ownKey === undefined || others === null) {
    const [message, field] = problem ?? [NOT_A_KEY, "public_key"];
    page.setStatus(message, true, field);
    return null;
  }
  let token: EnrollmentToken;
  try {
    token = await page.request<EnrollmentToken>("/api/v1/mod/enrollment-tokens", {
      method: "POST",
      body: JSON.stringify({ user_id: userId }),
    });
  } catch (err) {
    page.setStatus(reportFailure("add_device", err), true);
    return null;
  }
  if (token.moderator_pk_b64 !== ownKey) {
    page.setStatus(OTHER_KEY, true, "public_key");
    return null;
  }
  // Anything else could add lines to the file, for example with another key.
  if (!/^enr_[A-Za-z0-9_-]+$/.test(token.enrollment_token)) {
    page.setStatus(BAD_TOKEN, true);
    return null;
  }
  page.setStatus("The settings for the device are ready. They work once, and only for a short time");
  return {
    text: [
      `VIGIL_SERVER_URL=${origin}`,
      `VIGIL_MODERATOR_PK=${ownKey}`,
      `VIGIL_RELEASE_HOLDERS=${others.join(",")}`,
      `VIGIL_DEVICE_NAME=${quoted(name)}`,
      `VIGIL_ENROLLMENT_TOKEN=${token.enrollment_token}`,
    ].join("\n"),
    expiresAt: token.expires_at,
    holders: others.length + 1,
  };
}

const LINUX_GUIDE = "https://github.com/exokomodo/vigil/blob/main/docs/linux-hardening.md";

/** The file that `vigil-daemon set-up` reads. It has the token in it, so it is made here and not kept by the server. */
const SETTINGS_FILE = "setup.vigil";

/** A link that saves the settings as a file, without asking the server for anything. */
function saveLinkHtml(text: string): string {
  const address = `data:application/octet-stream,${encodeURIComponent(`${text}\n`)}`;
  return `<a href="${escapeHtml(address)}" download="${SETTINGS_FILE}">${SETTINGS_FILE}</a>`;
}

function holdersWarning(holders: number): string {
  if (holders < RELEASE_THRESHOLD) {
    return `<p><strong>Nobody else can help to release this device.</strong> It takes two people, so with only your key it cannot be released until another one is added.</p>`;
  }
  if (!oneLostKeyLocks(holders, RELEASE_THRESHOLD)) return "";
  return `<p><strong>Only two people can release this device, and it takes both.</strong> If one of them loses their key, nobody can ever release it. To prevent that, add a third person's key above and make the settings again, before the device joins.</p>`;
}

export function settingsHtml(settings: DeviceSettings): string {
  return `
      <h4>Now set up the computer</h4>
      <ol>
        <li>On the computer, install Vigil as <a href="${LINUX_GUIDE}#2-install-the-daemon" target="_blank" rel="noopener">the Linux guide</a> says.</li>
        <li>Save the settings as ${saveLinkHtml(settings.text)}. If you are at another computer, bring the file over on a USB stick.</li>
        <li>On that computer, open the file. A window asks for the password of an administrator. If no such window opens, go to the folder with the file in a terminal, and run <code>sudo vigil-daemon set-up ${SETTINGS_FILE}</code>. Leave out <code>sudo</code> if you signed in as <code>root</code>.</li>
        <li><strong>Compare every key that it shows</strong> with the copies that you and the others saved yourselves, and type yes only if they are the same. The computer will trust these keys, and this page comes from the server.</li>
        <li>Do what it says at the end. It empties the file that it read, so delete every other copy.</li>
        <li>Press Refresh Dashboard. The computer is under Enrolled Devices once it has joined.</li>
      </ol>
      <details class="details-box">
        <summary>If the command is not there, or you want to do it by hand</summary>
        <p>Follow <a href="${LINUX_GUIDE}#by-hand" target="_blank" rel="noopener">the Linux guide</a>, with these settings in <code>/etc/vigil/daemon.env</code>. Compare every key first, and take the line with the token out once the computer has joined.</p>
        <pre class="key-text">${escapeHtml(settings.text)}</pre>
      </details>
      ${holdersWarning(settings.holders)}
      <p>The token works for one device, until ${timeHtml(settings.expiresAt)}. Until then, whoever has it can add a device to this person's record, so do not send it through a chat. Signing out does not cancel it.</p>
      <button type="button" class="btn" data-settings-done>Done, Hide the Settings</button>`;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupAddDevice(page: AddConsole) {
  const personForm = find<HTMLFormElement>("person-form");
  const personName = find<HTMLInputElement>("person-name");
  const personButton = find<HTMLButtonElement>("person-submit-btn");
  const deviceForm = find<HTMLFormElement>("device-form");
  const person = find<HTMLSelectElement>("device-person");
  const deviceName = find<HTMLInputElement>("device-name");
  const ownKey = find<HTMLInputElement>("device-own-key");
  const otherKeys = find<HTMLTextAreaElement>("device-other-keys");
  const deviceButton = find<HTMLButtonElement>("device-submit-btn");
  const settings = find<HTMLDivElement>("device-settings");
  let moderatorId: string | null = null;
  // Changes with the session, so that an answer to the last one shows nothing in the next.
  let session = 0;
  let devices: NamedDevice[] = [];
  // Names in settings that were made here. Those devices may not have joined yet.
  let given: string[] = [];
  let suggested = "";
  let hideTimer: ReturnType<typeof setTimeout> | undefined;

  function hideSettings(): void {
    clearTimeout(hideTimer);
    settings.replaceChildren();
    settings.hidden = true;
  }

  function clear(): void {
    session++;
    moderatorId = null;
    devices = [];
    given = [];
    suggested = "";
    personForm.reset();
    deviceForm.reset();
    hideSettings();
  }

  /** Fills in a name for the next computer of the chosen person, and leaves alone what the moderator typed. */
  function suggestName(): void {
    if (deviceName.value !== suggested) return;
    const owner = person.selectedOptions[0];
    const taken = [...devices.map(({ name }) => name), ...given];
    suggested = owner?.value ? suggestDeviceName(owner.text, taken) : "";
    deviceName.value = suggested;
  }

  function setPeople(users: KnownUser[], whenNone: string): void {
    const previous = person.value;
    const own = users.filter(({ role }) => canModeratorAct(role));
    const options = own.map(({ id, display_name }) => new Option(display_name, id));
    person.replaceChildren(...(options.length > 0 ? options : [new Option(whenNone, "")]));
    if (own.some(({ id }) => id === previous)) person.value = previous;
    deviceButton.disabled = own.length === 0;
    suggestName();
  }

  /** Takes over who the moderator may add a device for. Another one does not see the last one's settings. */
  function show(signedInId: string, users: KnownUser[], known: NamedDevice[]): void {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    moderatorId = signedInId;
    devices = known;
    personButton.disabled = false;
    setPeople(users, "Add a person first");
  }

  function showUnavailable(): void {
    personButton.disabled = true;
    setPeople([], "Not loaded");
  }

  /** The page for one action, which says and loads nothing in a later session. */
  function thisSession(): AddConsole {
    const startedIn = session;
    return {
      request: page.request,
      setStatus: (message, isError, field) => {
        if (startedIn === session) page.setStatus(message, isError, field);
      },
      reload: async (notice) => {
        if (startedIn === session) await page.reload(notice);
      },
    };
  }

  async function submitPerson(): Promise<void> {
    const startedIn = session;
    personButton.disabled = true;
    const added = await addPerson(personName.value, thisSession());
    if (startedIn !== session) return;
    personButton.disabled = false;
    if (added) personForm.reset();
  }

  async function submitDevice(): Promise<void> {
    const startedIn = session;
    hideSettings();
    deviceButton.disabled = true;
    const name = deviceName.value.trim();
    const ready = await prepareDevice(
      person.value,
      name,
      ownKey.value,
      otherKeys.value,
      window.location.origin,
      thisSession()
    );
    if (startedIn !== session) return;
    deviceButton.disabled = false;
    if (!ready) return;
    given.push(name);
    deviceName.value = suggested;
    suggestName();
    settings.innerHTML = settingsHtml(ready);
    settings.hidden = false;
    hideTimer = setTimeout(hideSettings, Math.max(0, ready.expiresAt * 1000 - Date.now()));
  }

  person.addEventListener("change", suggestName);
  settings.addEventListener("click", (event) => {
    if (event.target instanceof HTMLElement && event.target.closest("[data-settings-done]")) hideSettings();
  });
  return { personForm, deviceForm, show, showUnavailable, clear, submitPerson, submitDevice };
}
