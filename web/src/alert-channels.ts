// Shows where a moderator's alerts go, tests that, and sets up notifications on their phone through ntfy, or email from
// the server's own mail account. Other kinds of channel need a password, which this page never takes.

import { HttpError, NoAnswerError, reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { escapeHtml } from "./readable.js";

export interface AlertChannel {
  id: string;
  kind: string;
  min_severity: string;
  enabled: boolean;
  destination: string | null;
  status: string;
}

export interface AlertsConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
}

/** What the reader needs to subscribe on their phone. The topic is a secret. */
export interface Subscription {
  server: string;
  topic: string;
}

const CHANNELS = "/api/v1/mod/alerts/channels";
const EMAIL = "/api/v1/mod/alerts/email";
/** Email from the mail account of the server. */
const SERVER_EMAIL = "server_email";

const NOT_A_SERVER = "That is not the address of an ntfy server. It starts with https://, for example https://ntfy.sh.";

const KINDS: Record<string, string> = {
  ntfy: "Notifications through ntfy",
  email: "Email",
  smtp: "Email",
  [SERVER_EMAIL]: "Email",
  matrix: "Matrix",
  signal: "Signal",
  webhook: "Webhook",
};

const LEVELS: Record<string, string> = {
  INFO: "Everything, with difficult check-ins, access requests and the weekly summary",
  WARN: "Problems only, without check-ins, access requests or the weekly summary",
  HIGH_TAMPER: "Only signs of tampering, and devices that went silent",
  CRITICAL_DEADMAN: "Only devices that went silent",
};

const NOBODY_IS_TOLD =
  "No alerts reach you. If protection stops, you only see it when you open this page.";

const ON_IS_NO_PROOF =
  "On means that Vigil sends alerts there, not that they arrive. Send a test and look at your phone or inbox.";

const UNREADABLE = "The server cannot read its settings, so it gets no alerts. Set it up again, then turn this one off.";

const NO_MAIL_NOW =
  "The server cannot send this email now, so no alerts come this way. Set it up again and turn this one off, or ask the person who runs the server.";

export function channelName(channel: AlertChannel): string {
  const kind = KINDS[channel.kind] ?? channel.kind;
  // The mail server is the operator's, so its name says nothing to the reader.
  return channel.destination === null || channel.kind === SERVER_EMAIL ? kind : `${kind}, ${channel.destination}`;
}

function badgeHtml(channel: AlertChannel): string {
  if (!channel.enabled) return `<span class="badge badge-warn">Off</span>`;
  return channel.status === "ready"
    ? `<span class="badge badge-info">On</span>`
    : `<span class="badge badge-bad">Cannot be used</span>`;
}

function channelHtml(channel: AlertChannel, failedTest: boolean): string {
  const id = escapeHtml(channel.id);
  const level = LEVELS[channel.min_severity] ?? channel.min_severity;
  const usable = channel.status === "ready";
  return `
      <div class="card-row">
        <div>
          <strong>${escapeHtml(channelName(channel))}</strong>
          <p class="muted">${escapeHtml(level)}</p>
          ${usable ? "" : `<p>${channel.kind === SERVER_EMAIL ? NO_MAIL_NOW : UNREADABLE}</p>`}
          ${failedTest ? `<p>The last test did not arrive.</p>` : ""}
          ${channel.enabled && usable ? `<button type="button" class="btn" data-test-channel="${id}">Send a Test</button>` : ""}
          <button type="button" class="btn" data-switch-channel="${id}">${channel.enabled ? "Turn Off" : "Turn On"}</button>
          ${channel.enabled ? `<button type="button" class="btn" data-replace-channel="${id}">Replace</button>` : ""}
        </div>
        ${badgeHtml(channel)}
      </div>`;
}

/** The list, with the IDs of the channels whose last test failed. */
export function channelsHtml(channels: AlertChannel[], failed: ReadonlySet<string>): string {
  const reached = channels.some(
    ({ id, enabled, status }) => enabled && status === "ready" && !failed.has(id)
  );
  const warning = reached ? "" : `<p class="banner banner-error">${NOBODY_IS_TOLD}</p>`;
  const proof = channels.length === 0 ? "" : `<p class="muted">${ON_IS_NO_PROOF}</p>`;
  return warning + channels.map((channel) => channelHtml(channel, failed.has(channel.id))).join("") + proof;
}

/** A channel that the moderator wants to replace, with the IDs of all that there were at that time. */
export interface Replacement {
  old: AlertChannel;
  before: ReadonlySet<string>;
}

export function replacementHtml({ old }: Replacement): string {
  return `
      <p><strong>Replacing: ${escapeHtml(channelName(old))}.</strong> Set up the new way below, on your phone or by email. Then press Send a Test on it. The old one stays on until a test of the new one was sent, so that no alert is missed.</p>
      <button type="button" class="btn" data-keep-channel>Keep the Old One</button>`;
}

/** Turns the old channel off once a test of a new one was sent. Whether the replacement is over. */
export async function finishReplacement(
  { old, before }: Replacement,
  tested: AlertChannel,
  page: AlertsConsole
): Promise<boolean> {
  return !before.has(tested.id) && (await switchChannel(old, page));
}

/** A topic that nobody can guess, because whoever knows it can read the notifications. */
export function createTopic(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return `vigil-${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

/** The address without a slash at its end, or `null` if no ntfy server can have it. */
export function readServer(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return null;
  }
  const extra = url.username || url.password || url.search || url.hash;
  return url.protocol === "https:" && !extra ? url.href.replace(/\/+$/, "") : null;
}

export function subscriptionHtml({ server, topic }: Subscription): string {
  return `
      <h3>Now subscribe on your phone</h3>
      <ol>
        <li>Install the app <strong>ntfy</strong> from your phone's app store, and allow it to send notifications.</li>
        <li>In the app, add a subscription with this topic:
          <code class="key-text">${escapeHtml(topic)}</code></li>
        ${server === "https://ntfy.sh" ? "" : `<li>Choose to use another server, and enter <code>${escapeHtml(server)}</code>.</li>`}
        <li>Press <strong>Send a Test</strong> above, and look at your phone.</li>
      </ol>
      <p>Keep the topic to yourself. Anyone who has it can read these notifications. Vigil does not show it again. If you lose it, or someone else has it, turn these alerts off above and set up new ones.</p>
      <button type="button" class="btn" data-subscribed>Done, Hide the Topic</button>`;
}

/**
 * Asks the server to alert this moderator through ntfy, and returns what to enter on the phone. That is
 * also returned when no answer came, because the alerts may have been set up and nothing else has the topic.
 */
export async function addPhoneAlerts(
  address: string,
  minSeverity: string,
  page: AlertsConsole
): Promise<Subscription | null> {
  const server = readServer(address);
  if (server === null) {
    page.setStatus(NOT_A_SERVER, true, "ntfy_server");
    return null;
  }
  const topic = createTopic();
  try {
    await page.request(CHANNELS, {
      method: "PUT",
      body: JSON.stringify({
        kind: "ntfy",
        min_severity: minSeverity,
        config: { base_url: server, topic },
      }),
    });
  } catch (err) {
    page.setStatus(reportFailure("add_alerts", err), true);
    return err instanceof NoAnswerError ? { server, topic } : null;
  }
  page.setStatus("Saved. Now subscribe on your phone, or the alerts reach nobody");
  return { server, topic };
}

/** What the page says about email, or `null` if the server can send it. */
export async function emailNote(page: AlertsConsole): Promise<string | null> {
  try {
    const { available } = await page.request<{ available: boolean }>(EMAIL);
    return available === true
      ? null
      : "This server is not set up to send email. The person who runs it can change that. Until then, get alerts on your phone.";
  } catch (err) {
    return reportFailure("load_email_alerts", err);
  }
}

/** Whether a code is on its way to `address`. */
export async function sendEmailCode(address: string, minSeverity: string, page: AlertsConsole): Promise<boolean> {
  page.setStatus("Sending a code");
  try {
    const { sent } = await page.request<{ sent: boolean }>(EMAIL, {
      method: "POST",
      body: JSON.stringify({ address: address.trim(), min_severity: minSeverity }),
    });
    if (sent === true) {
      page.setStatus("A code was sent. Enter it below to start the alerts");
    } else {
      page.setStatus("The email could not be sent. Check the address, or try again later.", true, "alert_email");
    }
    return sent === true;
  } catch (err) {
    page.setStatus(reportFailure("send_email_code", err), true);
    // The code may be on its way all the same.
    return err instanceof NoAnswerError;
  }
}

/** Whether the alerts by email are set up. */
export async function confirmEmail(code: string, page: AlertsConsole): Promise<boolean> {
  if (looksLikeVigilKey(code)) {
    page.setStatus("That is a signing key, not the code from the email. It was not sent.", true, "email_code");
    return false;
  }
  try {
    await page.request(`${EMAIL}/confirm`, { method: "POST", body: JSON.stringify({ code }) });
  } catch (err) {
    page.setStatus(reportFailure("confirm_email", err), true);
    return false;
  }
  page.setStatus("Alerts by email are on");
  return true;
}

/** Whether the test was delivered, or `null` if none was sent or that is not known. */
export async function testChannel(channel: AlertChannel, page: AlertsConsole): Promise<boolean | null> {
  const name = channelName(channel);
  page.setStatus(`Sending a test: ${name}`);
  try {
    const { delivered } = await page.request<{ delivered: boolean }>(
      `${CHANNELS}/${encodeURIComponent(channel.id)}/test`,
      { method: "POST" }
    );
    if (delivered === true) {
      page.setStatus(`The test was sent: ${name}. Check that it reached you`);
    } else {
      page.setStatus(
        `The test did not arrive: ${name}. Real alerts would not either. Try again later, or set up another way.`,
        true
      );
    }
    return delivered === true;
  } catch (err) {
    page.setStatus(reportFailure("test_alerts", err), true);
    return null;
  }
}

/** Whether the server switched it. */
export async function switchChannel(channel: AlertChannel, page: AlertsConsole): Promise<boolean> {
  const enabled = !channel.enabled;
  try {
    await page.request(`${CHANNELS}/${encodeURIComponent(channel.id)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
    page.setStatus(`Turned ${enabled ? "on" : "off"}: ${channelName(channel)}`);
    return true;
  } catch (err) {
    page.setStatus(reportFailure("switch_alerts", err), true);
    return false;
  }
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

export function setupAlertChannels(page: AlertsConsole) {
  const form = find<HTMLFormElement>("alerts-form");
  const server = find<HTMLInputElement>("alerts-server");
  const level = find<HTMLSelectElement>("alerts-level");
  const submitButton = find<HTMLButtonElement>("alerts-submit-btn");
  const list = find<HTMLDivElement>("alerts-list");
  const subscription = find<HTMLDivElement>("alerts-subscription");
  const replacing = find<HTMLDivElement>("alerts-replacing");
  const emailForm = find<HTMLFormElement>("alerts-email-form");
  const email = find<HTMLInputElement>("alerts-email");
  const emailLevel = find<HTMLSelectElement>("alerts-email-level");
  const emailButton = find<HTMLButtonElement>("alerts-email-btn");
  const emailUnavailable = find<HTMLParagraphElement>("alerts-email-unavailable");
  const codeForm = find<HTMLFormElement>("alerts-code-form");
  const code = find<HTMLInputElement>("alerts-code");
  let channels: AlertChannel[] = [];
  let moderatorId: string | null = null;
  let replacement: Replacement | null = null;
  // Changes with the session, so that an answer to the last one shows nothing in the next.
  let session = 0;
  let latestLoad = 0;
  const failedTests = new Set<string>();

  /** The page for one action, which says nothing in a later session and hides the topic if this one ended. */
  function thisSession(): AlertsConsole {
    const started = session;
    return {
      request: async <T>(path: string, init?: RequestInit): Promise<T> => {
        try {
          return await page.request<T>(path, init);
        } catch (err) {
          if (err instanceof HttpError && err.status === 401) hideTopic();
          throw err;
        }
      },
      setStatus: (message, isError, field) => {
        if (started === session) page.setStatus(message, isError, field);
      },
    };
  }

  function hideTopic(): void {
    subscription.replaceChildren();
    subscription.hidden = true;
  }

  function setReplacement(next: Replacement | null): void {
    replacement = next;
    replacing.innerHTML = next ? replacementHtml(next) : "";
    replacing.hidden = next === null;
  }

  /** The new way starts with what the old one tells about, as far as the forms offer that. */
  function startReplacing(old: AlertChannel): void {
    setReplacement({ old, before: new Set(channels.map(({ id }) => id)) });
    for (const select of [level, emailLevel]) {
      if (Array.from(select.options).some(({ value }) => value === old.min_severity)) select.value = old.min_severity;
    }
    page.setStatus("Set up the new way below, then send a test. The old one stays on until then");
    replacing.scrollIntoView({ block: "nearest" });
    replacing.querySelector("button")?.focus();
  }

  function hideCode(): void {
    codeForm.reset();
    codeForm.hidden = true;
  }

  function clear(): void {
    session++;
    moderatorId = null;
    form.reset();
    emailForm.reset();
    hideCode();
    failedTests.clear();
    hideTopic();
    setReplacement(null);
  }

  async function reload(): Promise<void> {
    const load = ++latestLoad;
    let html: string;
    let loaded: AlertChannel[] = [];
    try {
      loaded = await thisSession().request<AlertChannel[]>(CHANNELS);
      html = channelsHtml(loaded, failedTests);
    } catch (err) {
      html = `<p class="muted">${escapeHtml(reportFailure("load_alerts", err))}</p>`;
    }
    if (load !== latestLoad) return;
    channels = loaded;
    list.innerHTML = html;
  }

  /** Shows where the alerts of this moderator go. Another moderator does not see the last one's topic. */
  async function show(signedInId: string): Promise<void> {
    if (moderatorId !== null && moderatorId !== signedInId) clear();
    moderatorId = signedInId;
    submitButton.disabled = false;
    await Promise.all([reload(), loadEmail()]);
  }

  async function loadEmail(): Promise<void> {
    const askedIn = session;
    const note = await emailNote(thisSession());
    if (askedIn !== session) return;
    emailButton.disabled = false;
    emailForm.hidden = note !== null;
    emailUnavailable.hidden = note === null;
    emailUnavailable.textContent = note;
  }

  function showUnavailable(): void {
    latestLoad++;
    channels = [];
    submitButton.disabled = true;
    emailButton.disabled = true;
    list.innerHTML = `<p class="muted">Not loaded, so it is not known whether alerts reach you.</p>`;
  }

  async function submit(): Promise<void> {
    const askedIn = session;
    submitButton.disabled = true;
    const added = await addPhoneAlerts(server.value, level.value, thisSession());
    if (askedIn !== session) return;
    submitButton.disabled = false;
    if (added) {
      subscription.innerHTML = subscriptionHtml(added);
      subscription.hidden = false;
    }
    await reload();
  }

  async function submitEmail(): Promise<void> {
    const askedIn = session;
    emailButton.disabled = true;
    const sent = await sendEmailCode(email.value, emailLevel.value, thisSession());
    if (askedIn !== session) return;
    emailButton.disabled = false;
    // The form for an earlier code stays, because that code may still work.
    if (!sent) return;
    codeForm.hidden = false;
    code.focus();
  }

  async function submitCode(): Promise<void> {
    const askedIn = session;
    const confirmed = await confirmEmail(code.value, thisSession());
    if (askedIn !== session) return;
    if (looksLikeVigilKey(code.value)) code.value = "";
    if (!confirmed) return;
    hideCode();
    emailForm.reset();
    await reload();
  }

  async function runTest(channel: AlertChannel, button: HTMLButtonElement): Promise<void> {
    const startedIn = session;
    const delivered = await testChannel(channel, thisSession());
    button.disabled = false;
    if (startedIn !== session || delivered === null) return;
    if (delivered) {
      failedTests.delete(channel.id);
      const current = replacement;
      const done = current !== null && (await finishReplacement(current, channel, thisSession()));
      if (startedIn !== session) return;
      if (done && current === replacement) setReplacement(null);
    } else {
      failedTests.add(channel.id);
    }
    await reload();
  }

  list.addEventListener("click", (event) => {
    const button = event.target instanceof HTMLElement ? event.target.closest("button") : null;
    const { testChannel: toTest, switchChannel: toSwitch, replaceChannel: toReplace } = button?.dataset ?? {};
    const channel = channels.find(({ id }) => id === (toTest ?? toSwitch ?? toReplace));
    if (!button || !channel) return;
    if (toReplace !== undefined) {
      startReplacing(channel);
      return;
    }
    button.disabled = true;
    if (toTest !== undefined) {
      void runTest(channel, button);
    } else {
      void switchChannel(channel, thisSession()).then(reload);
    }
  });
  replacing.addEventListener("click", (event) => {
    if (event.target instanceof HTMLElement && event.target.closest("[data-keep-channel]")) setReplacement(null);
  });
  subscription.addEventListener("click", (event) => {
    if (event.target instanceof HTMLElement && event.target.closest("[data-subscribed]")) hideTopic();
  });
  return { form, emailForm, codeForm, show, showUnavailable, clear, submit, submitEmail, submitCode };
}
