// The page that an alert links to. It shows one access request, made for a phone, and takes the answer.
// The address holds only the ID of the request, and the server decides who may see it. Nothing here signs.

import { type AnswerConsole, denyRequest } from "./answer-request.js";
import { approvePanel, pauseToSign } from "./approve-panel.js";
import { button, textEl } from "./elements.js";
import { HttpError, LateAnswerError, reportFailure } from "./failure-messages.js";
import { readScope } from "./grant-text.js";
import { keepKeysOut, looksLikeVigilKey } from "./key-text.js";
import { isoTime, localTime, timeTitle } from "./readable.js";
import { type OpenedRequest, answerLines, askedFor, durationWords, requestIdFromPath } from "./request-details.js";
import { serverRequest } from "./server-request.js";
import { onSessionGone, syncModeratorSession } from "./session-forms.js";
import { showStatus } from "./status.js";

// The console uses the same entry, so a moderator who is signed in there does not sign in again.
const TOKEN_KEY = "vigil_mod_token";

const requestId = requestIdFromPath(window.location.pathname);
let sessionToken: string | null = localStorage.getItem(TOKEN_KEY);
let latestLoad = 0;

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required element #${id}`);
  }
  return el as T;
}

const banner = byId<HTMLDivElement>("request-status");
const loginForm = byId<HTMLFormElement>("login-form");
const loginEmail = byId<HTMLInputElement>("login-email");
const loginPassword = byId<HTMLInputElement>("login-password");
const session = byId<HTMLDivElement>("request-session");
const details = byId<HTMLDivElement>("request-details");

function setStatus(message: string, isError = false): void {
  showStatus(banner, message, isError);
  // On a phone the banner is often above what is on the screen.
  banner.scrollIntoView({ block: "nearest" });
}

function showSession(): void {
  syncModeratorSession({ form: loginForm, password: loginPassword, session }, loginForm, sessionToken !== null);
}

function endSession(token: string | null): void {
  if (sessionToken !== token) return;
  sessionToken = null;
  latestLoad++;
  if (localStorage.getItem(TOKEN_KEY) === token) {
    localStorage.removeItem(TOKEN_KEY);
  }
  details.replaceChildren();
  showSession();
}

// Every request with a session goes through here, so that nothing of it stays on the page once it has ended.
async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = sessionToken;
  let answer: T;
  try {
    answer = await serverRequest<T>(path, init, token);
  } catch (err) {
    if (err instanceof HttpError && err.status === 401) endSession(token);
    throw err;
  }
  if (sessionToken !== token) throw new LateAnswerError();
  return answer;
}

// `<bdi>` keeps text that runs from right to left from changing the order of what is around it.
function row(label: string, ...content: Node[]): HTMLElement {
  const el = document.createElement("div");
  const value = document.createElement("dd");
  value.append(...content);
  el.append(textEl("dt", label), value);
  return el;
}

function timeEl(ts: number): HTMLElement {
  const el = textEl("time", localTime(ts));
  el.dateTime = isoTime(ts);
  el.title = timeTitle(ts);
  return el;
}

function askedForCard(opened: OpenedRequest): HTMLElement {
  const asked = askedFor(opened.request.requested_scope);
  const card = textEl("section", "", "card request-card");
  const what = textEl("p", "", "request-what");
  what.append(textEl("bdi", asked.name));
  const reach = textEl("p", "", "request-reach");
  reach.append(textEl("span", asked.label, `badge ${asked.tone}`), ` ${asked.reach}`);

  const fields = textEl("dl", "", "request-fields");
  fields.append(
    row("Who asks", textEl("bdi", opened.user_name)),
    row("Device", textEl("bdi", opened.device_name)),
    row("For how long", document.createTextNode(durationWords(opened.request.requested_ttl_s))),
    row("Why", textEl("bdi", opened.request.user_reason, "request-reason")),
    row("Asked", timeEl(opened.request.created_at))
  );
  const heading = textEl("h2", "They ask for");
  heading.tabIndex = -1;
  card.append(heading, what, reach, fields);
  return card;
}

const answerPage: AnswerConsole = {
  request,
  confirm: (question) => window.confirm(question),
  setStatus,
  reload: (notice) => load({ done: notice }),
  explain: (action, err) => {
    const message = reportFailure(
      action === "deny_request" ? "deny_opened_request" : "approve_opened_request",
      err
    );
    // Somebody else may have answered, so show what the server knows now.
    if (err instanceof HttpError && err.status === 409) void load({ failed: message });
    return message;
  },
};

// The page that signs a pause has to know which key it takes. Null if that could not be looked up.
async function ownKeyId(): Promise<string | null> {
  try {
    return (await request<{ key_id: string }>("/api/v1/mod/key-checks")).key_id;
  } catch (err) {
    const failure = reportFailure("load_key_check", err);
    if (sessionToken === null) setStatus(failure, true);
    return null;
  }
}

// Said before the press, because the page is made for a phone. Null if nothing approves this request here.
function neededToApprove({ request: asked }: OpenedRequest, isPause: boolean): string | null {
  const scope = readScope(asked.requested_scope);
  if (scope === null || scope.type === "unenroll") return null;
  return isPause
    ? "To approve you need your signing key, on this device or on a computer that has vigilctl. You can deny from here."
    : "To approve you need the computer that has vigilctl and your signing key. You can deny from here.";
}

function answerCard(opened: OpenedRequest): HTMLElement {
  const card = textEl("section", "", "card request-card");
  card.append(textEl("h2", "The answer"));
  card.append(...answerLines(opened, Date.now() / 1000).map((line) => textEl("p", line)));
  if (opened.request.status !== "pending" || !opened.may_answer) return card;

  const isPause = pauseToSign(opened.request) !== null;
  const actions = textEl("div", "", "actions request-actions");
  const approve = button("Approve", () => {
    panel.hidden = !panel.hidden;
    approve.setAttribute("aria-expanded", String(!panel.hidden));
    if (!panel.hidden) panel.focus();
  });
  const deny = button("Deny", () => denyRequest(opened.request, answerPage));
  const closePanel = (): void => {
    panel.hidden = true;
    approve.setAttribute("aria-expanded", "false");
    approve.focus();
  };
  const keyId = isPause ? ownKeyId() : Promise.resolve(null);
  const panel = approvePanel(opened.request, opened.moderator_id, answerPage, closePanel, keyId);
  panel.id = "approve-panel";
  panel.hidden = true;
  approve.setAttribute("aria-expanded", "false");
  approve.setAttribute("aria-controls", panel.id);
  actions.append(approve, deny);
  card.append(actions);
  const needed = neededToApprove(opened, isPause);
  if (needed !== null) card.append(textEl("p", needed, "muted"));
  card.append(panel);
  return card;
}

// `done` and `failed` say what the answer led to. They stay on the page when loading fails after it. After an answer and
// after signing in, the control with the focus is gone, so the focus goes to the request.
async function load({ done, failed, signedIn }: { done?: string; failed?: string; signedIn?: boolean } = {}): Promise<void> {
  const thisLoad = ++latestLoad;
  if (requestId === null) {
    details.replaceChildren();
    setStatus("This link has no request in it. Open the link in the alert again.", true);
    return;
  }
  try {
    const opened = await request<OpenedRequest>(`/api/v1/mod/requests/${encodeURIComponent(requestId)}`);
    if (thisLoad !== latestLoad) return;
    details.replaceChildren(askedForCard(opened), answerCard(opened));
    if (done || failed || signedIn) details.querySelector("h2")?.focus();
    if (failed) {
      setStatus(failed, true);
    } else if (done) {
      const answered = { approved: "You approved this request", denied: "You denied this request" };
      setStatus(Object.entries(answered).find(([status]) => status === opened.request.status)?.[1] ?? done);
    } else {
      setStatus(opened.request.status === "pending" ? "A request is waiting" : "This request was answered");
    }
  } catch (err) {
    const signedOut = err instanceof HttpError && err.status === 401;
    if (thisLoad !== latestLoad && !signedOut) return;
    details.replaceChildren();
    const failure = reportFailure("load_request", err);
    const before = failed ?? (done && `${done}.`);
    setStatus(before ? `${before} ${failure}` : failure, true);
  }
}

async function signIn(): Promise<void> {
  const password = loginPassword.value;
  if (looksLikeVigilKey(password)) {
    loginPassword.value = "";
    setStatus("That is a signing key, not your password. It was not sent.", true);
    return;
  }
  try {
    const { token } = await serverRequest<{ token: string }>(
      "/api/v1/mod/login",
      { method: "POST", body: JSON.stringify({ email: loginEmail.value.trim(), password }) },
      null
    );
    sessionToken = token;
    localStorage.setItem(TOKEN_KEY, token);
  } catch (err) {
    setStatus(reportFailure("sign_in", err), true);
    return;
  }
  showSession();
  await load({ signedIn: true });
}

// The session ends on the server first. If that fails, the token still works, so the page keeps it.
async function signOut(): Promise<void> {
  const token = sessionToken;
  try {
    await request("/api/v1/mod/logout", { method: "POST" });
  } catch (err) {
    if (!(err instanceof HttpError && err.status === 401)) {
      setStatus(reportFailure("sign_out", err), true);
      return;
    }
  }
  endSession(token);
  setStatus("Signed out. Sign in to see this request");
}

let signingIn = false;
loginForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (signingIn) return;
  signingIn = true;
  void signIn().finally(() => {
    signingIn = false;
  });
});
byId<HTMLDivElement>("request-session-actions").append(
  button("Check Again", () => load()),
  button("Sign Out", signOut)
);
showSession();
onSessionGone(TOKEN_KEY, () => {
  if (sessionToken === null) return;
  endSession(sessionToken);
  setStatus("Your session has ended. Sign in to see this request", true);
});
if (sessionToken === null) {
  setStatus("Sign in to see this request");
} else {
  void load();
}
keepKeysOut(loginEmail, loginPassword, () =>
  setStatus("Your signing key was in the sign-in form. It was taken out and not sent. Use your email address and password.", true)
);
