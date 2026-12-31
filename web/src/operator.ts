// The page of whoever runs the server. Its session is not a moderator's: it has its own accounts and routes, and
// this page never reads or writes the entry in which the console keeps a moderator's session.

import { copyText } from "./copy-text.js";
import { button, textEl } from "./elements.js";
import { HttpError, reportFailure } from "./failure-messages.js";
import { keepKeysOut, looksLikeVigilKey } from "./key-text.js";
import { invitationLink } from "./accept-invitation.js";
import { type NewInvitation, type OpenInvitation, invite, takeBack } from "./operator-invitations.js";
import { type ModeratorAccount, switchSignIn } from "./operator-moderators.js";
import { createOperator } from "./operator-setup.js";
import { type ServerStatus, statusLines } from "./operator-status.js";
import { localTime } from "./readable.js";
import { serverRequest } from "./server-request.js";
import { syncModeratorSession } from "./session-forms.js";
import { showProblem, showStatus } from "./status.js";

// Kept for this tab only.
const TOKEN_KEY = "vigil_operator_token";

let sessionToken: string | null = sessionStorage.getItem(TOKEN_KEY);

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required element #${id}`);
  }
  return el as T;
}

const banner = byId<HTMLDivElement>("operator-status");
const form = byId<HTMLFormElement>("operator-form");
const nameInput = byId<HTMLInputElement>("operator-name");
const password = byId<HTMLInputElement>("operator-password");
const setupBox = byId<HTMLDetailsElement>("setup-box");
const setupForm = byId<HTMLFormElement>("setup-form");
const session = byId<HTMLDivElement>("operator-session");
const firstModerator = byId<HTMLElement>("first-moderator");
const fields = byId<HTMLDListElement>("operator-fields");
const moderators = byId<HTMLDivElement>("moderator-accounts");
const invitations = byId<HTMLDivElement>("invitations");
const invitationsResult = byId<HTMLParagraphElement>("invitations-result");
const inviteForm = byId<HTMLFormElement>("invite-form");
const inviteOrganization = byId<HTMLInputElement>("invite-organization");
const invited = byId<HTMLDivElement>("invited");
const invitedLink = byId<HTMLElement>("invited-link");
const invitedCopied = byId<HTMLParagraphElement>("invited-copied");
const invitedOpen = byId<HTMLAnchorElement>("invited-open");
const organizationForm = byId<HTMLFormElement>("organization-form");
const organizationName = byId<HTMLInputElement>("organization-name");
const created = byId<HTMLDivElement>("organization-created");
const organizationLink = byId<HTMLElement>("organization-link");
const organizationCopied = byId<HTMLParagraphElement>("organization-copied");

function setStatus(message: string, isError = false): void {
  showStatus(banner, message, isError);
}

/** For a button that is not in a form. An error may be far above it. */
function setStatusInView(message: string, isError = false): void {
  setStatus(message, isError);
  if (isError) banner.scrollIntoView({ block: "nearest" });
}

function forgetOrganizationLink(): void {
  created.hidden = true;
  organizationLink.textContent = "";
  organizationCopied.textContent = "";
}

function forgetLink(): void {
  invited.hidden = true;
  invitedLink.textContent = "";
  invitedCopied.textContent = "";
  invitedOpen.removeAttribute("href");
}

function setSession(token: string | null): void {
  sessionToken = token;
  forgetOrganizationLink();
  forgetLink();
  firstModerator.hidden = true;
  setupBox.hidden = token !== null;
  if (token !== null) setupForm.reset();
  if (token === null) {
    sessionStorage.removeItem(TOKEN_KEY);
    inviteForm.reset();
    organizationForm.reset();
    byId<HTMLElement>("organization-id").textContent = "";
    fields.replaceChildren();
    moderators.replaceChildren();
    invitations.replaceChildren();
  } else {
    sessionStorage.setItem(TOKEN_KEY, token);
  }
  syncModeratorSession({ form, password, session }, form, token !== null);
}

function show(status: ServerStatus): void {
  fields.replaceChildren(
    ...statusLines(status).map(({ label, text, badge }) => {
      const row = document.createElement("div");
      const value = document.createElement("dd");
      if (badge) value.append(textEl("span", badge.word, `badge badge-${badge.tone}`), " ");
      value.append(text);
      row.append(textEl("dt", label), value);
      return row;
    })
  );
}

// `changedId` is the moderator whose button was pressed. Its place is taken by a new one, which gets the focus.
function showModerators(accounts: ModeratorAccount[], changedId?: string): void {
  firstModerator.hidden = accounts.length > 0;
  if (accounts.length === 0) {
    moderators.replaceChildren(textEl("p", "Nobody has an account as a moderator.", "muted"));
    return;
  }
  moderators.replaceChildren(
    ...accounts.map((account) => {
      const row = textEl("div", "", "card-row held-row");
      const who = document.createElement("div");
      who.append(textEl("strong", account.display_name), textEl("div", account.email, "muted"));
      const actions = textEl("div", "", "actions");
      const change = button(account.sign_in_on ? "Turn Off" : "Turn On", () =>
        switchSignIn(account, {
          request: (path, init) => serverRequest(path, init ?? {}, sessionToken),
          confirm: (question) => window.confirm(question),
          setStatus: setStatusInView,
          reload: () => loadModerators(account.moderator_id),
          failed: endedSession,
        })
      );
      // The buttons look alike, so each says whose it is to somebody who cannot see the row.
      change.setAttribute(
        "aria-label",
        `${account.sign_in_on ? "Turn off" : "Turn on"} the sign-in of ${account.display_name}, ${account.email}`
      );
      actions.append(
        account.sign_in_on
          ? textEl("span", "Sign-in on", "badge badge-ok")
          : textEl("span", "Sign-in off", "badge badge-bad"),
        change
      );
      row.append(who, actions);
      return row;
    })
  );
  const changed = accounts.findIndex((account) => account.moderator_id === changedId);
  moderators.querySelectorAll("button")[changed]?.focus();
}

function endedSession(err: unknown): void {
  if (err instanceof HttpError && err.status === 401) setSession(null);
}

async function loadModerators(changedId?: string): Promise<boolean> {
  const token = sessionToken;
  try {
    const answer = await serverRequest<{ moderators: ModeratorAccount[] }>("/api/v1/operator/moderators", {}, token);
    if (sessionToken !== token) return false;
    showModerators(answer.moderators, changedId);
    return true;
  } catch (err) {
    if (sessionToken !== token) return false;
    const failure = reportFailure("load_moderator_accounts", err);
    firstModerator.hidden = true;
    // An old list could show a sign-in as on that is off.
    moderators.replaceChildren(textEl("p", "It is unknown who has an account, because the list could not be loaded."));
    endedSession(err);
    setStatus(failure, true);
    return false;
  }
}

const invitationsPage = {
  request: <T>(path: string, init?: RequestInit) => serverRequest<T>(path, init ?? {}, sessionToken),
  confirm: (question: string) => window.confirm(question),
  setStatus: setStatusInView,
  reload: loadInvitations,
  failed: endedSession,
};

// The button goes away with its row, so the focus moves to what happened. The banner is far above and would say it twice.
async function endInvitation(invitation: OpenInvitation): Promise<void> {
  const isDone = await takeBack(invitation, {
    ...invitationsPage,
    setStatus: (message, isError = false) => {
      setStatusInView(isError ? message : "", isError);
      if (isError) return;
      banner.className = "visually-hidden";
      invitationsResult.textContent = message;
      invitationsResult.hidden = false;
    },
  });
  if (!isDone) return;
  // The link on the page may be the one that stops working.
  forgetLink();
  (invitationsResult.hidden ? byId("invitations-heading") : invitationsResult).focus();
}

function showInvitations(open: OpenInvitation[]): void {
  if (open.length === 0) {
    invitations.replaceChildren(textEl("p", "There is no open invitation.", "muted"));
    return;
  }
  invitations.replaceChildren(
    ...open.map((invitation) => {
      const row = textEl("div", "", "card-row held-row");
      const when = document.createElement("div");
      const made = localTime(invitation.created_at);
      when.append(
        textEl("strong", `Made ${made}`),
        textEl("div", `Works until ${localTime(invitation.expires_at)}`, "muted")
      );
      const end = button("Take Back", () => endInvitation(invitation));
      end.setAttribute("aria-label", `Take back the invitation made ${made}`);
      const actions = textEl("div", "", "actions");
      actions.append(end);
      row.append(when, actions);
      return row;
    })
  );
}

async function loadInvitations(): Promise<boolean> {
  const token = sessionToken;
  invitationsResult.hidden = true;
  try {
    const answer = await serverRequest<{ invitations: OpenInvitation[] }>("/api/v1/operator/invitations", {}, token);
    if (sessionToken !== token) return false;
    showInvitations(answer.invitations);
    return true;
  } catch (err) {
    if (sessionToken !== token) return false;
    const failure = reportFailure("load_invitations", err);
    invitations.replaceChildren(
      textEl("p", "It is unknown which invitations are open, because the list could not be loaded.")
    );
    endedSession(err);
    setStatus(failure, true);
    return false;
  }
}

function linkOf(invitation: NewInvitation): string {
  return invitationLink(invitation.public_address ?? location.origin, invitation.secret);
}

// The link is shown once. The server has only a hash of its secret.
async function makeInvitation(organizationId: string, failed: (message: string, err: unknown) => void): Promise<void> {
  const token = sessionToken;
  forgetLink();
  let failure: unknown = null;
  let isOld = false;
  const made = await invite(organizationId, {
    ...invitationsPage,
    // An answer to the last session says nothing in this one.
    setStatus: (message) => {
      if (!isOld) failed(message, failure);
    },
    failed: (err) => {
      failure = err;
      isOld = sessionToken !== token;
      if (!isOld) endedSession(err);
    },
  });
  if (made === null || sessionToken !== token) return;
  const link = linkOf(made);
  invitedLink.textContent = link;
  invitedOpen.href = link;
  byId<HTMLSpanElement>("invited-until").textContent = localTime(made.expires_at);
  invited.hidden = false;
  invited.scrollIntoView({ block: "center" });
  inviteForm.reset();
  if (await loadInvitations()) setStatus("Made an invitation. Its link is below");
}

async function load(): Promise<void> {
  const token = sessionToken;
  try {
    const status = await serverRequest<ServerStatus>("/api/v1/operator/status", {}, token);
    if (sessionToken !== token) return;
    show(status);
    if ((await loadModerators()) && (await loadInvitations())) setStatus("This is how the server is doing now");
  } catch (err) {
    if (sessionToken !== token) return;
    // Old numbers would look like the present ones.
    fields.replaceChildren();
    if (err instanceof HttpError && err.status === 401) setSession(null);
    setStatusInView(reportFailure("load_server_status", err), true);
  }
}

async function signIn(): Promise<void> {
  const typed = password.value;
  if (looksLikeVigilKey(typed)) {
    password.value = "";
    showProblem(banner, form, "That is a signing key, not your password. It was not sent.", password);
    return;
  }
  await signInAs(nameInput.value.trim(), typed);
}

async function signInAs(name: string, typed: string): Promise<void> {
  try {
    const { token } = await serverRequest<{ token: string }>(
      "/api/v1/operator/login",
      { method: "POST", body: JSON.stringify({ name, password: typed }) },
      null
    );
    setSession(token);
  } catch (err) {
    showProblem(banner, form, reportFailure("operator_sign_in", err));
    return;
  }
  await load();
}

// Nobody is signed in yet, and the setup token stands in for a session.
async function setUp(): Promise<void> {
  const input = (field: string) => byId<HTMLInputElement>(`setup-${field}`);
  const entered = {
    token: input("token").value,
    name: input("name").value,
    password: input("password").value,
    repeated: input("repeated").value,
  };
  const name = await createOperator(entered, {
    request: (path, init) => serverRequest(path, init, null),
    setStatus: (message, _isError, field) => showProblem(banner, setupForm, message, field && input(field)),
  });
  for (const field of ["token", "name", "password", "repeated"]) {
    if (looksLikeVigilKey(input(field).value)) input(field).value = "";
  }
  if (name === null) return;
  setupForm.reset();
  setupBox.open = false;
  // If signing in fails, the form for it is there with the name in it.
  nameInput.value = name;
  await signInAs(name, entered.password);
}

// The link is shown once and kept nowhere else.
async function addOrganization(): Promise<void> {
  const token = sessionToken;
  forgetOrganizationLink();
  try {
    const { id, invitation } = await serverRequest<{ id: string; invitation: NewInvitation }>(
      "/api/v1/operator/organizations",
      { method: "POST", body: JSON.stringify({ display_name: organizationName.value.trim() }) },
      token
    );
    if (sessionToken !== token) return;
    organizationLink.textContent = linkOf(invitation);
    byId<HTMLElement>("organization-id").textContent = id;
    byId<HTMLSpanElement>("organization-expires").textContent = localTime(invitation.expires_at);
    created.hidden = false;
    organizationForm.reset();
    if (await loadInvitations()) setStatus("Added the organization. The link for its first moderator is below");
  } catch (err) {
    if (sessionToken !== token) return;
    if (err instanceof HttpError && err.status === 401) setSession(null);
    showProblem(banner, organizationForm, reportFailure("add_organization", err));
  }
}

// The session ends on the server first. If that fails, the token still works, so the page keeps it.
async function signOut(): Promise<void> {
  try {
    await serverRequest("/api/v1/operator/logout", { method: "POST" }, sessionToken);
  } catch (err) {
    if (!(err instanceof HttpError && err.status === 401)) {
      setStatusInView(reportFailure("sign_out", err), true);
      return;
    }
  }
  setSession(null);
  setStatus("Signed out");
}

let signingIn = false;
form.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (signingIn) return;
  signingIn = true;
  void signIn().finally(() => {
    signingIn = false;
  });
});
let inviting = false;
inviteForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (inviting) return;
  inviting = true;
  void makeInvitation(inviteOrganization.value, (message, err) => {
    // The server knows no organization with this ID.
    const isUnknown = err instanceof HttpError && err.status === 404;
    showProblem(banner, inviteForm, message, isUnknown ? inviteOrganization : null);
  }).finally(() => {
    inviting = false;
  });
});
function copyOnClick(id: string, link: HTMLElement, result: HTMLElement): void {
  byId<HTMLButtonElement>(id).addEventListener("click", () => {
    void copyText(link, "Copied the link.", (message) => {
      result.textContent = message;
    });
  });
}
copyOnClick("invited-copy", invitedLink, invitedCopied);
copyOnClick("organization-copy", organizationLink, organizationCopied);
byId<HTMLButtonElement>("first-invitation").addEventListener("click", () => {
  if (inviting) return;
  inviting = true;
  void makeInvitation("", (message) => setStatusInView(message, true)).finally(() => {
    inviting = false;
  });
});
let settingUp = false;
setupForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (settingUp) return;
  settingUp = true;
  void setUp().finally(() => {
    settingUp = false;
  });
});
let adding = false;
organizationForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (adding) return;
  adding = true;
  void addOrganization().finally(() => {
    adding = false;
  });
});
byId<HTMLDivElement>("operator-actions").append(button("Check Again", load), button("Sign Out", signOut));
setSession(sessionToken);
if (sessionToken === null) {
  setStatus("Sign in to see how the server is doing");
} else {
  void load();
}
keepKeysOut(nameInput, password, () =>
  setStatus("A signing key was in the sign-in form. It was taken out and not sent. Use your name and password.", true)
);
