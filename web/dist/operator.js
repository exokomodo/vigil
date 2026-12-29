// The page of whoever runs the server. Its session is not a moderator's: it has its own accounts and routes, and
// this page never reads or writes the entry in which the console keeps a moderator's session.
import { button, textEl } from "./elements.js";
import { HttpError, reportFailure } from "./failure-messages.js";
import { keepKeysOut, looksLikeVigilKey } from "./key-text.js";
import { invitationLink } from "./accept-invitation.js";
import { invite, takeBack } from "./operator-invitations.js";
import { switchSignIn } from "./operator-moderators.js";
import { statusLines } from "./operator-status.js";
import { localTime } from "./readable.js";
import { serverRequest } from "./server-request.js";
import { syncModeratorSession } from "./session-forms.js";
import { showStatus } from "./status.js";
// Kept for this tab only.
const TOKEN_KEY = "vigil_operator_token";
let sessionToken = sessionStorage.getItem(TOKEN_KEY);
function byId(id) {
    const el = document.getElementById(id);
    if (!el) {
        throw new Error(`Missing required element #${id}`);
    }
    return el;
}
const banner = byId("operator-status");
const form = byId("operator-form");
const nameInput = byId("operator-name");
const password = byId("operator-password");
const session = byId("operator-session");
const fields = byId("operator-fields");
const moderators = byId("moderator-accounts");
const invitations = byId("invitations");
const inviteForm = byId("invite-form");
const inviteOrganization = byId("invite-organization");
const invited = byId("invited");
const invitedLink = byId("invited-link");
const organizationForm = byId("organization-form");
const organizationName = byId("organization-name");
const created = byId("organization-created");
const setupToken = byId("organization-token");
function setStatus(message, isError = false) {
    showStatus(banner, message, isError);
}
function forgetSetupToken() {
    created.hidden = true;
    setupToken.textContent = "";
}
function forgetLink() {
    invited.hidden = true;
    invitedLink.textContent = "";
}
function setSession(token) {
    sessionToken = token;
    forgetSetupToken();
    forgetLink();
    if (token === null) {
        sessionStorage.removeItem(TOKEN_KEY);
        fields.replaceChildren();
        moderators.replaceChildren();
        invitations.replaceChildren();
    }
    else {
        sessionStorage.setItem(TOKEN_KEY, token);
    }
    syncModeratorSession({ form, password, session }, form, token !== null);
}
function show(status) {
    fields.replaceChildren(...statusLines(status).map(({ label, text, badge }) => {
        const row = document.createElement("div");
        const value = document.createElement("dd");
        if (badge)
            value.append(textEl("span", badge.word, `badge badge-${badge.tone}`), " ");
        value.append(text);
        row.append(textEl("dt", label), value);
        return row;
    }));
}
function showModerators(accounts) {
    if (accounts.length === 0) {
        moderators.replaceChildren(textEl("p", "Nobody has an account as a moderator.", "muted"));
        return;
    }
    moderators.replaceChildren(...accounts.map((account) => {
        const row = textEl("div", "", "card-row held-row");
        const who = document.createElement("div");
        who.append(textEl("strong", account.display_name), textEl("div", account.email, "muted"));
        const actions = textEl("div", "", "actions");
        const change = button(account.sign_in_on ? "Turn Off" : "Turn On", () => switchSignIn(account, {
            request: (path, init) => serverRequest(path, init ?? {}, sessionToken),
            confirm: (question) => window.confirm(question),
            setStatus,
            reload: loadModerators,
            failed: endedSession,
        }));
        // The buttons look alike, so each says whose it is to somebody who cannot see the row.
        change.setAttribute("aria-label", `${account.sign_in_on ? "Turn off" : "Turn on"} the sign-in of ${account.display_name}, ${account.email}`);
        actions.append(account.sign_in_on
            ? textEl("span", "Sign-in on", "badge badge-ok")
            : textEl("span", "Sign-in off", "badge badge-bad"), change);
        row.append(who, actions);
        return row;
    }));
}
function endedSession(err) {
    if (err instanceof HttpError && err.status === 401)
        setSession(null);
}
async function loadModerators() {
    const token = sessionToken;
    try {
        const answer = await serverRequest("/api/v1/operator/moderators", {}, token);
        if (sessionToken !== token)
            return false;
        showModerators(answer.moderators);
        return true;
    }
    catch (err) {
        if (sessionToken !== token)
            return false;
        const failure = reportFailure("load_moderator_accounts", err);
        // An old list could show a sign-in as on that is off.
        moderators.replaceChildren(textEl("p", "It is unknown who has an account, because the list could not be loaded."));
        endedSession(err);
        setStatus(failure, true);
        return false;
    }
}
const invitationsPage = {
    request: (path, init) => serverRequest(path, init ?? {}, sessionToken),
    confirm: (question) => window.confirm(question),
    setStatus,
    reload: loadInvitations,
    failed: endedSession,
};
function showInvitations(open) {
    if (open.length === 0) {
        invitations.replaceChildren(textEl("p", "There is no open invitation.", "muted"));
        return;
    }
    invitations.replaceChildren(...open.map((invitation) => {
        const row = textEl("div", "", "card-row held-row");
        const when = document.createElement("div");
        const made = localTime(invitation.created_at);
        when.append(textEl("strong", `Made ${made}`), textEl("div", `Works until ${localTime(invitation.expires_at)}`, "muted"));
        const end = button("Take Back", async () => {
            // The link on the page may be the one that stops working.
            if (await takeBack(invitation, invitationsPage))
                forgetLink();
        });
        end.setAttribute("aria-label", `Take back the invitation made ${made}`);
        const actions = textEl("div", "", "actions");
        actions.append(end);
        row.append(when, actions);
        return row;
    }));
}
async function loadInvitations() {
    const token = sessionToken;
    try {
        const answer = await serverRequest("/api/v1/operator/invitations", {}, token);
        if (sessionToken !== token)
            return false;
        showInvitations(answer.invitations);
        return true;
    }
    catch (err) {
        if (sessionToken !== token)
            return false;
        const failure = reportFailure("load_invitations", err);
        invitations.replaceChildren(textEl("p", "It is unknown which invitations are open, because the list could not be loaded."));
        endedSession(err);
        setStatus(failure, true);
        return false;
    }
}
// The link is shown once. The server has only a hash of its secret.
async function makeInvitation() {
    const token = sessionToken;
    forgetLink();
    const made = await invite(inviteOrganization.value, {
        ...invitationsPage,
        // An answer to the last session says nothing in this one.
        setStatus: (message, isError) => {
            if (sessionToken === token)
                setStatus(message, isError);
        },
        failed: (err) => {
            if (sessionToken === token)
                endedSession(err);
        },
    });
    if (made === null || sessionToken !== token)
        return;
    invitedLink.textContent = invitationLink(made.public_address ?? location.origin, made.secret);
    byId("invited-until").textContent = localTime(made.expires_at);
    invited.hidden = false;
    inviteForm.reset();
    if (await loadInvitations())
        setStatus("Made an invitation. Its link is below");
}
async function load() {
    const token = sessionToken;
    try {
        const status = await serverRequest("/api/v1/operator/status", {}, token);
        if (sessionToken !== token)
            return;
        show(status);
        if ((await loadModerators()) && (await loadInvitations()))
            setStatus("This is how the server is doing now");
    }
    catch (err) {
        if (sessionToken !== token)
            return;
        // Old numbers would look like the present ones.
        fields.replaceChildren();
        if (err instanceof HttpError && err.status === 401)
            setSession(null);
        setStatus(reportFailure("load_server_status", err), true);
    }
}
async function signIn() {
    const typed = password.value;
    if (looksLikeVigilKey(typed)) {
        password.value = "";
        setStatus("That is a signing key, not your password. It was not sent.", true);
        return;
    }
    try {
        const { token } = await serverRequest("/api/v1/operator/login", { method: "POST", body: JSON.stringify({ name: nameInput.value.trim(), password: typed }) }, null);
        setSession(token);
    }
    catch (err) {
        setStatus(reportFailure("operator_sign_in", err), true);
        return;
    }
    await load();
}
// The token is shown once and kept nowhere else.
async function addOrganization() {
    const token = sessionToken;
    forgetSetupToken();
    try {
        const { id, setup_token, expires_at } = await serverRequest("/api/v1/operator/organizations", { method: "POST", body: JSON.stringify({ display_name: organizationName.value.trim() }) }, token);
        if (sessionToken !== token)
            return;
        setupToken.textContent = setup_token;
        byId("organization-id").textContent = id;
        byId("organization-expires").textContent = localTime(expires_at);
        created.hidden = false;
        organizationForm.reset();
        setStatus("Added the organization. Its setup token is below");
    }
    catch (err) {
        if (sessionToken !== token)
            return;
        if (err instanceof HttpError && err.status === 401)
            setSession(null);
        setStatus(reportFailure("add_organization", err), true);
    }
}
// The session ends on the server first. If that fails, the token still works, so the page keeps it.
async function signOut() {
    try {
        await serverRequest("/api/v1/operator/logout", { method: "POST" }, sessionToken);
    }
    catch (err) {
        if (!(err instanceof HttpError && err.status === 401)) {
            setStatus(reportFailure("sign_out", err), true);
            return;
        }
    }
    setSession(null);
    setStatus("Signed out");
}
let signingIn = false;
form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (signingIn)
        return;
    signingIn = true;
    void signIn().finally(() => {
        signingIn = false;
    });
});
let inviting = false;
inviteForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (inviting)
        return;
    inviting = true;
    void makeInvitation().finally(() => {
        inviting = false;
    });
});
let adding = false;
organizationForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (adding)
        return;
    adding = true;
    void addOrganization().finally(() => {
        adding = false;
    });
});
byId("operator-actions").append(button("Check Again", load), button("Sign Out", signOut));
setSession(sessionToken);
if (sessionToken === null) {
    setStatus("Sign in to see how the server is doing");
}
else {
    void load();
}
keepKeysOut(nameInput, password, () => setStatus("A signing key was in the sign-in form. It was taken out and not sent. Use your name and password.", true));
