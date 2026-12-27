// The page of whoever runs the server. Its session is not a moderator's: it has its own accounts and routes, and
// this page never reads or writes the entry in which the console keeps a moderator's session.
import { button, textEl } from "./elements.js";
import { HttpError, reportFailure } from "./failure-messages.js";
import { keepKeysOut, looksLikeVigilKey } from "./key-text.js";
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
function setSession(token) {
    sessionToken = token;
    forgetSetupToken();
    if (token === null) {
        sessionStorage.removeItem(TOKEN_KEY);
        fields.replaceChildren();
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
async function load() {
    const token = sessionToken;
    try {
        const status = await serverRequest("/api/v1/operator/status", {}, token);
        if (sessionToken !== token)
            return;
        show(status);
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
        const { setup_token, expires_at } = await serverRequest("/api/v1/operator/organizations", { method: "POST", body: JSON.stringify({ display_name: organizationName.value.trim() }) }, token);
        if (sessionToken !== token)
            return;
        setupToken.textContent = setup_token;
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
