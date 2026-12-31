// The page that an invitation leads to. It holds no session, and keeps the secret of the link only while it is open.
import { acceptInvitation, secretIn } from "./accept-invitation.js";
import { copyText } from "./copy-text.js";
import { HttpError } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { serverRequest } from "./server-request.js";
import { showProblem, showStatus } from "./status.js";
function byId(id) {
    const el = document.getElementById(id);
    if (!el) {
        throw new Error(`Missing required element #${id}`);
    }
    return el;
}
const banner = byId("invitation-status");
const form = byId("invitation-form");
const done = byId("invitation-done");
const moderatorId = byId("invitation-moderator");
const fields = {
    name: byId("invitation-name"),
    publicKey: byId("invitation-key"),
    email: byId("invitation-email"),
    password: byId("invitation-password"),
    repeated: byId("invitation-repeated"),
};
let secret = null;
function setStatus(message, isError = false) {
    showStatus(banner, message, isError);
}
function openLink() {
    const found = secretIn(location.hash);
    // Out of the address, so that it is not in the history, a bookmark or a picture of the screen.
    if (location.hash !== "")
        history.replaceState(null, "", location.pathname);
    if (found !== null)
        secret = found;
    form.hidden = secret === null;
    if (secret === null) {
        setStatus("This page needs the link from your invitation. Open the link again, or copy all of it.", true);
    }
    else {
        done.hidden = true;
        setStatus("You are invited to be a moderator. Create your account below");
    }
}
async function submit() {
    if (secret === null)
        return;
    const accepted = await acceptInvitation(secret, {
        name: fields.name.value,
        email: fields.email.value,
        publicKey: fields.publicKey.value,
        password: fields.password.value,
        repeated: fields.repeated.value,
    }, {
        request: (path, init) => serverRequest(path, init, null),
        setStatus: (message, isError, field) => isError ? showProblem(banner, form, message, field && fields[field]) : setStatus(message),
        failed: (err) => {
            if (!(err instanceof HttpError && err.status === 401))
                return;
            secret = null;
            form.reset();
            form.hidden = true;
        },
    });
    for (const field of Object.values(fields)) {
        if (looksLikeVigilKey(field.value))
            field.value = "";
    }
    if (accepted === null)
        return;
    secret = null;
    form.reset();
    form.hidden = true;
    moderatorId.textContent = accepted.moderator_id;
    byId("invitation-no-role").hidden = accepted.has_role;
    byId("invitation-has-role").hidden = !accepted.has_role || accepted.awaits_approval;
    byId("invitation-awaits-approval").hidden = !accepted.awaits_approval;
    done.hidden = false;
    done.querySelector("h2")?.focus();
}
byId("invitation-copy").addEventListener("click", () => {
    void copyText(moderatorId, "Copied your ID", setStatus);
});
let sending = false;
form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (sending)
        return;
    sending = true;
    void submit().finally(() => {
        sending = false;
    });
});
// Another link that is opened in the same tab changes only the part after the `#`, which loads nothing.
window.addEventListener("hashchange", openLink);
openLink();
