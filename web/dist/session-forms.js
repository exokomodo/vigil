// Shows either the sign-in controls or the active session controls of each console view, and empties a view whose
// session is over.
/** What stands where a code will be. */
export const NO_CODE = "—";
/**
 * Empties every form of a view whose session is over, and every code that was made for it. A form with
 * `data-outlives-session` holds a note that the same ally finds again. What a section draws itself, its `clear` takes away.
 */
export function emptyView(view) {
    view.querySelectorAll("form:not([data-outlives-session])").forEach((form) => form.reset());
    view.querySelectorAll("code[id]").forEach((code) => {
        code.textContent = NO_CODE;
    });
}
/** Calls `ended` when another tab takes the session under `key` out of this browser, also while this page was left. */
export function onSessionGone(key, ended) {
    window.addEventListener("storage", (ev) => {
        if (ev.newValue === null && (ev.key === key || ev.key === null))
            ended();
    });
    // A page that comes back with the Back button heard nothing in the meantime.
    window.addEventListener("pageshow", (ev) => {
        if (ev.persisted && localStorage.getItem(key) === null)
            ended();
    });
}
// Removing the moderator form after sign-in lets Firefox and Chromium offer to save the password.
// Clear the detached password input afterwards so the secret does not stay in memory during the session.
export function syncModeratorSession(controls, formNode, signedIn) {
    controls.session.hidden = !signedIn;
    if (signedIn) {
        if (controls.form.isConnected) {
            controls.form.remove();
        }
        controls.password.value = "";
    }
    else if (!controls.form.isConnected) {
        controls.form.reset();
        (controls.next ?? controls.session).before(formNode);
    }
}
// User sign-in uses a one-time code that password managers must not save, so hiding the form and the
// manual user-ID lookup keeps the input nodes connected while clearing the typed code.
export function syncUserSession(controls, signedIn) {
    controls.session.hidden = !signedIn;
    controls.form.hidden = signedIn;
    controls.idBox.hidden = signedIn;
    if (signedIn) {
        controls.code.value = "";
        controls.idBox.open = false;
    }
}
