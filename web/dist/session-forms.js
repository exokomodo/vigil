// Shows either the sign-in controls or the active session controls of each console view.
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
