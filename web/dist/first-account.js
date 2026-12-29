// Creates the first account of a server, or of an organization on it, with the token from whoever runs the server.
import { reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { SIGNING_KEY, problemWith, registration, trimmed } from "./new-account.js";
// A token that the server made, or MIN_BOOTSTRAP_TOKEN_LEN in crates/vigil-server/src/bootstrap.rs.
const NOT_A_TOKEN = "The setup token has at least 32 letters, digits or signs, without spaces. Copy all of it from the message of the person who runs the server.";
function problemWithToken(token) {
    if (looksLikeVigilKey(token))
        return SIGNING_KEY;
    return /^[\x21-\x7e]{32,}$/.test(token) ? null : NOT_A_TOKEN;
}
/** Creates the account, and returns whether the server did. */
export async function createFirstAccount(entered, page) {
    const account = trimmed(entered);
    const token = entered.token.trim();
    const problem = problemWithToken(token) ?? problemWith(account);
    if (problem !== null) {
        page.setStatus(problem, true);
        return false;
    }
    try {
        await page.request("/api/v1/mod/register", {
            method: "POST",
            headers: { "X-Bootstrap-Token": token },
            body: JSON.stringify(registration(account)),
        });
    }
    catch (err) {
        page.setStatus(reportFailure("create_first_account", err), true);
        return false;
    }
    page.setStatus("Your account is ready. Sign in with your new password");
    return true;
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function setupFirstAccount(page, signInWith) {
    const box = find("first-account");
    const form = find("first-account-form");
    const input = (field) => find(`first-account-${field}`);
    const token = input("token");
    const name = input("name");
    const email = input("email");
    const publicKey = input("key");
    const password = input("password");
    const repeated = input("repeated");
    function showWhenSignedOut(signedIn) {
        box.hidden = signedIn;
        if (signedIn)
            form.reset();
    }
    async function submit() {
        const address = email.value.trim();
        const created = await createFirstAccount({
            token: token.value,
            name: name.value,
            email: address,
            publicKey: publicKey.value,
            password: password.value,
            repeated: repeated.value,
        }, page);
        for (const field of [token, name, email, publicKey, password, repeated]) {
            if (looksLikeVigilKey(field.value))
                field.value = "";
        }
        if (!created)
            return;
        form.reset();
        box.open = false;
        signInWith(address);
    }
    return { form, submit, showWhenSignedOut };
}
