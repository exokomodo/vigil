// Creates the first account of a server, or of an organization on it, with the token from whoever runs the server.
import { reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { SHORTEST_PASSWORD } from "./moderators.js";
const SIGNING_KEY = "That is your signing key, which nobody else may have. It was not sent. Enter the public key, and choose a password that is something else.";
// A token that the server made, or MIN_BOOTSTRAP_TOKEN_LEN in crates/vigil-server/src/bootstrap.rs.
const NOT_A_TOKEN = "The setup token has at least 32 letters, digits or signs, without spaces. Copy all of it from the message of the person who runs the server.";
const NOT_A_PUBLIC_KEY = "Your public key has 43 letters, digits, hyphens or underscores. You find it on the last step of creating your key.";
const BAD_PASSWORD = `The password needs at least ${SHORTEST_PASSWORD} characters, and it cannot be your email address.`;
const OTHER_PASSWORD = "The two passwords are not the same. Enter both again.";
function problemWith({ token, name, email, publicKey, password, repeated }) {
    if ([token, name, email, publicKey, password, repeated].some(looksLikeVigilKey))
        return SIGNING_KEY;
    if (!/^[\x21-\x7e]{32,}$/.test(token))
        return NOT_A_TOKEN;
    if (name === "")
        return "Enter your name.";
    if (!/^[A-Za-z0-9_-]{43}$/.test(publicKey))
        return NOT_A_PUBLIC_KEY;
    if ([...password].length < SHORTEST_PASSWORD || password.trim().toLowerCase() === email.toLowerCase()) {
        return BAD_PASSWORD;
    }
    return password === repeated ? null : OTHER_PASSWORD;
}
/** Creates the account, and returns whether the server did. The password cannot be changed, so it is entered twice. */
export async function createFirstAccount(entered, page) {
    const account = {
        ...entered,
        token: entered.token.trim(),
        name: entered.name.trim(),
        email: entered.email.trim(),
        publicKey: entered.publicKey.trim(),
    };
    const problem = problemWith(account);
    if (problem !== null) {
        page.setStatus(problem, true);
        return false;
    }
    try {
        await page.request("/api/v1/mod/register", {
            method: "POST",
            headers: { "X-Bootstrap-Token": account.token },
            body: JSON.stringify({
                email: account.email,
                display_name: account.name,
                password: account.password,
                signing_pk_b64: account.publicKey,
            }),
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
