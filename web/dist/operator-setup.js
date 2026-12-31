// Creates the account of whoever runs a new server, with the setup token of the server.
import { reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { OTHER_PASSWORD, SHORTEST_PASSWORD } from "./new-account.js";
const SIGNING_KEY = "That is a signing key, which has no place here. It was not sent.";
// A token that the server made, or MIN_BOOTSTRAP_TOKEN_LEN in crates/vigil-server/src/bootstrap.rs.
const NOT_A_TOKEN = "The setup token has at least 32 letters, digits or signs, without spaces. Copy all of it from the server.";
// MAX_NAME_LEN in crates/vigil-server/src/operators.rs.
const BAD_NAME = "The name has 1 to 64 letters, digits, dots, hyphens or underscores, without spaces.";
const BAD_PASSWORD = `The password needs at least ${SHORTEST_PASSWORD} characters, and it cannot be the name.`;
function problemWith(entered) {
    const { token, name, password, repeated } = entered;
    for (const field of ["token", "name", "password", "repeated"]) {
        if (looksLikeVigilKey(entered[field]))
            return { message: SIGNING_KEY, field };
    }
    if (!/^[\x21-\x7e]{32,}$/.test(token))
        return { message: NOT_A_TOKEN, field: "token" };
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(name))
        return { message: BAD_NAME, field: "name" };
    if ([...password].length < SHORTEST_PASSWORD || password.trim().toLowerCase() === name.toLowerCase()) {
        return { message: BAD_PASSWORD, field: "password" };
    }
    return password === repeated ? null : { message: OTHER_PASSWORD, field: "password" };
}
/** Creates the account. Returns the name that signs in to it, or null if there is no account. */
export async function createOperator(entered, page) {
    const token = entered.token.trim();
    const name = entered.name.trim();
    const problem = problemWith({ ...entered, token, name });
    if (problem !== null) {
        page.setStatus(problem.message, true, problem.field);
        return null;
    }
    try {
        await page.request("/api/v1/operator/register", {
            method: "POST",
            headers: { "X-Bootstrap-Token": token },
            body: JSON.stringify({ name, password: entered.password }),
        });
        return name;
    }
    catch (err) {
        page.setStatus(reportFailure("create_operator", err), true);
        return null;
    }
}
