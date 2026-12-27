// Registers other moderators, shows who is there for a person, and gives them a role.
import { reportFailure } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { canModeratorAct, escapeHtml, namedHtml, roleBadgeHtml, roleLabel } from "./readable.js";
// MIN_PASSWORD_CHARS in crates/vigil-server/src/login.rs.
export const SHORTEST_PASSWORD = 15;
const SIGNING_KEY = "That is a signing key, which nobody else may have. It was not sent. Ask for the public key instead, and if somebody sent you their signing key, they have to create a new one.";
const NOT_A_PUBLIC_KEY = "The public key has 43 letters, digits, hyphens or underscores. The other person finds it on the last step of creating their key.";
const BAD_PASSWORD = `The password needs at least ${SHORTEST_PASSWORD} characters, and it cannot be the email address.`;
const NO_ID = "Choose a person, and enter the ID of the moderator. It starts with mod_.";
/** Registers an account, and returns its ID. It gives access to nobody's record. */
export async function registerModerator({ name, email, publicKey, password }, page) {
    const displayName = name.trim();
    const address = email.trim();
    const key = publicKey.trim();
    let problem = null;
    if (looksLikeVigilKey(key) || looksLikeVigilKey(password))
        problem = SIGNING_KEY;
    else if (displayName === "")
        problem = "Enter the name of the new moderator.";
    else if (!/^[A-Za-z0-9_-]{43}$/.test(key))
        problem = NOT_A_PUBLIC_KEY;
    else if ([...password].length < SHORTEST_PASSWORD || password.trim().toLowerCase() === address.toLowerCase()) {
        problem = BAD_PASSWORD;
    }
    if (problem !== null) {
        page.setStatus(problem, true);
        return null;
    }
    try {
        const { moderator } = await page.request("/api/v1/mod/register", {
            method: "POST",
            body: JSON.stringify({ email: address, display_name: displayName, password, signing_pk_b64: key }),
        });
        page.setStatus(`Registered ${displayName}. They can sign in, and see nobody yet. Now give them a role`);
        return moderator.id;
    }
    catch (err) {
        page.setStatus(reportFailure("register_moderator", err), true);
        return null;
    }
}
/** Gives a moderator a role for a person. Asks first if they have another one, because that takes something away. */
export async function giveRole(person, moderatorId, role, assigned, page) {
    const id = moderatorId.trim();
    if (!person || !/^mod_[A-Za-z0-9_-]+$/.test(id)) {
        page.setStatus(NO_ID, true);
        return false;
    }
    const current = assigned.find(({ moderator_id }) => moderator_id === id);
    const name = current?.display_name ?? id;
    if (current &&
        current.role !== role &&
        !page.confirm(`Change ${name} from ${roleLabel(current.role)} to ${roleLabel(role)} for ${person.display_name}?`)) {
        return false;
    }
    try {
        await page.request("/api/v1/mod/assignments", {
            method: "POST",
            body: JSON.stringify({ moderator_id: id, user_id: person.id, role }),
        });
    }
    catch (err) {
        page.setStatus(reportFailure("give_role", err), true);
        return false;
    }
    await page.reload(`${name} is now ${roleLabel(role)} for ${person.display_name}`);
    return true;
}
export function moderatorsHtml(assigned) {
    return assigned
        .map(({ moderator_id, display_name, role }) => `<div class="card-row"><div>${namedHtml(display_name, moderator_id)}</div>${roleBadgeHtml(role)}</div>`)
        .join("");
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function setupModerators(page) {
    const registerForm = find("moderator-form");
    const name = find("moderator-name");
    const email = find("moderator-email");
    const publicKey = find("moderator-key");
    const password = find("moderator-password");
    const registerButton = find("moderator-submit-btn");
    const roleForm = find("role-form");
    const person = find("role-person");
    const moderator = find("role-moderator");
    const role = find("role-choice");
    const roleButton = find("role-submit-btn");
    const list = find("role-list");
    let users = [];
    let assigned = [];
    let moderatorId = null;
    // Changes with the session, so that an answer to the last one shows nothing in the next.
    let session = 0;
    let latestLoad = 0;
    function clear() {
        session++;
        moderatorId = null;
        registerForm.reset();
        roleForm.reset();
    }
    function say(text) {
        assigned = [];
        roleButton.disabled = true;
        list.innerHTML = `<p class="muted">${escapeHtml(text)}</p>`;
    }
    /** Loads who is there for the chosen person. A role can be given only once that is known. */
    async function load() {
        const thisLoad = ++latestLoad;
        const chosen = users.find(({ id }) => id === person.value);
        if (!chosen) {
            say("Add a person first.");
            return;
        }
        say("Loading who is there for this person…");
        try {
            const path = `/api/v1/mod/users/${encodeURIComponent(chosen.id)}/moderators`;
            const loaded = await page.request(path);
            if (thisLoad !== latestLoad)
                return;
            assigned = loaded;
            list.innerHTML = moderatorsHtml(loaded);
            roleButton.disabled = !canModeratorAct(chosen.role);
        }
        catch (err) {
            const failure = reportFailure("load_moderators", err);
            if (thisLoad === latestLoad)
                say(failure);
        }
    }
    async function show(signedInId, known) {
        if (moderatorId !== null && moderatorId !== signedInId)
            clear();
        moderatorId = signedInId;
        users = known;
        registerButton.disabled = false;
        const previous = person.value;
        const options = users.map(({ id, display_name }) => new Option(display_name, id));
        person.replaceChildren(...(options.length > 0 ? options : [new Option("Add a person first", "")]));
        if (users.some(({ id }) => id === previous))
            person.value = previous;
        await load();
    }
    function showUnavailable() {
        latestLoad++;
        users = [];
        registerButton.disabled = true;
        person.replaceChildren(new Option("Not loaded", ""));
        say("Not loaded, so it is not known who is there for this person.");
    }
    /** The page for one action, which says and loads nothing in a later session. */
    function thisSession() {
        const startedIn = session;
        return {
            ...page,
            setStatus: (message, isError) => {
                if (startedIn === session)
                    page.setStatus(message, isError);
            },
            reload: async (notice) => {
                if (startedIn === session)
                    await page.reload(notice);
            },
        };
    }
    async function submitRegister() {
        const startedIn = session;
        registerButton.disabled = true;
        const id = await registerModerator({ name: name.value, email: email.value, publicKey: publicKey.value, password: password.value }, thisSession());
        if (startedIn !== session)
            return;
        registerButton.disabled = false;
        if (looksLikeVigilKey(publicKey.value))
            publicKey.value = "";
        if (looksLikeVigilKey(password.value))
            password.value = "";
        if (id === null)
            return;
        registerForm.reset();
        moderator.value = id;
        moderator.focus();
    }
    async function submitRole() {
        const startedIn = session;
        roleButton.disabled = true;
        const chosen = users.find(({ id }) => id === person.value);
        const given = await giveRole(chosen, moderator.value, role.value, assigned, thisSession());
        if (startedIn !== session)
            return;
        if (given)
            moderator.value = "";
        else
            roleButton.disabled = !canModeratorAct(chosen?.role);
    }
    person.addEventListener("change", () => void load());
    return { registerForm, roleForm, show, showUnavailable, clear, submitRegister, submitRole };
}
