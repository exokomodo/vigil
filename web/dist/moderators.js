// Shows who is there for a person, and gives them a role.
import { reportFailure } from "./failure-messages.js";
import { canModeratorAct, escapeHtml, localTime, namedHtml, roleBadgeHtml, roleLabel } from "./readable.js";
const NO_ID = "Choose a person, and enter the ID of the moderator. It starts with mod_.";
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
/** Who helps the person now, and who is invited to. */
export function ownAlliesHtml(allies, invited) {
    if (!allies || !invited) {
        return `<p class="muted">Unknown. Who helps you could not be loaded.</p>`;
    }
    const row = (name, role, text) => `<div class="card-row"><div><strong>${escapeHtml(name)}</strong><div class="muted">${escapeHtml(text)}</div></div>${roleBadgeHtml(role)}</div>`;
    const helping = allies.map((ally) => row(ally.display_name, ally.role, `Since ${localTime(ally.since_at)}`));
    const waiting = invited.map((one) => row(one.invited_name, one.role, `Invited by ${one.invited_by} on ${localTime(one.created_at)}, and has not accepted. The invitation ends on ${localTime(one.expires_at)}. They see nothing before they accept.`));
    return ((helping.join("") || `<p class="muted">Nobody is assigned to you as an ally.</p>`) +
        (waiting.length > 0 ? `<h3>Invited to Help You</h3>${waiting.join("")}` : ""));
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function setupModerators(page) {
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
    return { roleForm, show, showUnavailable, clear, submitRole };
}
