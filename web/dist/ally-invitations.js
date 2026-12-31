// Invitations to help one person, from a primary ally or from the person: makes the link, and takes it back.
import { invitationLink } from "./accept-invitation.js";
import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { localTime, roleLabel } from "./readable.js";
function pathOf(personId) {
    return `/api/v1/mod/users/${encodeURIComponent(personId)}/invitations`;
}
function ownPathOf(userId) {
    return `/api/v1/user/${encodeURIComponent(userId)}/invitations`;
}
/** Makes an invitation. Its secret is in no later answer. Returns null if none was made. */
export async function inviteAlly(person, name, role, page) {
    const invitedName = name.trim();
    if (!person || invitedName === "") {
        page.setStatus("Choose for whom the invitation is, and enter the name of the one you invite.", true, person ? "invited_name" : "invite_person");
        return null;
    }
    try {
        return await page.request(pathOf(person.id), {
            method: "POST",
            body: JSON.stringify({ invited_name: invitedName, role }),
        });
    }
    catch (err) {
        page.setStatus(reportFailure("invite_ally", err), true);
        return null;
    }
}
/** Makes an invitation of the person themselves. There is no role to choose. Returns null if none was made. */
export async function inviteForMyself(userId, name, page) {
    const invitedName = name.trim();
    if (userId === null || invitedName === "") {
        page.setStatus("Sign in with a code from your ally, and enter the name of the one you invite.", true, "own_invited_name");
        return null;
    }
    try {
        return await page.request(ownPathOf(userId), {
            method: "POST",
            body: JSON.stringify({ invited_name: invitedName }),
        });
    }
    catch (err) {
        page.setStatus(reportFailure("invite_own_ally", err), true);
        return null;
    }
}
/** Returns whether the invitation was taken back. */
export async function takeBackAlly(personId, invitation, page, isOwn = false) {
    const question = `Take back the invitation for ${invitation.invited_name}?\n\nThe link stops working. You can make a new one at any time.`;
    if (!page.confirm(question))
        return false;
    try {
        const path = isOwn ? ownPathOf(personId) : pathOf(personId);
        await page.request(`${path}/${encodeURIComponent(invitation.id)}`, { method: "DELETE" });
    }
    catch (err) {
        page.setStatus(reportFailure(isOwn ? "take_back_own_invitation" : "take_back_ally_invitation", err), true);
        return false;
    }
    page.setStatus(`Took back the invitation for ${invitation.invited_name}. The link does not work any more`);
    return true;
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
export function setupAllyInvitations(page) {
    const inviteForm = find("invite-ally-form");
    const person = find("invite-ally-person");
    const name = find("invite-ally-name");
    const role = find("invite-ally-role");
    const submit = find("invite-ally-submit-btn");
    const made = find("invited-ally");
    const link = find("invited-ally-link");
    const list = find("ally-invitations");
    let users = [];
    let moderatorId = null;
    // Changes with the session, so that an answer to the last one shows nothing in the next.
    let session = 0;
    let latestLoad = 0;
    function forgetLink() {
        made.hidden = true;
        link.textContent = "";
    }
    function clear() {
        session++;
        latestLoad++;
        moderatorId = null;
        inviteForm.reset();
        forgetLink();
    }
    function say(text) {
        list.replaceChildren(textEl("p", text, "muted"));
    }
    function row(personId, invitation) {
        const line = textEl("div", "", "card-row held-row");
        const who = document.createElement("div");
        who.append(textEl("strong", invitation.invited_name), textEl("div", invitation.invited_by === null
            ? `Invited by the person themselves. Can only watch until a primary ally approves them. Works until ${localTime(invitation.expires_at)}`
            : `${roleLabel(invitation.role)}. Invited by ${invitation.invited_by}. Works until ${localTime(invitation.expires_at)}`, "muted"));
        const end = button("Take Back", async () => {
            const startedIn = session;
            const taken = await takeBackAlly(personId, invitation, thisSession());
            if (!taken || startedIn !== session)
                return;
            // The link on the page may be the one that stopped working.
            forgetLink();
            await load();
        });
        end.setAttribute("aria-label", `Take back the invitation for ${invitation.invited_name}`);
        const actions = textEl("div", "", "actions");
        actions.append(end);
        line.append(who, actions);
        return line;
    }
    async function load() {
        const thisLoad = ++latestLoad;
        const personId = person.value;
        submit.disabled = personId === "";
        if (personId === "") {
            say("You can invite somebody once you are the primary ally of a person.");
            return;
        }
        say("Loading the open invitations…");
        try {
            const { invitations } = await page.request(pathOf(personId));
            if (thisLoad !== latestLoad)
                return;
            if (invitations.length === 0)
                say("There is no open invitation for this person.");
            else
                list.replaceChildren(...invitations.map((invitation) => row(personId, invitation)));
        }
        catch (err) {
            const failure = reportFailure("load_ally_invitations", err);
            if (thisLoad === latestLoad)
                say(failure);
        }
    }
    async function show(signedInId, known) {
        if (moderatorId !== null && moderatorId !== signedInId)
            clear();
        moderatorId = signedInId;
        users = known.filter((user) => user.role === "primary");
        const previous = person.value;
        const options = users.map(({ id, display_name }) => new Option(display_name, id));
        person.replaceChildren(...(options.length > 0 ? options : [new Option("You are nobody's primary ally", "")]));
        if (users.some(({ id }) => id === previous))
            person.value = previous;
        if (person.value !== previous)
            forgetLink();
        await load();
    }
    function showUnavailable() {
        latestLoad++;
        users = [];
        person.replaceChildren(new Option("Not loaded", ""));
        submit.disabled = true;
        say("Not loaded, so it is not known which invitations are open.");
    }
    /** The page for one action, which says nothing in a later session. */
    function thisSession() {
        const startedIn = session;
        return {
            ...page,
            setStatus: (message, isError, field) => {
                if (startedIn === session)
                    page.setStatus(message, isError, field);
            },
        };
    }
    // The link is shown once. The server has only a hash of its secret.
    async function submitInvitation() {
        const startedIn = session;
        forgetLink();
        submit.disabled = true;
        const chosen = users.find(({ id }) => id === person.value);
        const invitedName = name.value.trim();
        const invited = await inviteAlly(chosen, invitedName, role.value, thisSession());
        if (startedIn !== session)
            return;
        submit.disabled = person.value === "";
        if (!chosen || invited === null)
            return;
        link.textContent = invitationLink(invited.public_address ?? location.origin, invited.secret);
        find("invited-ally-names").textContent = `${invitedName}, to help ${chosen.display_name}`;
        find("invited-ally-until").textContent = localTime(invited.expires_at);
        made.hidden = false;
        name.value = "";
        page.setStatus(`Made an invitation for ${invitedName}. The link is under Other Moderators`);
        await load();
    }
    person.addEventListener("change", () => {
        forgetLink();
        void load();
    });
    return { inviteForm, show, showUnavailable, clear, submitInvitation };
}
/** The card of the person themselves. `ownAlliesHtml` draws the list with its buttons. */
export function setupOwnInvitations(page) {
    const form = find("user-invite-form");
    const name = find("user-invite-name");
    const submit = find("user-invite-btn");
    const made = find("user-invited");
    const link = find("user-invited-link");
    const list = find("user-allies");
    let userId = null;
    /** The link does not stay on the page for the next person who signs in. */
    function forgetLink() {
        made.hidden = true;
        link.textContent = "";
    }
    function show(user) {
        if (user !== userId) {
            forgetLink();
            form.reset();
        }
        userId = user;
        submit.disabled = false;
    }
    function showUnavailable() {
        userId = null;
        forgetLink();
        form.reset();
        submit.disabled = true;
    }
    // The link is shown once. The server has only a hash of its secret.
    async function submitInvitation() {
        const startedFor = userId;
        forgetLink();
        submit.disabled = true;
        const invitedName = name.value.trim();
        const invited = await inviteForMyself(startedFor, invitedName, page);
        if (startedFor !== userId)
            return;
        submit.disabled = userId === null;
        if (startedFor === null || invited === null)
            return;
        link.textContent = invitationLink(invited.public_address ?? location.origin, invited.secret);
        find("user-invited-name").textContent = invitedName;
        find("user-invited-until").textContent = localTime(invited.expires_at);
        made.hidden = false;
        name.value = "";
        await page.reload(startedFor, `Made an invitation for ${invitedName}. The link is under Who Helps You`);
    }
    list.addEventListener("click", (ev) => {
        const pressed = ev.target instanceof Element ? ev.target.closest("[data-own-invitation]") : null;
        const startedFor = userId;
        if (!pressed || pressed.disabled || startedFor === null)
            return;
        const { ownInvitation = "", invitedName = "" } = pressed.dataset;
        pressed.disabled = true;
        void takeBackAlly(startedFor, { id: ownInvitation, invited_name: invitedName }, page, true).then(async (taken) => {
            pressed.disabled = false;
            if (!taken || startedFor !== userId)
                return;
            // The link on the page may be the one that stopped working.
            forgetLink();
            await page.reload(startedFor, `Took back the invitation for ${invitedName}. The link does not work any more`);
        });
    });
    return { form, show, showUnavailable, submitInvitation };
}
