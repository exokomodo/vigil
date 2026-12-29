// Invitations from a primary ally: makes the link for somebody who is to help one person, and takes it back.
import { invitationLink } from "./accept-invitation.js";
import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { localTime, roleLabel } from "./readable.js";
function pathOf(personId) {
    return `/api/v1/mod/users/${encodeURIComponent(personId)}/invitations`;
}
/** Makes an invitation. Its secret is in no later answer. Returns null if none was made. */
export async function inviteAlly(person, name, role, page) {
    const invitedName = name.trim();
    if (!person || invitedName === "") {
        page.setStatus("Choose for whom the invitation is, and enter the name of the one you invite.", true);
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
/** Returns whether the invitation was taken back. */
export async function takeBackAlly(personId, invitation, page) {
    const question = `Take back the invitation for ${invitation.invited_name}?\n\nThe link stops working. You can make a new one at any time.`;
    if (!page.confirm(question))
        return false;
    try {
        await page.request(`${pathOf(personId)}/${encodeURIComponent(invitation.id)}`, { method: "DELETE" });
    }
    catch (err) {
        page.setStatus(reportFailure("take_back_ally_invitation", err), true);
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
        who.append(textEl("strong", invitation.invited_name), textEl("div", `${roleLabel(invitation.role)}. Invited by ${invitation.invited_by}. Works until ${localTime(invitation.expires_at)}`, "muted"));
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
            setStatus: (message, isError) => {
                if (startedIn === session)
                    page.setStatus(message, isError);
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
        page.setStatus(`Made an invitation for ${invitedName}. The link is below the form`);
        await load();
    }
    person.addEventListener("change", () => {
        forgetLink();
        void load();
    });
    return { inviteForm, show, showUnavailable, clear, submitInvitation };
}
