// Invitations for whoever runs the server: makes one and takes it back. Nothing here says who used one.
import { reportFailure } from "./failure-messages.js";
import { localTime } from "./readable.js";
const PATH = "/api/v1/operator/invitations";
/** Makes an invitation. Its secret is in no later answer. Returns null if none was made. */
export async function invite(organizationId, page) {
    const organization = organizationId.trim();
    try {
        return await page.request(PATH, {
            method: "POST",
            body: JSON.stringify(organization === "" ? {} : { organization_id: organization }),
        });
    }
    catch (err) {
        page.failed(err);
        page.setStatus(reportFailure("invite_moderator", err), true);
        return null;
    }
}
/** Returns whether the invitation was taken back. */
export async function takeBack(invitation, page) {
    const made = localTime(invitation.created_at);
    if (!page.confirm(`Take back the invitation from ${made}?\n\nIts link stops working. You can make a new one at any time.`)) {
        return false;
    }
    try {
        await page.request(`${PATH}/${encodeURIComponent(invitation.id)}`, { method: "DELETE" });
    }
    catch (err) {
        page.failed(err);
        page.setStatus(reportFailure("take_back_invitation", err), true);
        return false;
    }
    // If this fails, it has said so.
    if (await page.reload())
        page.setStatus("Took back the invitation. Its link does not work any more");
    return true;
}
