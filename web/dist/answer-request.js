// Sends a moderator's answer to an access request.
import { reportFailure } from "./failure-messages.js";
function resolvePath(id) {
    return `/api/v1/mod/requests/${encodeURIComponent(id)}/resolve`;
}
export function denyQuestion(asked) {
    return `Deny this request for ${asked.requested_scope}?\n\n"${asked.user_reason}"\n\nYou cannot undo this. They would have to ask again.`;
}
export async function denyRequest(asked, page) {
    if (!page.confirm(denyQuestion(asked)))
        return;
    try {
        await page.request(resolvePath(asked.id), {
            method: "POST",
            body: JSON.stringify({ approve: false }),
        });
    }
    catch (err) {
        page.setStatus(reportFailure("deny_request", err), true);
        return;
    }
    await page.reload(`Denied the request for ${asked.requested_scope}`);
}
