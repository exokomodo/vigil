// A person saves a copy of their record. The server sends rows in pages, and this page makes two files from them: one to
// read and one for programs. Nothing is sent anywhere, and the files go when the session ends.
import { copyFile, copyPage, partTitle } from "./copy-page.js";
import { textEl } from "./elements.js";
import { HttpError, reportFailure } from "./failure-messages.js";
/** All rows of a part, or those that came before it failed. Fails itself only if the session has ended. */
async function fetchPart(request, path, name) {
    const rows = [];
    let after = null;
    try {
        do {
            const query = after === null ? "" : `?after=${encodeURIComponent(after)}`;
            const page = await request(`${path}/${encodeURIComponent(name)}${query}`);
            for (const row of page.rows)
                rows.push(row);
            after = page.next;
        } while (after !== null);
        return { name, is_complete: true, rows };
    }
    catch (err) {
        if (err instanceof HttpError && err.status === 401)
            throw err;
        reportFailure("record_copy_part", err);
        return { name, is_complete: false, rows };
    }
}
/** Everything that the server has for a copy. A part that fails is in it and is marked. */
export async function fetchCopy(request, userId, progress) {
    const path = `/api/v1/user/${encodeURIComponent(userId)}/copy`;
    const { started_at, parts: names, left_out, private_notes } = await request(path, { method: "POST" });
    const parts = [];
    for (const name of names) {
        progress(parts.length, names.length);
        parts.push(await fetchPart(request, path, name));
    }
    return { started_at, parts, left_out, private_notes };
}
/** What to say when the files are ready. */
export function resultText(copy) {
    const failed = copy.parts.filter((part) => !part.is_complete).map((part) => partTitle(part.name));
    if (failed.length === 0)
        return { text: "Your copy is ready. Save both files.", isError: false };
    return {
        text: `Your copy is not complete. These parts could not be loaded in full: ${failed.join(", ")}. The files say so too. Try again later for a complete copy.`,
        isError: true,
    };
}
function required(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
/** The card of a user. */
export function setupRecordCopy(page) {
    const start = required("user-copy-btn");
    const ask = required("user-copy-ask");
    const result = required("user-copy-result");
    let userId = "";
    // Counts up when a copy that is being made is no longer wanted.
    let latest = 0;
    let urls = [];
    function forget() {
        latest++;
        for (const url of urls)
            URL.revokeObjectURL(url);
        urls = [];
        result.replaceChildren();
        ask.hidden = true;
    }
    function fileLink(label, name, type, text) {
        const url = URL.createObjectURL(new Blob([text], { type }));
        urls.push(url);
        const link = textEl("a", label, "btn btn-primary");
        link.href = url;
        link.download = name;
        return link;
    }
    async function make() {
        forget();
        const thisCopy = latest;
        start.disabled = true;
        const status = textEl("p", "Making the copy…", "muted");
        result.replaceChildren(status);
        result.focus();
        try {
            const copy = await fetchCopy(page.request, userId, (done, all) => {
                if (thisCopy === latest)
                    status.textContent = `Making the copy: ${done} of ${all} parts…`;
            });
            if (thisCopy !== latest)
                return;
            const { text, isError } = resultText(copy);
            const day = new Date(copy.started_at * 1000).toISOString().slice(0, 10);
            const links = textEl("div", "", "actions");
            links.append(fileLink("Save the Page to Read", `vigil-record-${day}.html`, "text/html", copyPage(copy)), fileLink("Save the File for Programs", `vigil-record-${day}.json`, "application/json", copyFile(copy)));
            result.replaceChildren(textEl("p", text), links);
            page.setStatus(text, isError);
        }
        catch (err) {
            const text = reportFailure("start_record_copy", err);
            if (thisCopy === latest)
                result.replaceChildren(textEl("p", text));
            page.setStatus(text, true);
        }
        finally {
            start.disabled = userId === "";
        }
    }
    start.addEventListener("click", () => {
        ask.hidden = false;
        ask.focus();
    });
    required("user-copy-cancel").addEventListener("click", () => {
        ask.hidden = true;
        start.focus();
    });
    required("user-copy-confirm").addEventListener("click", () => {
        if (userId !== "")
            void make();
    });
    /** Offer a copy to this user. Files of somebody else go. */
    function show(id) {
        if (id !== userId)
            forget();
        userId = id;
        start.disabled = false;
    }
    function showUnavailable() {
        forget();
        userId = "";
        start.disabled = true;
    }
    return { show, showUnavailable };
}
