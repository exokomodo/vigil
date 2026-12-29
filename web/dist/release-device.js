// The card with which moderators ask for the release of a device, and sign a release that another one asked for.
// They sign on a page that cannot send their key, or with vigilctl. Nothing here takes a private key, and nothing is sent
// before they confirm it.
import { commandBox, KEY_STAYS } from "./approve-panel.js";
import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { canModeratorAct, deviceLabels, isSetupClosed, localTime } from "./readable.js";
import { askProblem, checkCosigned, checkNewRelease, COSIGN_COMMAND, holderNames, knownRequest, releasesToShow, releaseState, SAVED_NAME, signableUntil, signatureCount, signReleaseCommand, } from "./release-text.js";
import { readRelease, releasePage } from "./sign-release.js";
const PROBLEMS = {
    empty: "Choose the file with the signed release first, or paste what vigilctl printed.",
    private_key: "That looks like a private key, not a signed release. It was not sent, and it was removed from this page. Your key does not belong here.",
    not_a_release: "That is not a signed release, so nothing was sent. Choose the file that you saved after signing, or copy everything that vigilctl printed, from { to }.",
    other_device: "That release is for another device, so nothing was sent. Sign one for the device that is chosen here.",
    other_release: "That is not the release that waits here, so nothing was sent. Save the message again and sign that one.",
    holders_changed: "That release names other key holders than the device has now, so the device would not accept it. Nothing was sent. Sign a new one from here.",
    too_few_signatures: "That release asks for fewer signatures than the device does, so the device would not accept it. Nothing was sent. Sign a new one from here.",
    not_signed_by_you: "Your signature is not in it, so nothing was sent. Take what you got after signing, not the file that you saved before, and sign with the key that belongs to your account here.",
    expired: "That release has already expired, so nothing was sent. A new one has to be signed.",
};
const FINAL = "This is final. The device then stops filtering and reporting, and nobody can take it back.";
const FINAL_MANAGED = "Only a management profile protects this device, so it checks no signature itself. With enough of them, an ally can have the profile removed, which ends the protection. Nobody can take a signature back.";
/** Much more than a release with all its signatures has. */
const LARGEST_RELEASE = 64 * 1024;
const UNKNOWN = "It is not known whether a release waits for signatures, because it could not be loaded.";
export function askQuestion(device, person, reason, threshold, isManaged = false) {
    return `Ask to release ${device} of ${person}?\n\nReason: ${reason}\n\nIt needs ${threshold} signatures, and yours is one of them. ${isManaged ? FINAL_MANAGED : FINAL}`;
}
export function signQuestion(device, person, reason, isLast, isManaged = false) {
    const effect = isLast
        ? `Yours is the last signature.${isManaged ? "" : " The device is released at its next contact."}`
        : "More key holders have to sign after you.";
    return `Sign the release of ${device} of ${person}?\n\nReason: ${reason}\n\n${effect} ${isManaged ? FINAL_MANAGED : FINAL}`;
}
/** Sends a checked release after the moderator confirmed it. Returns whether it was accepted. */
export async function sendRelease(checked, path, question, action, page) {
    if ("problem" in checked) {
        page.setStatus(PROBLEMS[checked.problem], true);
        return checked.problem;
    }
    if (!page.confirm(question))
        return "cancelled";
    let answer;
    try {
        answer = await page.request(path, { method: "POST", body: JSON.stringify({ envelope: checked.envelope }) });
    }
    catch (err) {
        page.setStatus(reportFailure(action, err), true);
        return "failed";
    }
    const isComplete = answer.quorum?.status === "approved";
    await page.reload(isComplete
        ? "Signed. That was the last signature needed. The device still counts as protected until it confirms the release"
        : action === "ask_release"
            ? "Asked for the release. Nothing changes on the device until enough key holders have signed"
            : "Signed. Nothing changes on the device until enough key holders have signed");
    return "sent";
}
function saveLink(envelope) {
    const link = textEl("a", SAVED_NAME);
    link.href = `data:application/json,${encodeURIComponent(JSON.stringify(envelope))}`;
    link.download = SAVED_NAME;
    return link;
}
/** Puts a chosen file in the field for the signed release, where it is checked like a pasted one. */
function takeFile(file, signed, page) {
    let reading = Promise.resolve();
    let latestRead = 0;
    function drop() {
        latestRead++;
        file.value = "";
        signed.value = "";
    }
    async function readFile() {
        const read = ++latestRead;
        signed.value = "";
        const chosen = file.files?.[0];
        if (!chosen)
            return;
        let text = "";
        try {
            if (chosen.size <= LARGEST_RELEASE)
                text = await chosen.text();
        }
        catch {
            // It is refused below like any other file without a release.
        }
        if (read !== latestRead)
            return;
        if (text.trim() === "") {
            drop();
            page.setStatus(PROBLEMS.not_a_release, true);
            return;
        }
        signed.value = text;
    }
    file.addEventListener("change", () => {
        reading = readFile();
    });
    return { drop, ready: () => reading };
}
const CONTROLS_PAGE = "Whoever runs this server controls the page for signing, and could change it to keep your key. If you do not trust them, use this command instead.";
const NO_PAGE = "The page for signing cannot be opened for this release. Sign with vigilctl, as below.";
function signPanel(envelope, request, address, label, submit, page) {
    const save = textEl("li", "");
    save.append("Save the message that you sign as ", saveLink(envelope), ".");
    const open = textEl("li", "");
    if (address === null) {
        open.append(NO_PAGE);
    }
    else {
        const link = textEl("a", "Open the Page for Signing", "btn");
        link.href = address;
        link.target = "_blank";
        link.rel = "noopener";
        open.append(link, " It opens in a new tab. Choose the saved file there and enter your signing key. The page cannot send your key anywhere.");
    }
    const compare = textEl("li", "");
    compare.append("Compare what you are shown there with this page. If the device is not ", textEl("code", request.device_id), ", the person is not ", textEl("code", request.user_id), " or the reason is another one, do not sign it, and tell your allies.");
    const steps = textEl("ol", "");
    steps.append(save, open, compare, textEl("li", "Save the signed release there, and choose that file here."));
    const file = textEl("input", "");
    file.type = "file";
    file.name = "signed_release_file";
    file.accept = ".json,application/json";
    file.autocomplete = "off";
    const fileField = textEl("label", "Signed release that you saved");
    fileField.append(file);
    const signed = textEl("textarea", "");
    signed.name = "signed_release";
    signed.rows = 6;
    signed.autocomplete = "off";
    signed.spellcheck = false;
    const field = textEl("label", "Signed release");
    field.append(signed);
    const own = textEl("details", "", "details-box");
    own.append(textEl("summary", "Or sign with vigilctl on your own computer"), textEl("p", CONTROLS_PAGE), textEl("p", `${KEY_STAYS} Run it in the folder of the saved file.`), commandBox(COSIGN_COMMAND, page), textEl("p", "Compare what it shows in the same way. Then paste everything it printed below. It is a signed release, not your key."), field);
    const taken = takeFile(file, signed, page);
    const actions = textEl("div", "", "actions");
    actions.append(button("Sign This Release", async () => {
        await taken.ready();
        if ((await submit(signed.value)) === "private_key")
            taken.drop();
    }, true));
    const panel = textEl("div", "", "approve-panel form-stack");
    panel.setAttribute("role", "region");
    panel.setAttribute("aria-label", `Sign the release of ${label}`);
    panel.append(steps, fileField, own, actions);
    return panel;
}
function find(id) {
    const el = document.getElementById(id);
    if (!el)
        throw new Error(`Missing required element #${id}`);
    return el;
}
function option(value, text) {
    const el = textEl("option", text);
    el.value = value;
    return el;
}
const nowSecs = () => Math.floor(Date.now() / 1000);
export function setupReleaseDevice(page) {
    const form = find("release-form");
    const list = find("release-list");
    const deviceSelect = find("release-device");
    const problem = find("release-problem");
    const steps = find("release-steps");
    const reason = find("release-reason");
    const command = find("release-command");
    const signed = find("release-signed");
    const signLink = find("release-sign-link");
    const signNote = find("release-sign-note");
    const taken = takeFile(find("release-file"), signed, page);
    let moderatorId = null;
    let people = [];
    let devices = [];
    let releaseKeys = [];
    let ownKeyId;
    // `undefined` until it is known. The person's record shows who looked, so only what is needed is loaded.
    let entries;
    let holders = new Map();
    let latestLoad = 0;
    let latestChoice = 0;
    function loadHolders(userId) {
        let known = holders.get(userId);
        if (!known) {
            known = page
                .request(`/api/v1/mod/users/${encodeURIComponent(userId)}/key-checks`)
                // Each place that needs them then says that this is unknown.
                .catch(() => undefined);
            holders.set(userId, known);
        }
        return known;
    }
    async function factsOf(deviceId, userId) {
        const known = await loadHolders(userId);
        return {
            now: nowSecs(),
            moderatorId: moderatorId ?? "",
            role: people.find((p) => p.id === userId)?.role,
            ownKeyId,
            keys: releaseKeys.find((k) => k.device_id === deviceId),
            known,
        };
    }
    const personName = (userId) => people.find((p) => p.id === userId)?.display_name ?? userId;
    function rowOf(entry, facts, state) {
        const { request, approvals } = entry;
        const label = deviceLabels(devices)(request.device_id);
        const person = personName(request.user_id);
        const nameOf = (id, keyId) => id === facts.moderatorId
            ? "you"
            : (facts.known?.holders.find((h) => h.key_id === keyId)?.display_name ?? "an ally whose name is not known");
        const askedBy = request.requested_by === facts.moderatorId
            ? "You"
            : (knownRequest(entry, facts.known)?.asked_by ?? "An ally whose name is not known");
        const text = textEl("div", "");
        const title = textEl("p", "");
        title.append(textEl("strong", `${label} of ${person}`), " ", textEl("code", request.device_id));
        const status = textEl("p", "");
        status.append(textEl("span", state.title, `badge ${state.badge}`), ` ${state.text}`);
        text.append(title, status, textEl("p", `${askedBy} asked on ${localTime(request.created_at)}. Reason: ${request.reason}`));
        if (request.status === "pending") {
            const counted = entry.envelope?.signatures.map((s) => s.moderator_key_id);
            const names = approvals.map((a) => {
                const name = nameOf(a.moderator_id, a.moderator_key_id);
                return counted && !counted.includes(a.moderator_key_id) ? `${name} (no longer counts)` : name;
            });
            const until = signableUntil(entry);
            text.append(textEl("p", `${signatureCount(entry) ?? "It is not shown here how many signatures count."} Signed by: ${names.join(", ") || "nobody"}. ${until < facts.now ? "It ended" : "It can be signed until"} ${localTime(until)}.`, "muted"));
        }
        const row = textEl("div", "", "card-row");
        row.append(text);
        const { toSign, isLast } = state;
        if (toSign) {
            const { keys, ownKeyId: keyId } = facts;
            const releaseId = readRelease(toSign)?.releaseId;
            const address = keys && keyId !== undefined && releaseId !== undefined
                ? releasePage({
                    deviceId: request.device_id,
                    userId: request.user_id,
                    holdersVersion: keys.version,
                    threshold: keys.threshold,
                    keyId,
                    releaseId,
                })
                : null;
            row.append(signPanel(toSign, request, address, label, (pasted) => sendRelease(checkCosigned(pasted, toSign, { ...facts, now: nowSecs() }), `/api/v1/mod/quorum/${encodeURIComponent(request.id)}/approve`, signQuestion(label, person, request.reason, isLast, keys?.version === 0), "sign_release", page), page));
        }
        return row;
    }
    function showCommand() {
        const keys = releaseKeys.find((k) => k.device_id === deviceSelect.value);
        const line = keys ? signReleaseCommand(deviceSelect.value, keys, reason.value) : null;
        command.replaceChildren(...(line === null
            ? [textEl("p", "Write the reason to see the command that signs it.", "muted")]
            : [textEl("p", KEY_STAYS), commandBox(line, page), textEl("p", "Paste everything it prints below. It is a signed release, not your key.")]));
    }
    /** The link to the page that signs a new release of this device. */
    function showLink(device, { keys, ownKeyId: keyId }) {
        const address = keys && keyId !== undefined
            ? releasePage({
                deviceId: device.id,
                userId: device.user_id,
                holdersVersion: keys.version,
                threshold: keys.threshold,
                keyId,
                releaseId: null,
            })
            : null;
        signLink.hidden = address === null;
        if (address === null)
            signLink.removeAttribute("href");
        else
            signLink.href = address;
        signNote.textContent =
            address === null
                ? NO_PAGE
                : `It opens in a new tab and asks for the reason and your signing key. It cannot send your key anywhere. It calls this device ${device.id} and the person ${device.user_id}. Save the file there, and then come back to this tab.`;
    }
    function showProblem(text) {
        problem.textContent = text ?? "";
        problem.hidden = text === null;
        steps.hidden = true;
    }
    async function showChosen() {
        const choice = ++latestChoice;
        const device = devices.find((d) => d.id === deviceSelect.value);
        if (!device) {
            showProblem(null);
            return;
        }
        showProblem("Loading who can release this device…");
        const facts = await factsOf(device.id, device.user_id);
        if (choice !== latestChoice)
            return;
        let reasonNot = askProblem(device.id, facts);
        if (reasonNot === null && entries === undefined)
            reasonNot = UNKNOWN;
        if (reasonNot === null &&
            entries?.some((e) => e.request.device_id === device.id && e.request.action === "unenroll" && releaseState(e, facts).isOpen)) {
            reasonNot = "A release of this device is under way already. It is in the list above.";
        }
        showProblem(reasonNot);
        if (reasonNot !== null)
            return;
        const others = holderNames(device.id, facts).filter((name) => name !== "you");
        problem.textContent = `This device needs ${facts.keys?.threshold} signatures. Besides you, these can sign: ${others.join(", ")}.`;
        problem.hidden = false;
        steps.hidden = false;
        showLink(device, facts);
        showCommand();
    }
    function resetForm() {
        latestChoice++;
        form.reset();
        taken.drop();
        command.replaceChildren();
        showProblem(null);
    }
    function clear() {
        latestLoad++;
        resetForm();
    }
    /** Another moderator does not see what the last one wrote. */
    async function show(signedInId, knownPeople, knownDevices, knownKeys) {
        if (moderatorId !== null && moderatorId !== signedInId)
            clear();
        const load = ++latestLoad;
        latestChoice++;
        moderatorId = signedInId;
        people = knownPeople;
        devices = knownDevices;
        releaseKeys = knownKeys;
        entries = undefined;
        ownKeyId = undefined;
        holders = new Map();
        const chosen = deviceSelect.value;
        const roles = new Map(people.map((p) => [p.id, p.role]));
        const labels = deviceLabels(devices);
        const choices = devices.filter((d) => d.deadman_state !== "unenrolled" && !isSetupClosed(d) && canModeratorAct(roles.get(d.user_id)));
        deviceSelect.disabled = true;
        deviceSelect.replaceChildren(option("", choices.length > 0 ? "Choose a device…" : "No device that you may act for"), ...choices.map((d) => option(d.id, `${labels(d.id)} of ${personName(d.user_id)}`)));
        deviceSelect.value = choices.some((d) => d.id === chosen) ? chosen : "";
        showProblem(null);
        list.replaceChildren(textEl("p", "Loading releases…", "muted"));
        const [quorum, proof] = await Promise.allSettled([
            page.request("/api/v1/mod/quorum"),
            page.request("/api/v1/mod/key-checks"),
        ]);
        if (load !== latestLoad)
            return;
        if (proof.status === "fulfilled")
            ownKeyId = proof.value.key_id;
        deviceSelect.disabled = choices.length === 0;
        if (quorum.status === "rejected") {
            list.replaceChildren(textEl("p", reportFailure("load_releases", quorum.reason)));
            await showChosen();
            return;
        }
        entries = quorum.value;
        const rows = await Promise.all(releasesToShow(entries, devices, nowSecs()).map(async (entry) => {
            const facts = await factsOf(entry.request.device_id, entry.request.user_id);
            return rowOf(entry, facts, releaseState(entry, facts));
        }));
        if (load !== latestLoad)
            return;
        list.replaceChildren(...(rows.length > 0 ? rows : [textEl("p", "No release waits for signatures.", "muted")]));
        await showChosen();
    }
    function showUnavailable() {
        latestLoad++;
        latestChoice++;
        entries = undefined;
        devices = [];
        list.replaceChildren(textEl("p", UNKNOWN));
        deviceSelect.replaceChildren(option("", "Devices could not be loaded"));
        deviceSelect.disabled = true;
        showProblem(null);
    }
    async function submit() {
        await taken.ready();
        const device = devices.find((d) => d.id === deviceSelect.value);
        if (!device || steps.hidden) {
            page.setStatus("Choose a device that you can release first.", true);
            return;
        }
        const choice = latestChoice;
        const facts = await factsOf(device.id, device.user_id);
        if (choice !== latestChoice)
            return;
        const checked = checkNewRelease(signed.value, device.id, facts);
        // The signed reason is asked about, because that is the one that the others read.
        const result = await sendRelease(checked, `/api/v1/mod/devices/${encodeURIComponent(device.id)}/unenroll-quorum`, "problem" in checked
            ? ""
            : askQuestion(deviceLabels(devices)(device.id), personName(device.user_id), checked.message.reason, checked.message.threshold, checked.message.holdersVersion === 0), "ask_release", page);
        if (result === "private_key")
            taken.drop();
        // The list is still loading then, so only the form is emptied.
        if (result === "sent")
            resetForm();
    }
    deviceSelect.addEventListener("change", () => {
        taken.drop();
        void showChosen();
    });
    reason.addEventListener("input", showCommand);
    return { form, show, showUnavailable, clear, submit };
}
