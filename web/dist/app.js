// Vigil Moderator Console & Transparent User View (MIT-0)
// Source TypeScript; precompiled to web/dist/app.js for zero-Node embedding in vigil-server.
import { setupAddDevice } from "./add-device.js";
import { setupAlertChannels } from "./alert-channels.js";
import { denyRequest } from "./answer-request.js";
import { approvePanel } from "./approve-panel.js";
import { setupAskAccess } from "./ask-access.js";
import { setupAskAppTime } from "./ask-app-time.js";
import { blockChoicesHtml, inPlainWords, rememberChoices } from "./block-choices.js";
import { closeSetup, closeSetupButtonHtml } from "./close-setup.js";
import { renameDevice, renameFormHtml, sharedNameHtml, withDistinctNames } from "./device-names.js";
import { setupOwnSuggestions, setupSuggestionAnswers } from "./block-suggestions.js";
import { HttpError, LateAnswerError, reportFailure } from "./failure-messages.js";
import { evidenceLines, findingText, unavailableText } from "./findings.js";
import { runningApprovalsHtml } from "./grant-pickup.js";
import { setupDnsProfiles } from "./dns-profiles.js";
import { setupHeldPasscodes } from "./held-passcodes.js";
import { setupModeratorHolds, setupOwnHolds } from "./holds.js";
import { setupDeleteAccount, setupLeavingAllies } from "./delete-account.js";
import { forgetDeletion, setupDeleteRecord, setupModeratorDeletions } from "./delete-record.js";
import { holdersHtml, setupKeyChecks } from "./key-checks.js";
import { keepWork } from "./kept-work.js";
import { lastBackupHtml } from "./last-backup.js";
import { keepKeysOut, looksLikeVigilKey } from "./key-text.js";
import { setupOrganization } from "./organization.js";
import { ownAlliesHtml, setupModerators, waitingAlliesHtml } from "./moderators.js";
import { setupAllyInvitations, setupOwnInvitations } from "./ally-invitations.js";
import { setupParts } from "./parts.js";
import { setupPauseDevice } from "./pause-device.js";
import { gapGrantNote, pauseTotalText } from "./pauses.js";
import { setupPasswords } from "./password.js";
import { askedName } from "./request-details.js";
import { setupReadiness } from "./readiness.js";
import { renewalsHtml } from "./renewals.js";
import { setupRecordCopy } from "./record-copy.js";
import { recordViewText } from "./record-views.js";
import { deviceRowsHtml } from "./device-rows.js";
import { enrollerHtml, setUpHtml } from "./device-enroller.js";
import { setupLimitsEditor } from "./limits-editor.js";
import { setupExitWaitEditor } from "./exit-wait-editor.js";
import { setupPromptsEditor } from "./prompts-editor.js";
import { deletedEntriesHtml, deletedHeartbeatsHtml, deletedOfAllHtml, emptyListText, keptTimesHtml, shorterTimesHtml, } from "./end-dates.js";
import { setupExcludedSites, setupSiteForm } from "./excluded-sites.js";
import { setupPublishRules } from "./publish-rules.js";
import { setupRuleChanges } from "./rule-changes.js";
import { askedHtml, browserCoverageHtml, canModeratorAct, checkInTimeHtml, categoryCoverageHtml, codeHtml, deviceLabels, deviceStateHtml, escapeHtml, eventFieldsHtml, lateReleaseHtml, eventKindHtml, formatDuration, hasLeftAlone, isSetupClosed, parsedDetails, appBlocksHtml, unlistedSitesHtml, hiddenPicturesHtml, limitEnforcementHtml, unnamedConnectionsHtml, localTime, moodBadgeHtml, namedHtml, roleBadgeHtml, roleLabel, supportCodesHtml, severityBadgeHtml, tierBadgeHtml, timeHtml, } from "./readable.js";
import { setupChangeHolders } from "./change-holders.js";
import { setupReleaseDevice } from "./release-device.js";
import { releaseKeysBadgeHtml, releaseKeysHintHtml, releaseKeysHtml } from "./release-keys.js";
import { runningPausesHtml } from "./running-pauses.js";
import { healthyDevices, lowestLabel, lowestOf } from "./top-numbers.js";
import { serverRequest } from "./server-request.js";
import { setupSoloExits } from "./solo-exits.js";
import { keepResultsInView, showProblem, showStatus } from "./status.js";
import { emptyView, onSessionGone, syncModeratorSession, syncUserSession } from "./session-forms.js";
import { markSetUpAgain, setUpAgainFormHtml, setUpAgainHtml, } from "./set-up-again.js";
import { describeSignInChange } from "./sign-in-changes.js";
import { setupTableScroll } from "./table-scroll.js";
import { recordTab, tabFromSearch } from "./tab-url.js";
import { tabForKey } from "./tabs.js";
import { timeUseNotesHtml, timeUseTableHtml } from "./time-use.js";
import { setupTrends } from "./trends.js";
import { setupModeratorReviews, setupUserReviews } from "./weekly-reviews.js";
let sessionToken = localStorage.getItem("vigil_mod_token");
let userToken = localStorage.getItem("vigil_user_token");
let signedInUserId = null;
// Whose notes are on the page. It outlives the session, so that the same moderator finds them again.
let notesOf = null;
// Whom the note in the form is for, once a session has ended.
let noteAbout = "";
let latestUserLoad = 0;
let moderatorUsers = [];
let moderatorDevices = [];
let moderatorEntriesDeleted;
const VIEWS = ["mod", "user"];
// What to say in a view once the page has been loaded again after signing out of it.
const SIGNED_OUT_NOTICES = {
    mod: "vigil_mod_signed_out_notice",
    user: "vigil_user_signed_out_notice",
};
const UNKNOWN = "Unknown";
const SESSION_ENDED = "Your session has ended. Sign in again.";
const USER_SESSION_ENDED = "Your session has ended. Sign in with a new code from your ally";
function byId(id) {
    const el = document.getElementById(id);
    if (!el) {
        throw new Error(`Missing required element #${id}`);
    }
    return el;
}
const loginForm = byId("login-form");
const loginEmail = byId("login-email");
const loginPassword = byId("login-password");
const userLoginForm = byId("user-login-form");
const userLoginCode = byId("user-login-code");
const userIdBox = byId("user-id-box");
function showOrUnknown(value, show) {
    return typeof value === "number" ? show(value) : UNKNOWN;
}
function mutedText(text) {
    return `<p class="muted">${escapeHtml(text)}</p>`;
}
function mutedRow(columns, text) {
    return `<tr><td colspan="${columns}" class="muted">${escapeHtml(text)}</td></tr>`;
}
function topNumberHtml({ value, notes }) {
    return escapeHtml(value) + notes.map((note) => ` <span class="kpi-label">${escapeHtml(note)}</span>`).join("");
}
function releaseBadge(device, keys, html = releaseKeysHtml) {
    const known = keys.find((k) => k.device_id === device.id);
    return html(known, device.deadman_state === "unenrolled", hasLeftAlone(device));
}
function triageBadgeClass(severity) {
    if (severity === "critical" || severity === "high")
        return "badge badge-bad";
    if (severity === "warn")
        return "badge badge-warn";
    return "badge badge-info";
}
async function apiFetch(path, init = {}, token = sessionToken) {
    let answer;
    try {
        answer = await serverRequest(path, init, token);
    }
    catch (err) {
        if (err instanceof HttpError && err.status === 401 && token !== null && token === sessionToken) {
            forgetModeratorSession(token);
            // Some sections say nothing about a session that is over. The one that failed can add what it did not do.
            setStatus(SESSION_ENDED, true);
        }
        throw err;
    }
    if (token !== null && token !== sessionToken && token !== userToken)
        throw new LateAnswerError();
    return answer;
}
// Every request of the user view goes through here, so that nothing of a session stays once it has ended.
async function userFetch(path, init = {}) {
    const token = userToken;
    try {
        return await apiFetch(path, init, token);
    }
    catch (err) {
        if (err instanceof HttpError && err.status === 401 && token !== null && token === userToken) {
            forgetUserSession(token);
        }
        throw err;
    }
}
// Every end of a session goes through here: a 401, signing out, and another tab that signs out.
function forgetUserSession(token) {
    userToken = null;
    signedInUserId = null;
    if (localStorage.getItem("vigil_user_token") === token) {
        localStorage.removeItem("vigil_user_token");
    }
    emptyView(byId("panel-user"));
    byId("user-checkin-saved").hidden = true;
    renderUserUnavailable();
    askAccess.clear();
    askAppTime.clear();
    ownSuggestions.clear();
    parts.user.clear();
    showSections("user", false);
    showSessionControls();
}
// The user's view does the same. What was pasted or typed for the session goes with it.
function forgetModeratorSession(token) {
    sessionToken = null;
    if (localStorage.getItem("vigil_mod_token") === token) {
        localStorage.removeItem("vigil_mod_token");
    }
    const notedUser = byId("mod-checkin-user");
    noteAbout = notedUser.value || noteAbout;
    notedUser.innerHTML = `<option value="">Sign in to load users…</option>`;
    emptyView(byId("panel-mod"));
    renderModeratorUnavailable();
    renderWaitingAllies([]);
    byId("mod-log-checkpoint").textContent = "Sign in to get a checkpoint.";
    publishRules.clear();
    limitsEditor.clear();
    promptsEditor.clear();
    exitWaitEditor.clear();
    siteForm.clear();
    pauseDevice.clear();
    releaseDevice.clear();
    changeHolders.clear();
    addDevice.clear();
    moderators.clear();
    allyInvitations.clear();
    alertChannels.clear();
    keyChecks.clear();
    heldPasscodes.clear();
    dnsProfiles.clear();
    soloExits.clear();
    suggestionAnswers.clear();
    requestWork.clear();
    deviceWork.clear();
    placeAddPerson(true);
    parts.mod.clear();
    showSections("mod", false);
    showSessionControls();
}
/** Another tab signed out, or found out that the session is over. */
function endedInAnotherTab(view) {
    if (view === "mod" && sessionToken !== null) {
        forgetModeratorSession(sessionToken);
        setStatus(SESSION_ENDED, true);
    }
    else if (view === "user" && userToken !== null) {
        forgetUserSession(userToken);
        setUserStatus(USER_SESSION_ENDED, true);
    }
}
const parts = {
    mod: setupParts(byId("panel-mod")),
    user: setupParts(byId("panel-user")),
};
const keepInView = keepResultsInView(VIEWS.map((view) => byId(`${view}-status`)));
const bannerOf = (view) => byId(`${view}-status`);
/** For what no form is to blame for, such as a section that did not load. */
function showInBanner(view, msg, isError = false, isResult = true) {
    const banner = bannerOf(view);
    showStatus(banner, msg, isError);
    keepInView(banner, isResult);
}
/** The refusal that stands beside a form, while its handler still runs. */
const refusals = {};
/** Says what came of an action. If a form failed, that stands in the form, beside the field with the name `field`. */
function setViewStatus(view, msg, isError = false, isResult = true, field) {
    delete refusals[view];
    const cause = isResult ? parts[view].result(isError) : null;
    if (!isError || !(cause instanceof HTMLFormElement) || cause.offsetParent === null) {
        showInBanner(view, msg, isError, isResult);
        return;
    }
    const wrong = field === undefined ? null : cause.elements.namedItem(field);
    const line = showProblem(bannerOf(view), cause, msg, wrong instanceof HTMLElement ? wrong : null);
    keepInView(bannerOf(view), false);
    if (line)
        refusals[view] = { line, message: msg };
}
/** The page could not be loaded, also after a form that did what it should. */
function showLoadFailure(view, msg) {
    parts[view].result(true);
    showInBanner(view, msg, true);
}
/** A form can close or be emptied after it failed, and take the line with it. What it said then goes to the banner. */
function keepRefusal(view) {
    const refusal = refusals[view];
    delete refusals[view];
    if (refusal && refusal.line.offsetParent === null)
        showInBanner(view, refusal.message, true);
}
function setStatus(msg, isError = false, field) {
    setViewStatus("mod", msg, isError, true, field);
}
function setUserStatus(msg, isError = false, field) {
    setViewStatus("user", msg, isError, true, field);
}
const requestWork = keepWork(byId("requests-list"));
const deviceWork = keepWork(byId("devices-tbody"));
const answerConsole = {
    request: apiFetch,
    confirm: (question) => window.confirm(question),
    setStatus,
    reload: loadDashboard,
};
const addDevice = setupAddDevice({ request: apiFetch, setStatus, reload: loadDashboard });
const alertChannels = setupAlertChannels({ request: apiFetch, setStatus });
const moderators = setupModerators(answerConsole);
const allyInvitations = setupAllyInvitations(answerConsole);
const readiness = setupReadiness({ request: apiFetch });
const soloExits = setupSoloExits({ request: apiFetch, setStatus });
const heldPasscodes = setupHeldPasscodes({ request: apiFetch, setStatus });
const dnsProfiles = setupDnsProfiles(answerConsole);
const keyChecks = setupKeyChecks({ request: apiFetch, setStatus }, () => {
    void loadModeratorKeyHolders(byId("mod-checkin-user").value);
});
const pauseDevice = setupPauseDevice(answerConsole);
const releaseDevice = setupReleaseDevice(answerConsole);
const changeHolders = setupChangeHolders(answerConsole);
const publishRules = setupPublishRules({ request: apiFetch, setStatus, reload: loadDashboard });
const limitsEditor = setupLimitsEditor({ request: apiFetch, setStatus });
const promptsEditor = setupPromptsEditor({ request: apiFetch, setStatus });
const exitWaitEditor = setupExitWaitEditor({ request: apiFetch, setStatus });
const ruleChanges = setupRuleChanges("user", { request: userFetch, setStatus: setUserStatus });
const modRuleChanges = setupRuleChanges("mod", { request: apiFetch, setStatus });
const modReviews = setupModeratorReviews({
    request: apiFetch,
    setStatus,
    showWeek: (week, reason) => renderTimeUse("mod-review", week, reason),
});
const userReviews = setupUserReviews(userFetch);
const recordCopy = setupRecordCopy({ request: userFetch, setStatus: setUserStatus });
const excludedSites = setupExcludedSites("user", { request: userFetch });
const modExcludedSites = setupExcludedSites("mod", { request: apiFetch });
const modHolds = setupModeratorHolds(answerConsole);
const modDeletions = setupModeratorDeletions(apiFetch);
const deleteRecord = setupDeleteRecord({
    request: userFetch,
    requestSignedOut: (path, init) => apiFetch(path, init, null),
    setStatus: setUserStatus,
});
const deleteAccount = setupDeleteAccount({ request: apiFetch, setStatus });
const modLeavingAllies = setupLeavingAllies("mod-leaving-allies", "mod_leaving_allies", apiFetch);
const userLeavingAllies = setupLeavingAllies("user-leaving-allies", "user_leaving_allies", userFetch);
const ownTrends = setupTrends({ request: userFetch, setStatus: setUserStatus });
const ownHolds = setupOwnHolds({ request: userFetch, setStatus: setUserStatus, confirm: answerConsole.confirm });
const siteForm = setupSiteForm({ request: apiFetch, setStatus });
const ownSuggestions = setupOwnSuggestions({ request: userFetch, setStatus: setUserStatus });
const suggestionAnswers = setupSuggestionAnswers({ request: apiFetch, setStatus });
const askConsole = {
    request: userFetch,
    setStatus: setUserStatus,
    reload: async (userId, notice) => {
        try {
            await fetchUserSummary(userId, notice);
        }
        catch (err) {
            showLoadFailure("user", `${notice}. ${reportFailure("user_summary", err)}`);
        }
    },
};
const askAccess = setupAskAccess(askConsole);
const askAppTime = setupAskAppTime(askConsole);
const ownInvitations = setupOwnInvitations({ ...askConsole, confirm: answerConsole.confirm });
const organization = setupOrganization({
    box: byId("mod-organization"),
    text: byId("mod-organization-text"),
    note: byId("mod-organization-note"),
    change: byId("mod-organization-change"),
    input: byId("organization-name"),
    request: (init) => apiFetch("/api/v1/mod/organization", init),
    setStatus,
});
async function loadProfiles() {
    const grid = byId("profiles-grid");
    try {
        const profiles = await apiFetch("/api/v1/profiles");
        if (profiles.length === 0) {
            grid.innerHTML = `<p class="muted">No starter profiles available.</p>`;
            return;
        }
        grid.innerHTML = profiles
            .map((p) => `
        <article class="profile-card">
          <h3>${escapeHtml(p.name)}</h3>
          <p class="muted">${escapeHtml(p.tagline)}</p>
          <p>${escapeHtml(p.summary)}</p>
          <p class="muted">SafeSearch: ${escapeHtml(p.safesearch_summary)} · Grace ${formatDuration(p.heartbeat_grace_sec)}</p>
          <p><code>vigilctl init-policy --profile ${escapeHtml(p.id)}</code></p>
        </article>`)
            .join("");
    }
    catch (err) {
        grid.innerHTML = mutedText(reportFailure("load_profiles", err));
    }
}
async function loadBlockChoices() {
    let html;
    try {
        const choices = await apiFetch("/api/v1/block-choices", {}, null);
        rememberChoices(choices);
        html = blockChoicesHtml(choices);
    }
    catch (err) {
        html = mutedText(reportFailure("load_block_choices", err));
    }
    for (const view of VIEWS) {
        byId(`${view}-block-choices`).innerHTML = html;
    }
}
const passwords = setupPasswords({
    request: apiFetch,
    publicRequest: (path, init) => apiFetch(path, init, null),
    setStatus,
    reload: loadDashboard,
});
const LOADING_DASHBOARD = "Loading your dashboard. Nothing below is current yet.";
// Another moderator does not see what the last one wrote.
function forgetNotesOfOthers(moderatorId) {
    if (notesOf !== null && notesOf !== moderatorId) {
        byId("mod-checkin-note").value = "";
        byId("mod-review-note").value = "";
    }
    notesOf = moderatorId;
}
async function loadDashboard(notice) {
    const token = sessionToken;
    if (token !== null)
        setViewStatus("mod", LOADING_DASHBOARD, false, false);
    try {
        const data = await apiFetch("/api/v1/mod/dashboard");
        if (sessionToken !== token)
            return;
        forgetNotesOfOthers(data.moderator_id);
        const users = data.users ?? [];
        moderatorUsers = users;
        moderatorDevices = data.devices;
        moderatorEntriesDeleted = data.entries_deleted;
        renderKeptTimes("mod", data.kept_times);
        // Everywhere but in the table of devices, which shows the whole ID.
        const distinct = withDistinctNames(data.devices);
        renderModeratorKpis(data);
        const userNames = new Map(users.map((user) => [user.id, user.display_name || user.id]));
        const owners = new Map(data.devices.map((d) => [d.id, userNames.get(d.user_id) ?? d.user_id]));
        renderTriage(byId("triage-list"), data.triage, data.devices, triageDeviceHtml, (item) => owners.get(item.device_id) ?? "Somebody unknown");
        byId("rules-to-renew").innerHTML = renewalsHtml(data.rules_to_renew, (id) => userNames.get(id) ?? id, deviceLabels(data.devices));
        renderWaitingAllies(users);
        placeAddPerson(users.length > 0);
        populateModeratorUsers(users, data.digests ?? []);
        syncOfflineRoleControls(users);
        deviceWork.take();
        renderDevices(data.devices, userRoles(users), data.release_keys ?? [], data.browser_coverage ?? [], data.category_coverage ?? [], data.limit_enforcement ?? [], data.unnamed_connections ?? [], data.device_enrollers ?? [], data.app_blocks ?? [], data.unlisted_sites ?? [], data.running_pauses);
        deviceWork.putBack();
        const ownKeyId = keyChecks.show();
        requestWork.take();
        renderRequests(data.pending_requests, distinct, users, owners, data.moderator_id, ownKeyId);
        requestWork.putBack();
        byId("approvals-list").innerHTML = runningApprovalsHtml(data.running_approvals, distinct, Date.now() / 1000);
        renderEvents(data);
        renderSignInChanges("mod", data.sign_in_changes);
        renderLogCheckpoint("mod-log-checkpoint", data.digests?.[0]?.log_checkpoint);
        publishRules.show(data.moderator_id, users, distinct, data.unlisted_sites ?? []);
        limitsEditor.show(data.moderator_id, users, distinct);
        promptsEditor.show(data.moderator_id, users, distinct);
        exitWaitEditor.show(data.moderator_id, users, distinct);
        pauseDevice.show(data.moderator_id, users, distinct);
        const releaseKeys = data.release_keys ?? [];
        const releases = releaseDevice.show(data.moderator_id, users, distinct, releaseKeys);
        void changeHolders.show(data.moderator_id, users, distinct, releaseKeys, releases);
        addDevice.show(data.moderator_id, users, data.devices);
        void moderators.show(data.moderator_id, users);
        void allyInvitations.show(data.moderator_id, users);
        readiness.show(deviceLabels(data.devices), { devices: data.devices, running: data.running_pauses });
        void alertChannels.show(data.moderator_id);
        void modDeletions.showFormer();
        const ownEmail = data.moderator_email ?? "";
        passwords.showAccount(ownEmail);
        void deleteAccount.show((id) => users.find((user) => user.id === id)?.display_name || id, ownEmail);
        void modLeavingAllies.show("/api/v1/mod/leaving-allies");
        void loadLastBackup();
        void organization.show();
        void ownKeyId.then(pauseDevice.setKeyId);
        void suggestionAnswers.show(users, data.entries_deleted);
        void heldPasscodes.load(data.moderator_id, users, distinct);
        dnsProfiles.show(data.moderator_id, users, distinct);
        void soloExits.show(data.moderator_id, users, distinct);
        renderGaps("mod", data.digests ?? [], distinct, userRoles(users));
        parts.mod.show();
        setViewStatus("mod", notice ?? `Connected as moderator ${data.moderator_id}`, false, notice !== undefined);
    }
    catch (err) {
        if (sessionToken === token) {
            renderModeratorUnavailable();
            if (token !== null)
                parts.mod.show();
        }
        // Somebody signed in while this was on its way, so it says nothing about what they see.
        else if (sessionToken !== null)
            return;
        const failure = reportFailure("load_dashboard", err);
        showLoadFailure("mod", notice ? `${notice}. ${failure}` : failure);
    }
}
function renderWaitingAllies(users) {
    const box = byId("allies-awaiting");
    box.innerHTML = waitingAlliesHtml(users);
    box.hidden = box.innerHTML === "";
}
/**
 * An ally who has nobody yet starts with adding somebody. Once it stands first it stays there for the session, because the
 * next step, the device, is in the same card.
 */
function placeAddPerson(hasPeople) {
    const card = byId("add-person");
    // Moving it again would take the focus out of its form.
    if (!hasPeople && card.closest(".part"))
        byId("mod-sign-in").after(card);
    else if (sessionToken === null)
        byId("mod-part-devices").querySelector("summary")?.after(card);
}
// The person is chosen far from the sections in closed parts that are about them.
function showSelectedPerson(user) {
    document.querySelectorAll(".for-person").forEach((line) => {
        line.hidden = user === undefined;
        const name = line.querySelector("[data-person]");
        if (name)
            name.textContent = user ? `This is about ${user.display_name || user.id}.` : "";
    });
}
async function loadLastBackup() {
    const load = ++latestBackupLoad;
    let html;
    try {
        html = lastBackupHtml(await apiFetch("/api/v1/mod/last-backup"));
    }
    catch (err) {
        html = escapeHtml(reportFailure("load_last_backup", err));
    }
    if (load === latestBackupLoad)
        byId("last-backup").innerHTML = html;
}
function renderModeratorKpis(data) {
    const digests = data.digests ?? [];
    const userIds = data.users?.map(({ id }) => id) ?? digests.map(({ user_id }) => user_id);
    const streak = lowestOf(userIds, digests, "clean_streak_days", (days) => `${days}d`);
    const score = lowestOf(userIds, digests, "protection_score", (points) => `${points} / 100`);
    byId("mod-kpi-streak-label").textContent = lowestLabel("Clean Streak", userIds.length);
    byId("mod-kpi-score-label").textContent = lowestLabel("Protection Score", userIds.length);
    byId("mod-kpi-streak").innerHTML = topNumberHtml(streak);
    byId("mod-kpi-score").innerHTML = topNumberHtml(score);
    byId("mod-kpi-devices").innerHTML = topNumberHtml(healthyDevices(data.devices, data.running_pauses));
    byId("mod-kpi-requests").textContent = String(data.pending_requests.length);
}
function renderModeratorUnavailable() {
    moderatorUsers = [];
    moderatorDevices = [];
    moderatorEntriesDeleted = undefined;
    syncOfflineRoleControls([]);
    syncSelectedUser(undefined);
    publishRules.showUnavailable();
    limitsEditor.showUnavailable();
    promptsEditor.showUnavailable();
    exitWaitEditor.showUnavailable();
    pauseDevice.showUnavailable();
    releaseDevice.showUnavailable();
    changeHolders.showUnavailable();
    addDevice.showUnavailable();
    moderators.showUnavailable();
    allyInvitations.showUnavailable();
    readiness.showUnavailable();
    alertChannels.showUnavailable();
    organization.clear();
    keyChecks.showUnavailable();
    heldPasscodes.showUnavailable();
    dnsProfiles.showUnavailable();
    soloExits.showUnavailable();
    suggestionAnswers.showUnavailable();
    for (const id of ["streak", "score", "devices", "requests"]) {
        byId(`mod-kpi-${id}`).textContent = UNKNOWN;
    }
    renderKeptTimes("mod", undefined);
    renderTriage(byId("triage-list"), undefined, []);
    byId("rules-to-renew").innerHTML = renewalsHtml(undefined, String, String);
    latestBackupLoad++;
    byId("last-backup").textContent = "Not loaded, so it is not known when the last backup was made.";
    renderCheckIns(byId("mod-checkins-list"), undefined);
    latestModTimeUse++;
    latestModKeyHolders++;
    modRuleChanges.showUnavailable();
    modReviews.showUnavailable();
    modExcludedSites.showUnavailable();
    modHolds.showUnavailable();
    modDeletions.showUnavailable();
    deleteAccount.showUnavailable();
    modLeavingAllies.showUnavailable();
    renderKeyHolders("mod", undefined, KEY_HOLDERS_UNKNOWN);
    renderTimeUse("mod", undefined, "The week of time use is unknown, because the console could not load.");
    deviceWork.take();
    byId("devices-tbody").innerHTML = mutedRow(6, "Could not load devices, so it is unknown whether one is paused.");
    requestWork.take();
    byId("requests-list").innerHTML = mutedText("Could not load access requests.");
    byId("approvals-list").innerHTML = mutedText("Could not load approvals, so it is unknown whether the devices have them.");
    byId("events-tbody").innerHTML = mutedRow(5, "Could not load tamper events.");
    renderSignInChanges("mod", undefined);
    byId("mod-log-checkpoint").textContent = "Could not load a checkpoint.";
    renderGapsUnknown("mod");
}
function userRoles(users) {
    return new Map(users.map((u) => [u.id, u.role]));
}
function syncOfflineRoleControls(users) {
    const viewerOnly = users.length > 0 && users.every((u) => !canModeratorAct(u.role));
    byId("offline-role-note").hidden = !viewerOnly;
    byId("offline-device-id").disabled = viewerOnly;
    byId("offline-challenge").disabled = viewerOnly;
    byId("offline-action").disabled = viewerOnly;
    byId("offline-submit-btn").disabled = viewerOnly;
}
function syncSelectedUser(user) {
    showSelectedPerson(user);
    const role = user?.role;
    const note = byId("mod-user-role");
    if (role === undefined) {
        note.hidden = true;
        note.innerHTML = "";
    }
    else {
        note.hidden = false;
        const explanation = canModeratorAct(role)
            ? "Can post ally notes, create sign-in codes and answer requests for this user."
            : "Can read check-ins, device health and silent periods, and cannot send notes or create sign-in codes.";
        note.innerHTML = `${roleBadgeHtml(role)} <span>${escapeHtml(explanation)}</span>`;
    }
    const readOnly = role !== undefined && !canModeratorAct(role);
    byId("mod-checkin-mood").disabled = readOnly;
    byId("mod-checkin-note").disabled = readOnly;
    byId("mod-checkin-submit-btn").disabled = readOnly;
    byId("mod-login-code-btn").disabled = readOnly;
}
const SELECT_FOR_SITES = "Select a protected user to see which sites an ally added.";
const SELECT_FOR_REPORTS = "Select a protected user to see whether this is on.";
const SELECT_FOR_RULES = "Select a protected user to see what changed in their rules.";
function populateModeratorUsers(users, digests) {
    const select = byId("mod-checkin-user");
    const previous = select.value || noteAbout;
    if (!users) {
        select.innerHTML = `<option value="">Could not load protected users</option>`;
        syncSelectedUser(undefined);
        renderCheckIns(byId("mod-checkins-list"), undefined);
        void loadModeratorTimeUse("");
        void loadModeratorKeyHolders("");
        modRuleChanges.showUnavailable();
        modReviews.showUnavailable();
        modExcludedSites.showUnavailable();
        modHolds.showUnavailable();
        modDeletions.showUnavailable();
        return;
    }
    if (users.length === 0) {
        select.innerHTML = `<option value="">No assigned protected users yet</option>`;
        syncSelectedUser(undefined);
        byId("mod-checkins-list").innerHTML = mutedText("No check-ins, because nobody is assigned to you yet.");
        void loadModeratorTimeUse("");
        void loadModeratorKeyHolders("");
        modRuleChanges.showUnavailable(SELECT_FOR_RULES);
        void modReviews.show("", false);
        modExcludedSites.showUnavailable(SELECT_FOR_SITES, SELECT_FOR_REPORTS);
        modHolds.selectFirst();
        modDeletions.selectFirst();
        return;
    }
    select.innerHTML = users
        .map((u) => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.display_name)} — ${escapeHtml(roleLabel(u.role))} (${escapeHtml(u.id)})</option>`)
        .join("");
    if (previous && users.some((u) => u.id === previous)) {
        select.value = previous;
    }
    const selectedId = select.value;
    const selectedUser = users.find((u) => u.id === selectedId);
    syncSelectedUser(selectedUser);
    const selectedDigest = digests.find((d) => d.user_id === selectedId);
    renderCheckIns(byId("mod-checkins-list"), selectedDigest?.recent_check_ins, entriesDeletedOf(selectedId));
    void loadModeratorTimeUse(selectedId);
    void loadModeratorKeyHolders(selectedId);
    void modRuleChanges.show(selectedId, deviceLabels(moderatorDevices));
    void modReviews.show(selectedId, selectedUser !== undefined && canModeratorAct(selectedUser.role));
    void modExcludedSites.show(selectedId, deviceLabels(moderatorDevices));
    void modDeletions.show(selectedId);
    void modHolds.show(selectedId, selectedUser !== undefined && canModeratorAct(selectedUser.role));
}
const KEY_HOLDERS_UNKNOWN = "It is not known who still has their key, because it could not be loaded.";
// The holders of the keys that a user depends on, or `undefined` when they are unknown, with the reason.
function renderKeyHolders(view, known, reason, devices = []) {
    byId(`${view}-key-holders`).innerHTML = known
        ? holdersHtml(known, deviceLabels(devices))
        : mutedText(reason);
}
let latestModKeyHolders = 0;
async function loadModeratorKeyHolders(userId) {
    const thisLoad = ++latestModKeyHolders;
    renderKeyHolders("mod", undefined, userId ? "Loading who still has their key…" : "Select a protected user to see who still has their key.");
    if (!userId)
        return;
    try {
        const known = await apiFetch(`/api/v1/mod/users/${encodeURIComponent(userId)}/key-checks`);
        if (thisLoad === latestModKeyHolders)
            renderKeyHolders("mod", known, "", moderatorDevices);
    }
    catch (err) {
        if (thisLoad !== latestModKeyHolders)
            return;
        renderKeyHolders("mod", undefined, KEY_HOLDERS_UNKNOWN);
        showInBanner("mod", reportFailure("load_key_holders", err), true);
    }
}
// A week of time use, or `undefined` when it is unknown, with the reason.
function renderTimeUse(view, week, reason) {
    const table = byId(`${view}-time-use-table`);
    const notes = byId(`${view}-time-use-notes`);
    if (!week) {
        table.innerHTML = "";
        notes.innerHTML = reason ? mutedText(reason) : "";
        return;
    }
    table.innerHTML = timeUseTableHtml(week, formatDuration, escapeHtml);
    const label = deviceLabels(week.signed_limits.map((device) => ({ id: device.device_id, name: device.device_name })));
    notes.innerHTML = timeUseNotesHtml(week, formatDuration, escapeHtml, label);
}
let latestBackupLoad = 0;
let latestModTimeUse = 0;
async function loadModeratorTimeUse(userId) {
    const thisLoad = ++latestModTimeUse;
    renderTimeUse("mod", undefined, userId ? "Loading the week of time use…" : "Select a protected user to see their week of time use.");
    if (!userId)
        return;
    try {
        const week = await apiFetch(`/api/v1/mod/users/${encodeURIComponent(userId)}/time-use`);
        if (thisLoad === latestModTimeUse)
            renderTimeUse("mod", week, "");
    }
    catch (err) {
        if (thisLoad !== latestModTimeUse)
            return;
        renderTimeUse("mod", undefined, "The week of time use is unknown, because it could not be loaded.");
        showInBanner("mod", reportFailure("mod_time_use", err), true);
    }
}
async function loadModeratorCheckIns(userId) {
    if (!userId)
        return;
    try {
        const checkIns = await apiFetch(`/api/v1/mod/users/${encodeURIComponent(userId)}/check-ins`);
        renderCheckIns(byId("mod-checkins-list"), checkIns, entriesDeletedOf(userId));
    }
    catch (err) {
        renderCheckIns(byId("mod-checkins-list"), undefined);
        showInBanner("mod", reportFailure("load_check_ins", err), true);
    }
}
function emptyTriageText(devices) {
    if (devices.length === 0)
        return "No enrolled devices yet, so there is nothing to check.";
    return devices.every((d) => d.deadman_state === "healthy")
        ? "All enrolled devices look healthy with zero open action items."
        : "No open action items.";
}
function triageDeviceHtml(item) {
    return `${escapeHtml(item.device_name)} (${escapeHtml(item.platform)}) · <code>${escapeHtml(item.device_id)}</code>`;
}
function renderTriage(container, items, devices, deviceHtml = triageDeviceHtml, personOf) {
    if (!items) {
        container.innerHTML = mutedText("Device health is unknown, because it could not be loaded.");
        return;
    }
    if (items.length === 0) {
        container.innerHTML = mutedText(emptyTriageText(devices));
        return;
    }
    container.innerHTML = items
        .map((item) => `
      <div class="triage-card">
        <div class="triage-head">
          <strong>${personOf ? `<bdi>${escapeHtml(personOf(item))}</bdi>: ` : ""}${escapeHtml(item.headline)}</strong>
          <span class="${triageBadgeClass(item.severity)}">${escapeHtml(item.severity.toUpperCase())}</span>
        </div>
        <p>${codeHtml(item.next_step)}</p>
        <p class="muted">${deviceHtml(item)}</p>
      </div>`)
        .join("");
}
function renderKeptTimes(view, kept) {
    byId(`${view}-kept-times`).innerHTML = keptTimesHtml(kept);
    const shorter = byId(`${view}-shorter-times`);
    shorter.innerHTML = shorterTimesHtml(kept);
    shorter.hidden = shorter.innerHTML === "";
}
function entriesDeletedOf(userId) {
    return moderatorEntriesDeleted?.find(({ user_id }) => user_id === userId);
}
function renderCheckIns(container, items, deleted) {
    if (!items) {
        container.innerHTML = mutedText("Could not load check-ins.");
        return;
    }
    if (items.length === 0) {
        const text = emptyListText("No check-ins recorded yet. Start the conversation cleanly.", [deleted?.check_ins]);
        container.innerHTML = mutedText(text) + deletedEntriesHtml("check_ins", deleted);
        return;
    }
    container.innerHTML = items
        .map((ci) => `
      <div class="checkin-item">
        <div class="checkin-head">
          <span>
            ${moodBadgeHtml(ci.mood)}
            <strong>${ci.author_role === "moderator" ? "Ally" : "User"}</strong>
          </span>
          <span class="muted">${checkInTimeHtml(ci.created_at, ci.asked_at)}</span>
        </div>
        <p>${escapeHtml(ci.note)}</p>
      </div>`)
        .join("");
    container.innerHTML += deletedEntriesHtml("check_ins", deleted);
}
function renderLogCheckpoint(id, checkpoint) {
    const box = byId(id);
    if (!checkpoint) {
        box.textContent = "The server has not provided a checkpoint.";
        return;
    }
    const link = document.createElement("a");
    link.href = `data:application/json,${encodeURIComponent(JSON.stringify(checkpoint))}`;
    link.download = "vigil-log-checkpoint.json";
    link.textContent = "Save the latest checkpoint";
    box.replaceChildren(link);
}
function browsersOf(device, coverage, howToFix) {
    // Only the Linux daemon looks for browsers.
    if (device.deadman_state === "unenrolled" || device.platform !== "linux")
        return "";
    return browserCoverageHtml(coverage.find((c) => c.device_id === device.id), howToFix);
}
function categoriesOf(device, coverage) {
    if (device.deadman_state === "unenrolled")
        return "";
    const reported = coverage.find((c) => c.device_id === device.id);
    return categoryCoverageHtml(reported && inPlainWords(reported), device.active_policy_version);
}
function unlistedOf(device, statuses) {
    if (device.deadman_state === "unenrolled" || isSetupClosed(device))
        return "";
    return unlistedSitesHtml(statuses.find((s) => s.device_id === device.id), device);
}
function picturesOf(device, statuses, coverage) {
    if (device.deadman_state === "unenrolled" || isSetupClosed(device))
        return "";
    return hiddenPicturesHtml(statuses.find((s) => s.device_id === device.id), coverage.find((c) => c.device_id === device.id), device);
}
function limitsOf(device, limits) {
    if (device.deadman_state === "unenrolled")
        return "";
    return limitEnforcementHtml(limits.find((l) => l.device_id === device.id), device);
}
function connectionsOf(device, statuses) {
    // Nothing counts them on the other platforms.
    if (device.deadman_state === "unenrolled" || !["linux", "android"].includes(device.platform))
        return "";
    return unnamedConnectionsHtml(statuses.find((s) => s.device_id === device.id), device);
}
function appBlocksOf(device, blocks) {
    // Only the Android app blocks apps. On an iPhone, Vigil has nothing that could.
    if (device.deadman_state === "unenrolled")
        return "";
    if (device.platform === "ios") {
        return `<div class="muted">Blocked apps: Vigil blocks no apps on an iPhone or iPad</div>`;
    }
    if (device.platform !== "android")
        return "";
    return appBlocksHtml(blocks.find((b) => b.device_id === device.id), device);
}
function renderDevices(devices, roles, releaseKeys, coverage, categories, limits, connections, enrollers, appBlocks, unlisted, runningPauses) {
    const tbody = byId("devices-tbody");
    if (devices.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="muted">No enrolled devices yet.</td></tr>`;
        return;
    }
    const labels = deviceLabels(devices);
    tbody.innerHTML = devices
        .map((d, place) => {
        const role = roles.get(d.user_id);
        const isReleased = d.deadman_state === "unenrolled";
        return deviceRowsHtml({
            name: d.name,
            label: labels(d.id),
            cells: {
                "Dead-Man State": deviceStateHtml(d),
                "Last Heartbeat": `${d.last_heartbeat_at === null ? "never" : `${timeHtml(d.last_heartbeat_at)} (#${d.last_heartbeat_seq})`}${deletedHeartbeatsHtml(d.heartbeats_deleted)}`,
                Platform: escapeHtml(d.platform),
                "Protection Tier": tierBadgeHtml(d.protection_tier),
                Release: releaseBadge(d, releaseKeys, releaseKeysBadgeHtml),
                Policy: d.last_heartbeat_at === null ? "unknown" : `v${d.active_policy_version}`,
            },
            tools: [
                `<code>${escapeHtml(d.id)}</code>`,
                sharedNameHtml(d, devices),
                renameFormHtml(d, role, labels(d.id)),
                closeSetupButtonHtml(d, role),
                setUpAgainFormHtml(d, devices, role),
            ],
            topics: [
                runningPausesHtml(d, runningPauses),
                setUpAgainHtml(d, devices),
                browsersOf(d, coverage, false),
                categoriesOf(d, categories),
                unlistedOf(d, unlisted),
                picturesOf(d, unlisted, coverage),
                limitsOf(d, limits),
                connectionsOf(d, connections),
                appBlocksOf(d, appBlocks),
                releaseBadge(d, releaseKeys, releaseKeysHintHtml),
                setUpHtml(d, devices, Date.now() / 1000) + enrollerHtml(d.id, enrollers, isReleased),
            ],
        }, place);
    })
        .join("");
    tbody.querySelectorAll("form[data-rename-id]").forEach((form) => {
        onSubmit(form, async () => {
            const device = devices.find((d) => d.id === form.dataset.renameId);
            const name = form.querySelector("input");
            const button = form.querySelector("button");
            if (!device || !name || !button)
                return;
            button.disabled = true;
            await renameDevice(device, name.value, answerConsole);
            button.disabled = false;
        });
    });
    tbody.querySelectorAll("form[data-set-up-again-id]").forEach((form) => {
        onSubmit(form, async () => {
            const device = devices.find((d) => d.id === form.dataset.setUpAgainId);
            const entry = form.querySelector("select");
            const button = form.querySelector("button");
            if (!device || !entry || !button)
                return;
            button.disabled = true;
            await markSetUpAgain(device, entry.value, devices, answerConsole);
            button.disabled = false;
        });
    });
    tbody.querySelectorAll("button[data-close-setup-id]").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const device = devices.find((d) => d.id === btn.dataset.closeSetupId);
            if (!device)
                return;
            btn.disabled = true;
            await closeSetup(device, answerConsole);
            btn.disabled = false;
        });
    });
}
function deviceNames(devices) {
    return new Map(devices.map((d) => [d.id, d.name]));
}
function renderRequests(requests, devices, users, owners, moderatorId, keyId) {
    const names = deviceNames(devices);
    const deviceUsers = new Map(devices.map((d) => [d.id, d.user_id]));
    const roles = userRoles(users);
    const list = byId("requests-list");
    if (requests.length === 0) {
        list.innerHTML = `<p class="muted">No pending access requests.</p>`;
        return;
    }
    list.innerHTML = requests
        .map((r, index) => {
        const userId = deviceUsers.get(r.device_id);
        const role = userId === undefined ? undefined : roles.get(userId);
        const readOnly = role !== undefined && !canModeratorAct(role);
        const targetName = names.get(r.device_id) ?? r.device_id;
        const person = owners.get(r.device_id);
        const about = escapeHtml(`${askedName(r.requested_scope)} for ${person ?? "somebody unknown"} on ${targetName}`);
        const panelId = `approve-panel-${index}`;
        const actions = readOnly
            ? `<span class="muted">Read-only viewer — an acting ally can answer this request.</span>`
            : `<div class="actions">
          <button type="button" data-approve-id="${escapeHtml(r.id)}" data-panel-id="${panelId}" class="btn" aria-expanded="false" aria-controls="${panelId}" aria-label="Approve ${about}">Approve</button>
          <button type="button" data-deny-id="${escapeHtml(r.id)}" class="btn" aria-label="Deny ${about}">Deny</button>
        </div>`;
        return `
      <div class="card-row">
        <div>
          ${askedHtml(person, r.requested_scope, r.requested_ttl_s, names.get(r.device_id))}
          <p>${escapeHtml(r.user_reason)}</p>
          <p class="muted"><code>${escapeHtml(r.requested_scope)}</code> · <code>${escapeHtml(r.device_id)}</code></p>
        </div>
        ${actions}
      </div>`;
    })
        .join("");
    list.querySelectorAll("button[data-approve-id]").forEach((btn) => {
        const asked = requests.find((r) => r.id === btn.dataset.approveId);
        if (!asked)
            return;
        const closePanel = () => {
            panel.hidden = true;
            btn.setAttribute("aria-expanded", "false");
            btn.focus();
        };
        const panel = approvePanel(asked, moderatorId, answerConsole, closePanel, keyId);
        if (btn.dataset.panelId) {
            panel.id = btn.dataset.panelId;
        }
        panel.dataset.work = asked.id;
        panel.hidden = true;
        btn.closest(".card-row")?.append(panel);
        btn.addEventListener("click", () => {
            panel.hidden = !panel.hidden;
            btn.setAttribute("aria-expanded", String(!panel.hidden));
            if (!panel.hidden) {
                (panel.querySelector(":scope:not(:has(input)) > label textarea") ?? panel).focus();
            }
        });
    });
    list.querySelectorAll("button[data-deny-id]").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const asked = requests.find((r) => r.id === btn.dataset.denyId);
            if (!asked)
                return;
            btn.disabled = true;
            await denyRequest(asked, answerConsole);
            btn.disabled = false;
        });
    });
}
function renderEvents(data) {
    const events = data.recent_events;
    const names = deviceNames(data.devices);
    const tbody = byId("events-tbody");
    const users = data.users ?? [];
    byId("events-deleted").innerHTML = deletedOfAllHtml("events", users, data.entries_deleted);
    if (events.length === 0) {
        const deleted = users.map(({ id }) => entriesDeletedOf(id)?.events);
        tbody.innerHTML = `<tr><td colspan="5" class="muted">${escapeHtml(emptyListText("No tamper events reported.", deleted))}</td></tr>`;
        return;
    }
    tbody.innerHTML = events
        .map((ev) => `
      <tr>
        <td>${timeHtml(ev.received_at)}</td>
        <td>${severityBadgeHtml(ev.severity)}</td>
        <td class="cell-wrap">${eventKindHtml(ev.kind, parsedDetails(ev.metadata_json))}</td>
        <td class="cell-wrap">${namedHtml(names.get(ev.device_id), ev.device_id)}</td>
        <td class="cell-wrap">${lateReleaseHtml(ev)}${eventFieldsHtml(ev.metadata_json)}</td>
      </tr>`)
        .join("");
    if (data.events_not_shown > 0) {
        tbody.innerHTML += `<tr><td colspan="5" class="muted">${data.events_not_shown} more events are not shown, ${data.severe_events_not_shown} of them HIGH_TAMPER or above.</td></tr>`;
    }
}
const GAP_CAUSES = {
    unknown: "Cause unknown",
    server_down: "The Vigil server was not running",
    restarted: "Vigil was restarted, or the device was off, going by the uptime the device reports",
    stopped_or_asleep: "Vigil was stopped or the device was asleep for part of this time, going by the uptime the device reports",
    disconnected: "The device reports that Vigil kept running, but its heartbeats did not get here",
    travel_window: "Approved travel window. The device reports that Vigil kept running",
    pause: "During an approved pause of filtering. The device reports that Vigil kept running",
    offline_journal_intact: "The device was offline. Its signed journal shows that Vigil kept running throughout",
};
function plural(count, one, many) {
    return `${count} ${count === 1 ? one : many}`;
}
function gapBadge(gap) {
    if (gap.ended_at === null)
        return `<span class="badge badge-bad">STILL SILENT</span>`;
    if (gap.cause === "server_down")
        return `<span class="badge badge-info">SERVER DOWN</span>`;
    if (gap.cause === "offline_journal_intact") {
        return `<span class="badge badge-info">OFFLINE, JOURNAL INTACT</span>`;
    }
    if (gap.kind === "sequence")
        return `<span class="badge badge-warn">HEARTBEATS LOST</span>`;
    return gap.cause === "unknown"
        ? `<span class="badge badge-bad">UNEXPLAINED</span>`
        : `<span class="badge badge-warn">ENDED</span>`;
}
function gapCauseText(gap, hasLeft) {
    if (gap.ended_at === null)
        return "The cause can be judged once the device reports again";
    if (gap.ended_by_release && hasLeft) {
        return "Somebody left Vigil alone on the device before it reported again. Cause unknown";
    }
    if (gap.ended_by_release)
        return "The device was released before it reported again. Cause unknown";
    return GAP_CAUSES[gap.cause] ?? "Cause unknown";
}
function gapNotes(gap) {
    const notes = [];
    if (gap.server_down_sec > 0) {
        notes.push(`The Vigil server was not running for ${formatDuration(gap.server_down_sec)} of it.`);
    }
    notes.push(...gap.grants.map((grant) => gapGrantNote(grant, gap.duration_sec, formatDuration)));
    if (gap.grants.some((grant) => grant.kind === "pause")) {
        notes.push("A pause does not excuse silence.");
    }
    if (gap.skipped_heartbeats) {
        notes.push(`${plural(gap.skipped_heartbeats, "numbered heartbeat", "numbered heartbeats")} never arrived.`);
    }
    if (gap.uptime_after_sec !== null) {
        const before = gap.uptime_before_sec === null ? "unknown" : formatDuration(gap.uptime_before_sec);
        notes.push(`Uptime reported by the device: ${before} before, ${formatDuration(gap.uptime_after_sec)} after.`);
    }
    return notes;
}
function gapCard(gap, deviceName, hasLeft) {
    const headline = gap.kind === "sequence"
        ? `${deviceName}: heartbeats missing within ${formatDuration(gap.duration_sec)}`
        : `${deviceName}: silent for ${formatDuration(gap.duration_sec)}`;
    const until = gap.ended_at === null ? "now" : timeHtml(gap.ended_at);
    return `
    <div class="triage-card">
      <div class="triage-head">
        <strong>${escapeHtml(headline)}</strong>
        ${gapBadge(gap)}
      </div>
      <p>${escapeHtml(gapCauseText(gap, hasLeft))}.</p>
      <p class="muted">${timeHtml(gap.started_at)} until ${until}</p>
      <p class="muted">${escapeHtml(gapNotes(gap).join(" "))}</p>
      ${findingList(gap.findings)}
    </div>`;
}
/// A finding: the summary first, then what each signal said, then what was not available.
function findingHtml(finding) {
    const unavailable = unavailableText(finding);
    return `
      <p>${escapeHtml(findingText(finding))}</p>
      <ul>${evidenceLines(finding)
        .map((line) => `<li>${escapeHtml(line)}</li>`)
        .join("")}</ul>
      ${unavailable === null ? "" : `<p class="muted">${escapeHtml(unavailable)}</p>`}
      <p class="muted">${timeHtml(finding.started_at)} until ${timeHtml(finding.ended_at)}</p>`;
}
function findingList(findings) {
    if (findings.length === 0)
        return "";
    return findings.map(findingHtml).join("");
}
function unattachedFindings(findings, label) {
    if (findings.length === 0)
        return "";
    const cards = findings
        .map((finding) => `
    <div class="triage-card">
      <div class="triage-head">
        <strong>${escapeHtml(label(finding.device_id))}: signals disagree</strong>
        <span class="badge badge-warn">FINDING</span>
      </div>
      ${findingHtml(finding)}
    </div>`)
        .join("");
    return `<p class="muted">Signals that disagree outside any silent period, latest first:</p>${cards}`;
}
function silenceText({ silence, window }) {
    const parts = [
        `Last ${plural(window.days, "day", "days")}: ${plural(silence.gap_count, "silent period", "silent periods")}`,
    ];
    if (silence.open_gap_count > 0)
        parts.push(`${silence.open_gap_count} still open`);
    if (silence.gap_count > 0) {
        parts.push(`${formatDuration(silence.silent_sec)} in total while the server was running`);
    }
    if (silence.server_down_sec > 0) {
        parts.push(`${formatDuration(silence.server_down_sec)} while it was not`);
    }
    if (silence.sequence_gap_count > 0) {
        parts.push(`heartbeats lost ${plural(silence.sequence_gap_count, "other time", "other times")}`);
    }
    return `${parts.join(", ")}.`;
}
function renderGapsUnknown(view) {
    byId(`${view}-gaps-list`).innerHTML =
        `<p class="muted">Not loaded, so whether devices were silent is unknown.</p>`;
}
function renderGaps(view, users, devices, roles = new Map()) {
    const container = byId(`${view}-gaps-list`);
    if (users.length === 0) {
        container.innerHTML = `<p class="muted">No assigned protected users yet.</p>`;
        return;
    }
    const names = deviceNames(devices);
    const left = new Set(devices.filter(hasLeftAlone).map((d) => d.id));
    const label = view === "user" ? deviceLabels(devices) : (id) => names.get(id) ?? id;
    container.innerHTML = users
        .map((user, index) => {
        const role = view === "mod" ? roles.get(user.user_id) : undefined;
        const badge = role === undefined ? "" : ` ${roleBadgeHtml(role)}`;
        return `
      <h3 data-gap-heading="${index}" tabindex="-1">${escapeHtml(user.display_name)}${badge}</h3>
      <p class="muted">${escapeHtml(silenceText(user))}</p>
      <p class="muted">${escapeHtml(pauseTotalText(user.pauses, formatDuration))}</p>
      ${unattachedFindings(user.gaps.findings, label)}
      ${user.gaps.gaps.length === 0
            ? `<p class="muted">No silent periods have been recorded.</p>`
            : user.gaps.gaps.map((gap) => gapCard(gap, label(gap.device_id), left.has(gap.device_id))).join("")}
      ${user.gaps.older > 0
            ? `<button type="button" class="btn" data-older-gaps="${index}" aria-label="Show older silent periods for ${escapeHtml(user.display_name)} (${user.gaps.older})">Show Older (${user.gaps.older})</button>`
            : ""}`;
    })
        .join("");
    container.querySelectorAll("button[data-older-gaps]").forEach((btn) => {
        const index = Number(btn.dataset.olderGaps);
        const user = users[index];
        if (!user)
            return;
        btn.addEventListener("click", async () => {
            btn.disabled = true;
            try {
                const page = await fetchOlderGaps(view, user);
                if (!btn.isConnected)
                    return;
                user.gaps = { ...page, gaps: [...user.gaps.gaps, ...page.gaps], findings: user.gaps.findings };
                renderGaps(view, users, devices, roles);
                const nextFocus = container.querySelector(`button[data-older-gaps="${index}"]`) ??
                    container.querySelector(`h3[data-gap-heading="${index}"]`);
                nextFocus?.focus();
            }
            catch (err) {
                btn.disabled = false;
                setViewStatus(view, reportFailure(`${view}_older_gaps`, err), true);
            }
        });
    });
}
function fetchOlderGaps(view, user) {
    const path = `${encodeURIComponent(user.user_id)}/gaps?before=${user.gaps.next_before}`;
    return view === "mod"
        ? apiFetch(`/api/v1/mod/users/${path}`)
        : userFetch(`/api/v1/user/${path}`);
}
function renderModeratorViews(views) {
    const box = byId("user-moderator-views");
    if (!views) {
        box.innerHTML = `<p class="muted">Unknown. Who opened your record could not be loaded.</p>`;
        return;
    }
    if (views.length === 0) {
        box.innerHTML = `<p class="muted">Nobody is assigned to you as an ally.</p>`;
        return;
    }
    const now = Date.now() / 1000;
    box.innerHTML = views
        .map((v) => `<p><strong>${escapeHtml(v.display_name)}:</strong> ${escapeHtml(recordViewText(v, now))}</p>`)
        .join("");
}
function renderSignInChanges(view, changes) {
    const box = byId(`${view}-sign-in-changes`);
    if (!changes) {
        box.innerHTML = mutedText("Unknown. Changes to how moderators sign in could not be loaded.");
        return;
    }
    if (changes.length === 0) {
        box.innerHTML = mutedText("No change has been recorded.");
        return;
    }
    box.innerHTML = changes
        .map((change) => {
        const { text, badge, label } = describeSignInChange(change.change_kind);
        return `
        <div class="card-row">
          <div>
            <strong>${escapeHtml(change.display_name)}</strong> ${escapeHtml(text)}
            <div class="muted">${timeHtml(change.changed_at)}</div>
          </div>
          <span class="badge ${badge}">${escapeHtml(label)}</span>
        </div>`;
    })
        .join("");
}
function renderUserSummary(summary) {
    const label = deviceLabels(summary.devices);
    byId("user-streak-days").textContent = showOrUnknown(summary.clean_streak_days, (days) => `${days}d`);
    byId("user-protection-score").textContent = showOrUnknown(summary.protection_score, (score) => `${score} / 100`);
    byId("user-active-devices").innerHTML = topNumberHtml(healthyDevices(summary.devices, summary.running_pauses));
    byId("user-policy-version").textContent =
        summary.active_policy_version === null
            ? "None"
            : showOrUnknown(summary.active_policy_version, (version) => `v${version}`);
    renderTriage(byId("user-triage-list"), summary.triage, summary.devices, (item) => escapeHtml(`${label(item.device_id)} (${item.platform})`));
    renderKeptTimes("user", summary.kept_times);
    renderCheckIns(byId("user-checkins-list"), summary.recent_check_ins, summary.entries_deleted);
    askAccess.show(summary);
    askAppTime.show(summary);
    void ruleChanges.show(summary.user_id, label);
    void userReviews.show(summary.user_id);
    recordCopy.show(summary.user_id);
    void excludedSites.show(summary.user_id, label);
    void ownHolds.show(summary.user_id);
    void deleteRecord.show(summary.user_id);
    void userLeavingAllies.show(`/api/v1/user/${encodeURIComponent(summary.user_id)}/leaving-allies`);
    void ownTrends.show(summary.user_id, label);
    void ownSuggestions.show(summary.user_id, summary.entries_deleted);
    byId("user-allies").innerHTML = ownAlliesHtml(summary.allies, summary.ally_invitations);
    ownInvitations.show(summary.user_id);
    renderModeratorViews(summary.moderator_views);
    renderKeyHolders("user", summary.key_checks, KEY_HOLDERS_UNKNOWN, summary.devices);
    renderSignInChanges("user", summary.moderator_sign_in_changes);
    renderLogCheckpoint("user-log-checkpoint", summary.log_checkpoint);
    const devicesBox = byId("user-devices-list");
    if (summary.devices.length === 0) {
        devicesBox.innerHTML = `<p class="muted">No devices enrolled yet.</p>`;
    }
    else {
        devicesBox.innerHTML = summary.devices
            .map((d) => `
        <div class="card-row">
          <div>
            <strong>${escapeHtml(label(d.id))}</strong> (${escapeHtml(d.platform)})
            <div class="muted">Last check-in: ${timeHtml(d.last_heartbeat_at)}</div>
            ${deletedHeartbeatsHtml(d.heartbeats_deleted)}
            ${runningPausesHtml(d, summary.running_pauses, "user")}
            ${setUpAgainHtml(d, summary.devices)}
            ${browsersOf(d, summary.browser_coverage ?? [], true)}
            ${categoriesOf(d, summary.category_coverage ?? [])}
            ${unlistedOf(d, summary.unlisted_sites ?? [])}
            ${picturesOf(d, summary.unlisted_sites ?? [], summary.browser_coverage ?? [])}
            ${limitsOf(d, summary.limit_enforcement ?? [])}
            ${connectionsOf(d, summary.unnamed_connections ?? [])}
            ${setUpHtml(d, summary.devices, Date.now() / 1000)}
            ${enrollerHtml(d.id, summary.device_enrollers ?? [], d.deadman_state === "unenrolled")}
            ${appBlocksOf(d, summary.app_blocks ?? [])}
            ${supportCodesHtml([d.id])}
          </div>
          <div class="actions">
            ${tierBadgeHtml(d.protection_tier)}
            ${deviceStateHtml(d)}
            ${releaseBadge(d, summary.release_keys ?? [])}
          </div>
        </div>`)
            .join("");
    }
    if (summary.gaps && summary.silence && summary.pauses && summary.window) {
        const { user_id, display_name, gaps, silence, pauses, window } = summary;
        renderGaps("user", [{ user_id, display_name, gaps, silence, pauses, window }], summary.devices);
    }
    byId("user-portal-output").textContent = JSON.stringify(summary, null, 2);
}
function renderUserUnavailable() {
    for (const id of ["streak-days", "protection-score", "active-devices", "policy-version"]) {
        byId(`user-${id}`).textContent = UNKNOWN;
    }
    renderTriage(byId("user-triage-list"), undefined, []);
    renderKeptTimes("user", undefined);
    renderCheckIns(byId("user-checkins-list"), undefined);
    askAccess.showUnavailable();
    askAppTime.showUnavailable();
    ruleChanges.showUnavailable();
    userReviews.showUnavailable();
    recordCopy.showUnavailable();
    excludedSites.showUnavailable();
    ownHolds.showUnavailable();
    void deleteRecord.showUnavailable();
    userLeavingAllies.showUnavailable();
    ownTrends.showUnavailable();
    ownSuggestions.showUnavailable();
    byId("user-allies").innerHTML = ownAlliesHtml(undefined, undefined);
    ownInvitations.showUnavailable();
    renderModeratorViews(undefined);
    renderKeyHolders("user", undefined, KEY_HOLDERS_UNKNOWN);
    renderSignInChanges("user", undefined);
    renderGapsUnknown("user");
    renderTimeUse("user", undefined, "Your week of time use is unknown, because it could not be loaded.");
    byId("user-devices-list").innerHTML = mutedText("Could not load devices, so it is unknown whether one is paused.");
    byId("user-log-checkpoint").textContent = "Could not load a checkpoint.";
    byId("user-portal-output").textContent = "Could not load the summary.";
}
// Without a session, a view has nothing but its sign-in card. While somebody is signed in, everything stays, also when it could
// not be loaded, so that a failure never looks like being signed out.
function showSections(view, isShown) {
    byId(`panel-${view}`).toggleAttribute("data-signed-out", !isShown);
}
function showSessionControls() {
    const modSession = byId("mod-session");
    const noAccount = byId("no-account");
    syncModeratorSession({ form: loginForm, password: loginPassword, session: modSession, next: noAccount }, loginForm, sessionToken !== null);
    noAccount.hidden = sessionToken !== null;
    for (const [view, token] of [["mod", sessionToken], ["user", userToken]]) {
        byId(`${view}-sign-in`).hidden = token !== null;
        byId(`${view}-session-line`).hidden = token === null;
        if (token !== null)
            showSections(view, true);
    }
    passwords.showFor(sessionToken !== null);
    syncUserSession({
        form: userLoginForm,
        code: userLoginCode,
        idBox: userIdBox,
        session: byId("user-session"),
    }, userToken !== null);
}
// End the session on the server first. If that fails, the token still works, so the page keeps it and
// says so. Loading the page again removes everything that the session showed.
async function handleLogout(view, everywhere) {
    const path = `/api/v1/${view}/${everywhere ? "logout-all" : "logout"}`;
    const token = view === "mod" ? sessionToken : userToken;
    let notice = everywhere
        ? "Signed out here and on every other device"
        : "Signed out. The session no longer works";
    try {
        await apiFetch(path, { method: "POST" }, token);
    }
    catch (err) {
        if (!(err instanceof HttpError && err.status === 401)) {
            setViewStatus(view, reportFailure("sign_out", err), true);
            return;
        }
        notice = everywhere
            ? "This session had already ended, so other sessions were not ended. Sign in again to end them"
            : "This session had already ended";
    }
    // Without the token, so that a session that another tab started in the meantime does not open here either.
    localStorage.removeItem(view === "mod" ? "vigil_mod_token" : "vigil_user_token");
    if (view === "user")
        forgetDeletion();
    if (token !== null)
        (view === "mod" ? forgetModeratorSession : forgetUserSession)(token);
    sessionStorage.setItem(SIGNED_OUT_NOTICES[view], notice);
    window.location.replace(`/?tab=${view}`);
}
async function handleLogin() {
    const email = loginEmail.value.trim();
    const password = loginPassword.value;
    if (looksLikeVigilKey(password)) {
        loginPassword.value = "";
        setStatus("That is a signing key, not your password. It was not sent.", true, "password");
        return;
    }
    try {
        // Without a token, because a wrong password is a 401 too and says nothing about a session.
        const init = { method: "POST", body: JSON.stringify({ email, password }) };
        const res = await apiFetch("/api/v1/mod/login", init, null);
        sessionToken = res.token;
        localStorage.setItem("vigil_mod_token", sessionToken);
        showSessionControls();
        await loadDashboard();
    }
    catch (err) {
        setStatus(reportFailure("sign_in", err), true);
    }
}
async function handleOfflineCalc() {
    const deviceId = byId("offline-device-id").value.trim();
    const challenge = byId("offline-challenge").value.trim();
    const action = byId("offline-action").value;
    const token = sessionToken;
    try {
        const res = await apiFetch(`/api/v1/mod/devices/${encodeURIComponent(deviceId)}/offline-code`, {
            method: "POST",
            body: JSON.stringify({ challenge, action }),
        });
        byId("offline-result").textContent = `${res.response_code} (${res.action})`;
        setStatus("Computed single-use offline response code");
    }
    catch (err) {
        const failure = reportFailure("offline_code", err);
        if (sessionToken === token || sessionToken === null)
            setStatus(failure, true);
    }
}
async function fetchUserSummary(userId, notice) {
    const thisLoad = ++latestUserLoad;
    renderGapsUnknown("user");
    try {
        const summary = await userFetch(`/api/v1/user/${encodeURIComponent(userId)}/summary`);
        if (thisLoad !== latestUserLoad)
            return;
        renderUserSummary(summary);
        showSections("user", true);
        parts.user.show();
        void loadUserTimeUse(userId, thisLoad);
        setViewStatus("user", notice ?? `Loaded transparent accountability summary for ${summary.display_name}`, false, notice !== undefined);
    }
    catch (err) {
        if (thisLoad !== latestUserLoad)
            return;
        renderUserUnavailable();
        if (userToken !== null)
            parts.user.show();
        throw err;
    }
}
async function loadUserTimeUse(userId, thisLoad) {
    renderTimeUse("user", undefined, "Loading your week of time use…");
    try {
        const week = await userFetch(`/api/v1/user/${encodeURIComponent(userId)}/time-use`);
        if (thisLoad === latestUserLoad)
            renderTimeUse("user", week, "");
    }
    catch (err) {
        if (thisLoad !== latestUserLoad)
            return;
        renderTimeUse("user", undefined, "Your week of time use is unknown, because it could not be loaded.");
        showInBanner("user", reportFailure("user_time_use", err), true);
    }
}
// The server says whose session it is, so no ID is stored that could belong to someone else.
async function restoreUserView(requestedUser) {
    const idField = byId("user-portal-id");
    if (requestedUser) {
        idField.value = requestedUser;
    }
    const token = userToken;
    if (token === null) {
        // This browser may still know of a deletion that has been carried out since.
        void deleteRecord.showUnavailable();
        if (requestedUser)
            await handleUserSummary();
        return;
    }
    setViewStatus("user", "Loading your summary", false, false);
    try {
        const { user_id } = await userFetch("/api/v1/user/session");
        if (userToken !== token)
            return;
        signedInUserId = user_id;
        idField.value = user_id;
        const isForAnother = requestedUser !== null && requestedUser !== user_id;
        await fetchUserSummary(user_id, isForAnother
            ? "The link you opened is for another user. This is your own summary"
            : undefined);
    }
    catch (err) {
        if (userToken === null) {
            setUserStatus(USER_SESSION_ENDED, true);
        }
        else if (userToken === token) {
            renderUserUnavailable();
            parts.user.show();
            setUserStatus(reportFailure("user_summary", err), true);
        }
    }
}
async function handleUserLogin() {
    const codeEl = byId("user-login-code");
    if (looksLikeVigilKey(codeEl.value)) {
        codeEl.value = "";
        setUserStatus("That is a signing key, not a sign-in code. It was not sent.", true, "login_code");
        return;
    }
    try {
        const res = await apiFetch("/api/v1/user/login", {
            method: "POST",
            body: JSON.stringify({ login_code: codeEl.value.trim() }),
        }, null);
        userToken = res.token;
        localStorage.setItem("vigil_user_token", userToken);
        showSessionControls();
        signedInUserId = res.user_id;
        codeEl.value = "";
        byId("user-portal-id").value = res.user_id;
        await handleUserSummary();
    }
    catch (err) {
        setUserStatus(reportFailure("user_sign_in", err), true);
    }
}
async function handleCreateLoginCode() {
    const select = byId("mod-checkin-user");
    const userId = select.value.trim();
    const user = select.selectedOptions[0]?.text ?? userId;
    if (!userId) {
        setStatus("Select a protected user before creating a sign-in code", true);
        return;
    }
    const token = sessionToken;
    try {
        const res = await apiFetch(`/api/v1/mod/users/${encodeURIComponent(userId)}/login-code`, { method: "POST" });
        byId("mod-login-code").textContent = res.login_code;
        setStatus(`Sign-in code for ${user} expires ${localTime(res.expires_at)}`);
    }
    catch (err) {
        const failure = reportFailure("create_sign_in_code", err);
        if (sessionToken === token || sessionToken === null)
            setStatus(failure, true);
    }
}
async function handleUserSummary() {
    const userId = byId("user-portal-id").value.trim();
    try {
        await fetchUserSummary(userId);
    }
    catch (err) {
        setUserStatus(reportFailure("user_summary", err), true);
    }
}
async function handleModCheckIn() {
    const userId = byId("mod-checkin-user").value.trim();
    const mood = byId("mod-checkin-mood").value;
    const noteEl = byId("mod-checkin-note");
    const note = noteEl.value.trim();
    if (!userId) {
        setStatus("Select a protected user before sending a note", true, "user");
        return;
    }
    try {
        await apiFetch(`/api/v1/mod/users/${encodeURIComponent(userId)}/check-ins`, {
            method: "POST",
            body: JSON.stringify({ mood, note }),
        });
        noteEl.value = "";
        await loadModeratorCheckIns(userId);
        await loadDashboard("Sent ally note to shared accountability feed");
    }
    catch (err) {
        setStatus(reportFailure("send_ally_note", err), true);
    }
}
async function handleUserCheckIn() {
    const userId = byId("user-portal-id").value.trim();
    const mood = byId("user-checkin-mood").value;
    const noteEl = byId("user-checkin-note");
    const note = noteEl.value.trim();
    if (!userId) {
        setUserStatus("Sign in and load your summary before posting a daily check-in", true);
        return;
    }
    const saved = byId("user-checkin-saved");
    saved.hidden = true;
    let checkIn;
    try {
        checkIn = await userFetch(`/api/v1/user/${encodeURIComponent(userId)}/check-ins`, {
            method: "POST",
            body: JSON.stringify({ mood, note }),
        });
    }
    catch (err) {
        setUserStatus(reportFailure("save_check_in", err), true);
        return;
    }
    noteEl.value = "";
    saved.innerHTML = `Your check-in was saved, ${timeHtml(checkIn.created_at)}.`;
    saved.hidden = false;
    try {
        await fetchUserSummary(userId, "Saved your daily accountability check-in");
    }
    catch (err) {
        showLoadFailure("user", `Your check-in was saved. ${reportFailure("user_summary", err)}`);
    }
}
function activateTab(target) {
    recordTab(target);
    const buttons = document.querySelectorAll("[data-tab]");
    buttons.forEach((b) => {
        const isSelected = b.dataset.tab === target;
        b.classList.toggle("active", isSelected);
        b.setAttribute("aria-selected", String(isSelected));
        b.tabIndex = isSelected ? 0 : -1;
    });
    document.querySelectorAll("[data-panel]").forEach((panel) => {
        panel.hidden = panel.dataset.panel !== target;
    });
}
function setupTabs() {
    const buttons = document.querySelectorAll("[data-tab]");
    buttons.forEach((btn, index) => {
        btn.addEventListener("click", () => {
            if (btn.dataset.tab) {
                activateTab(btn.dataset.tab);
            }
        });
        btn.addEventListener("keydown", (ev) => {
            if (ev.altKey || ev.ctrlKey || ev.metaKey || ev.shiftKey)
                return;
            const next = tabForKey(ev.key, index, buttons.length);
            if (next === null)
                return;
            ev.preventDefault();
            buttons[next]?.focus();
            buttons[next]?.click();
        });
    });
}
function setupTabHistory() {
    window.addEventListener("popstate", () => activateTab(tabFromSearch(window.location.search)));
}
function onSubmit(form, handler) {
    let pending = false;
    form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (pending)
            return;
        pending = true;
        void handler().finally(() => {
            pending = false;
            const view = VIEWS.find((name) => byId(`panel-${name}`).contains(form));
            if (view)
                keepRefusal(view);
        });
    });
}
window.addEventListener("DOMContentLoaded", () => {
    setupTabs();
    setupTabHistory();
    setupTableScroll();
    onSubmit(loginForm, handleLogin);
    onSubmit(passwords.changeForm, passwords.change);
    onSubmit(passwords.startForm, passwords.start);
    onSubmit(passwords.finishForm, passwords.recover);
    onSubmit(byId("offline-form"), handleOfflineCalc);
    onSubmit(byId("user-login-form"), handleUserLogin);
    onSubmit(askAccess.form, askAccess.submit);
    onSubmit(askAppTime.form, askAppTime.submit);
    onSubmit(ownSuggestions.form, ownSuggestions.submit);
    onSubmit(siteForm.form, siteForm.submit);
    onSubmit(publishRules.form, publishRules.submit);
    onSubmit(limitsEditor.form, limitsEditor.submit);
    onSubmit(promptsEditor.form, promptsEditor.submit);
    onSubmit(exitWaitEditor.form, exitWaitEditor.submit);
    onSubmit(pauseDevice.form, pauseDevice.submit);
    onSubmit(dnsProfiles.form, dnsProfiles.submit);
    onSubmit(releaseDevice.form, releaseDevice.submit);
    onSubmit(changeHolders.form, changeHolders.submit);
    onSubmit(addDevice.personForm, addDevice.submitPerson);
    onSubmit(addDevice.deviceForm, addDevice.submitDevice);
    onSubmit(moderators.roleForm, moderators.submitRole);
    onSubmit(allyInvitations.inviteForm, allyInvitations.submitInvitation);
    onSubmit(alertChannels.form, alertChannels.submit);
    onSubmit(alertChannels.emailForm, alertChannels.submitEmail);
    onSubmit(alertChannels.codeForm, alertChannels.submitCode);
    onSubmit(keyChecks.form, keyChecks.submit);
    onSubmit(byId("organization-form"), organization.submit);
    byId("mod-login-code-btn").addEventListener("click", () => void handleCreateLoginCode());
    onSubmit(byId("user-portal-form"), handleUserSummary);
    onSubmit(ownInvitations.form, ownInvitations.submitInvitation);
    onSubmit(ownTrends.form, ownTrends.submit);
    onSubmit(ownHolds.setForm, ownHolds.set);
    onSubmit(ownHolds.openForm, ownHolds.open);
    onSubmit(deleteRecord.form, deleteRecord.confirm);
    onSubmit(deleteAccount.form, deleteAccount.ask);
    onSubmit(byId("mod-checkin-form"), handleModCheckIn);
    onSubmit(byId("user-checkin-form"), handleUserCheckIn);
    byId("mod-checkin-user").addEventListener("change", (e) => {
        const target = e.currentTarget;
        const selected = moderatorUsers.find((u) => u.id === target.value);
        syncSelectedUser(selected);
        void loadModeratorCheckIns(target.value);
        void loadModeratorTimeUse(target.value);
        void loadModeratorKeyHolders(target.value);
        void modRuleChanges.show(target.value, deviceLabels(moderatorDevices));
        void modReviews.show(target.value, selected !== undefined && canModeratorAct(selected.role));
        void modExcludedSites.show(target.value, deviceLabels(moderatorDevices));
        void modDeletions.show(target.value);
        void modHolds.show(target.value, selected !== undefined && canModeratorAct(selected.role));
    });
    byId("refresh-btn").addEventListener("click", () => void loadDashboard());
    byId("user-refresh-btn").addEventListener("click", () => void restoreUserView(null));
    for (const view of VIEWS) {
        byId(`${view}-logout-btn`).addEventListener("click", () => void handleLogout(view, false));
        byId(`${view}-logout-all-btn`).addEventListener("click", () => void handleLogout(view, true));
    }
    showSessionControls();
    onSessionGone("vigil_mod_token", () => endedInAnotherTab("mod"));
    onSessionGone("vigil_user_token", () => endedInAnotherTab("user"));
    for (const view of VIEWS) {
        const notice = sessionStorage.getItem(SIGNED_OUT_NOTICES[view]);
        sessionStorage.removeItem(SIGNED_OUT_NOTICES[view]);
        if (notice) {
            setViewStatus(view, notice);
        }
    }
    keepKeysOut(loginEmail, loginPassword, () => setStatus("Your signing key was in the sign-in form. It was taken out and not sent. Use your email address and password.", true));
    void loadProfiles();
    // The dashboard and the summary use the plain words, so they come after them.
    const choicesLoaded = loadBlockChoices();
    if (sessionToken) {
        setViewStatus("mod", LOADING_DASHBOARD, false, false);
        void choicesLoaded.then(() => loadDashboard());
    }
    const params = new URLSearchParams(window.location.search);
    const requestedTab = params.get("tab");
    const requestedUser = params.get("user_id");
    if (requestedTab === "user" || requestedUser) {
        activateTab("user");
    }
    void choicesLoaded.then(() => restoreUserView(requestedUser));
});
