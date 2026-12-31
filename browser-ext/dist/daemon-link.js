// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Gets an ally's grants and policy from the Vigil daemon on the same computer, through the program that the browser
// starts for this extension. A grant or a policy counts only with the signature of the ally, and a time only with that
// of the server. How long ago the server signed it is not signed.
import { readAllyAnswer } from "./ask-ally.js";
import { readSiteAnswer } from "./ask-site.js";
import { isHostName, isTextList, readKeywords, SignedClock, verifyGrant, verifyPolicy, verifyServerTime, } from "./grants.js";
import { isInterrupts } from "./interrupts.js";
import { hasListsOf } from "./policy.js";
/** The name in the file that tells the browser about `vigil-browser-helper`. */
const NATIVE_HOST = "org.exokomodo.vigil";
/** How long a page that is blocked otherwise waits for the daemon after a start. */
const ANSWER_TIMEOUT_MS = 2000;
/** How long the block page waits for what became of a request to the ally. The daemon may be waiting for the server. */
const ALLY_TIMEOUT_MS = 20_000;
/** `SINGLE_USE_SECS` in crates/vigil-core/src/grant_use.rs. */
const SINGLE_USE_SECS = 3600;
/** `MAX_HOST_BYTES` in crates/vigil-daemon/src/browser_link.rs. The daemon ends the connection over a longer one. */
const MAX_HOST_LENGTH = 253;
const PAGE_HOSTS = new Set([
    "site",
    "step",
    "part",
    "denied",
    "not_listed",
    "list_missing",
]);
const PICTURE_HOSTS = new Set(["known", "approved", "unknown", "list_missing"]);
/** The fields that have the answers to questions for the ally. */
const ANSWER_FIELDS = ["ally", "asked_site"];
function startClock(reached) {
    try {
        return new SignedClock(reached);
    }
    catch {
        return new SignedClock();
    }
}
/** Reads what `saveUses` stored. Throws on anything else, because a use that is forgotten could begin again. */
function readUses(stored) {
    if (stored === undefined) {
        return new Map();
    }
    if (!Array.isArray(stored) ||
        !stored.every((use) => Array.isArray(use) && typeof use[0] === "string" && Number.isFinite(use[1]))) {
        throw new TypeError("these are not the uses of grants");
    }
    return new Map(stored);
}
function isForUser(rules, { user }) {
    return user === undefined || rules.user_id === user;
}
/** Reads what `saveRules` stored. `null` if there is nothing for these keys. */
function readRules(stored, keys) {
    if (stored === undefined) {
        return null;
    }
    const rules = stored;
    if (typeof rules?.user_id !== "string" ||
        !Number.isSafeInteger(rules.policy_version) ||
        typeof rules.block_image_search !== "boolean" ||
        typeof rules.block_video_search !== "boolean") {
        throw new TypeError("these are not the rules of an ally");
    }
    // Rules from before this extension knew the field had no such section.
    const { block_unlisted_sites = false } = rules;
    if (typeof block_unlisted_sites !== "boolean") {
        throw new TypeError("these are not the rules of an ally");
    }
    // Rules from before this extension knew the next ones. The next copy of the policy says what it has.
    const excluded_sites = rules.excluded_sites ?? null;
    if (excluded_sites !== null && !isTextList(excluded_sites)) {
        throw new TypeError("these are not the rules of an ally");
    }
    const keywords = rules.keywords ?? null;
    if (keywords !== null && !readKeywords(keywords)) {
        throw new TypeError("these are not the rules of an ally");
    }
    const storedPrompts = rules.interrupts ?? null;
    // Rules from before this extension knew `words` and `adult_pages`. Nobody knows the prompts then, as with a field that
    // was not known at all, and the next copy of the policy says what they are.
    const interrupts = isInterrupts(storedPrompts) ? storedPrompts : null;
    if (storedPrompts !== null && interrupts === null && !isInterrupts(storedPrompts, true)) {
        throw new TypeError("these are not the rules of an ally");
    }
    const hide_unknown_site_images = rules.hide_unknown_site_images ?? null;
    const approved_sites = rules.approved_sites ?? [];
    if (![null, true, false].includes(hide_unknown_site_images) || !isTextList(approved_sites)) {
        throw new TypeError("these are not the rules of an ally");
    }
    const report_findings = rules.report_findings ?? null;
    if (![null, true, false].includes(report_findings)) {
        throw new TypeError("these are not the rules of an ally");
    }
    const isForKeys = rules.ally === keys.ally && rules.device === keys.device && isForUser(rules, keys);
    if (!isForKeys)
        return null;
    const later = { keywords, excluded_sites, report_findings, interrupts, hide_unknown_site_images, approved_sites };
    return { ...rules, block_unlisted_sites, ...later };
}
export class DaemonLink {
    #keys;
    #host;
    #clock;
    /** `null` when they cannot be read. No single-use grant counts then. */
    #uses;
    /** The newest rules that the ally signed. Unlike grants, they stay when the daemon is gone. */
    #rules;
    /** Settles when the uses are saved. One after the other, so that an old list never replaces a newer one. */
    #saving = Promise.resolve();
    #port = null;
    #grants = [];
    /** Settles when the daemon has answered, or will not. */
    #answered = Promise.resolve();
    /** What the page that the user looks at is for, or null if they do not look at this browser. */
    #front = null;
    /** An older daemon ends the connection over a message that it does not know. */
    #readsFront = false;
    /** The same goes for each question about a host, and for whether pictures are hidden. */
    #answers = new Set();
    /** Who waits for the answer about a host. */
    #questions = {
        page: new Map(),
        pictures: new Map(),
    };
    /** Whether the daemon can ask the ally to get in touch. An older one ends the connection over it. */
    #asksAlly = false;
    /** Whether the daemon can ask the ally for a site, for this account. An older one ends the connection over it. */
    #asksSites = false;
    /** Settles when the last question for the ally has its answer. The answers do not say which question they are for. */
    #allyQuestions = Promise.resolve();
    /** Takes the answer to the question for the ally that is under way, and the field that has it. */
    #allyAnswer = null;
    /** Whether the daemon was told that this browser hides pictures on unknown sites. */
    #saidHides = false;
    /** An older daemon ends the connection over a finding. */
    #readsFindings = false;
    /** Whether this browser recognises everything that is reported under the rules it is given, and nothing was lost. */
    #canReport = () => false;
    /** Whether the daemon was told that this browser reports findings. */
    #saidReports = false;
    /** `null` unless an administrator set the keys that grants are checked with. */
    static forPolicy(policy, host) {
        if (!policy?.ally_public_key || !policy.server_public_key || !policy.device_id) {
            return null;
        }
        const { ally_public_key: ally, server_public_key: server, device_id: device, user_id: user } = policy;
        const keys = { ally, server, device, user };
        return new DaemonLink(keys, host);
    }
    constructor(keys, host) {
        this.#keys = keys;
        this.#host = host;
        this.#clock = host.loadTime().then(startClock, () => startClock(undefined));
        this.#uses = host.loadUses().then(readUses).catch((error) => {
            console.error("vigil: uses of grants not read", error);
            return null;
        });
        this.#rules = host
            .loadRules()
            .then((stored) => readRules(stored, keys))
            .catch((error) => {
            // The daemon sends them again.
            console.error("vigil: signed rules not read", error);
            return null;
        });
    }
    isFor(policy) {
        const { ally, server, device, user } = this.#keys;
        return (policy?.ally_public_key === ally &&
            policy.server_public_key === server &&
            policy.device_id === device &&
            policy.user_id === user);
    }
    /** Connects, unless there is a connection. */
    connect() {
        if (this.#port) {
            return;
        }
        this.#answered = new Promise((resolve) => {
            setTimeout(resolve, ANSWER_TIMEOUT_MS);
            let port;
            try {
                port = this.#host.connect(NATIVE_HOST);
            }
            catch {
                resolve();
                return;
            }
            this.#port = port;
            // One after the other, so that an old message never replaces a newer one.
            let work = Promise.resolve();
            port.onMessage.addListener((message) => {
                // Anything else in such a message is no state of the daemon, which would end the grants.
                const field = ANSWER_FIELDS.find((name) => typeof message === "object" && message && Object.hasOwn(message, name));
                if (field) {
                    const waiting = this.#allyAnswer;
                    if (this.#port === port && waiting?.field === field)
                        waiting.settle(message[field]);
                    return;
                }
                if (isAnswer(message)) {
                    if (this.#port === port) {
                        const question = Object.hasOwn(message, "pictures") ? "pictures" : "page";
                        this.#settle(question, message.host, message[question]);
                    }
                    return;
                }
                work = work.then(() => this.#take(port, message)).then(resolve, resolve);
            });
            port.onDisconnect.addListener(() => {
                this.#host.handleDisconnect();
                if (this.#port === port)
                    this.#forget();
                resolve();
            });
        });
    }
    close() {
        this.#port?.disconnect();
        this.#forget();
    }
    /**
     * Tells the daemon what the page that the user looks at is for, or null if they do not look at this browser. It
     * learns no website.
     */
    tellFront(front) {
        this.#front = front;
        if (!this.#readsFront)
            return;
        try {
            this.#port?.postMessage({ front });
        }
        catch (error) {
            // The daemon counts the time as unknown.
            console.error("vigil: use of the browser not reported", error);
        }
    }
    /**
     * What the daemon says about the host of a page, or `null` if it does not say in time, is too old to know, or does
     * not block unlisted sites itself. This is not signed: it can be a reason to block the page and never one to open it.
     */
    async pageHost(host) {
        // No website has such a name.
        if (host.length > MAX_HOST_LENGTH)
            return "not_listed";
        const page = await this.#answerInTime("page", host);
        return PAGE_HOSTS.has(page) ? page : null;
    }
    /**
     * What the daemon says about the pictures of a document at `host`, or `null` if it does not say in time, is too old to
     * know, says something else, or follows no such rule. This is not signed either.
     */
    async picturesAt(host) {
        if (host.length > MAX_HOST_LENGTH)
            return "unknown";
        const pictures = await this.#answerInTime("pictures", host);
        return PICTURE_HOSTS.has(pictures) ? pictures : null;
    }
    #answerInTime(question, host) {
        const late = new Promise((resolve) => setTimeout(() => resolve(null), ANSWER_TIMEOUT_MS));
        return Promise.race([this.#ask(question, host), late]);
    }
    async #ask(question, host) {
        await this.#answered;
        const port = this.#port;
        if (!port || !this.#answers.has(question))
            return null;
        return new Promise((resolve) => {
            const waiting = this.#questions[question];
            waiting.set(host, [...(waiting.get(host) ?? []), resolve]);
            try {
                port.postMessage(question === "page" ? { host } : { document: host });
            }
            catch {
                resolve(null);
            }
        });
    }
    /**
     * Asks the ally to get in touch, or what became of the last request. Only a press of the button may be an `ask`. A
     * question that could not be sent in time is not sent later.
     */
    askAlly(question) {
        return this.#askOnce({ ally: question }, "ally", () => this.#asksAlly, readAllyAnswer);
    }
    /**
     * Asks the ally for the site of `host` with a `reason`, or without one what became of the last request for it. The same
     * rules hold as for `askAlly`.
     */
    askSite(host, reason) {
        if (host.length > MAX_HOST_LENGTH)
            return Promise.resolve(null);
        const message = reason === null ? { site_status: host } : { ask_site: { host, reason } };
        return this.#askOnce(message, "asked_site", () => this.#asksSites, readSiteAnswer);
    }
    /** Sends `message` once the question before it has its answer, if the daemon `canAnswer` then. */
    async #askOnce(message, field, canAnswer, read) {
        await this.#answered;
        let isSent = false;
        let isLate = false;
        const answered = this.#allyQuestions.then(() => {
            const port = this.#port;
            if (isLate || !port || !canAnswer())
                return null;
            return new Promise((resolve) => {
                const settle = (answer) => {
                    this.#allyAnswer = null;
                    resolve(read(answer));
                };
                this.#allyAnswer = { field, settle };
                try {
                    port.postMessage(message);
                    isSent = true;
                }
                catch {
                    this.#allyAnswer = null;
                    resolve(null);
                }
            });
        });
        this.#allyQuestions = answered;
        const late = new Promise((resolve) => {
            setTimeout(() => {
                isLate = true;
                resolve(isSent ? "unknown" : null);
            }, ALLY_TIMEOUT_MS);
        });
        return Promise.race([answered, late]);
    }
    #settle(question, host, answer) {
        const waiting = this.#questions[question].get(host) ?? [];
        this.#questions[question].delete(host);
        for (const resolve of waiting)
            resolve(answer);
    }
    /** Tells the daemon whether this browser hides pictures on unknown sites, when that changes. */
    #reportHides(hides) {
        if (!this.#answers.has("pictures") || hides === this.#saidHides)
            return;
        try {
            this.#port?.postMessage({ hides_pictures: hides });
            this.#saidHides = hides;
        }
        catch (error) {
            // The daemon goes on counting this browser as one that does not follow the rule.
            console.error("vigil: hiding of pictures not reported", error);
        }
    }
    /** Whether the ally hears of findings: the rules ask for them, and no daemon says that it is too old to take them. */
    async tellsAlly() {
        await this.#answered;
        return asksForFindings(await this.#rules) && (this.#port === null || this.#readsFindings);
    }
    /** `can` says whether this browser recognises everything that is reported under such rules, and lost nothing. */
    setCanReport(can) {
        this.#canReport = can;
        void this.#tellReports();
    }
    /** Tells the daemon whether this browser reports findings, when that changes. */
    async #tellReports() {
        const rules = await this.#rules;
        const reports = asksForFindings(rules) && this.#canReport(rules);
        if (!this.#readsFindings || reports === this.#saidReports)
            return;
        try {
            this.#port?.postMessage({ reports_findings: reports });
            this.#saidReports = reports;
        }
        catch {
            // The daemon goes on with what it was told last, and the connection is about to end.
            console.error("vigil: reporting of findings not announced");
        }
    }
    /** Hands `finding` to the daemon, which keeps it until the server has it. Returns whether it was handed over. */
    report({ category, surface, action, at }) {
        if (!this.#readsFindings || !this.#port)
            return false;
        const age_secs = Math.max(0, Math.floor((Date.now() - at) / 1000));
        try {
            // The list of terms and the label are certain. What people look for with them is not judged.
            this.#port.postMessage({ finding: { category, confidence_percent: 100, surface, action, age_secs } });
            return true;
        }
        catch {
            console.error("vigil: finding not handed over");
            return false;
        }
    }
    /**
     * The newest rules that the ally signed, or `null` if none have arrived yet. With `wait`, it gives the daemon time to
     * send the first ones.
     */
    async signedRules(wait) {
        const rules = await this.#rules;
        if (rules || !wait)
            return rules;
        await this.#answered;
        return this.#rules;
    }
    /** What an ally allows now, or `null` if nothing. With `wait`, it gives the daemon time to answer after a start. */
    async exceptions(wait) {
        if (wait)
            await this.#answered;
        const uses = await this.#uses;
        const trustedNow = (await this.#clock).now();
        if (trustedNow === null || this.#grants.length === 0) {
            return null;
        }
        const grants = this.#grants.filter((grant) => !recordsUse(grant) || (uses?.get(grant.grant_id) ?? 0) >= trustedNow);
        const unused = this.#grants.filter((grant) => recordsUse(grant) && uses?.has(grant.grant_id) === false);
        const begin = (grant) => this.#begin(grant, trustedNow);
        return { grants, unused, clock: { trustedNow }, begin };
    }
    /** Pages can need the same grant at once, so this waits for the one before. A use is saved before it counts. */
    #begin(grant, now) {
        const id = grant.grant_id;
        const begun = this.#saving.then(async () => {
            const uses = await this.#uses;
            if (!uses) {
                return false;
            }
            if (!uses.has(id)) {
                const end = Math.min(now + SINGLE_USE_SECS, grant.expires_at);
                await this.#host.saveUses([...uses, [id, end]]);
                // The daemon may have named an end meanwhile.
                uses.set(id, Math.min(end, uses.get(id) ?? Infinity));
                this.#report(id, end);
            }
            return (uses.get(id) ?? 0) >= now;
        });
        return this.#afterSaving(begun).then((applies) => applies === true);
    }
    /** Makes the next save wait for `work`, and logs its failure. */
    #afterSaving(work) {
        const done = work.catch((error) => {
            console.error("vigil: uses of grants not saved", error);
            return undefined;
        });
        this.#saving = done;
        return done;
    }
    /** Tells the daemon that a use has begun, so that it ends for every program of the computer. */
    #report(grantId, until) {
        try {
            this.#port?.postMessage({ use: grantId, until });
        }
        catch (error) {
            // The daemon hears of it after its next message.
            console.error("vigil: use of a grant not reported", error);
        }
    }
    /** Takes over the ends in `reported` that are earlier, and tells the daemon which uses it does not know. */
    #syncUses(uses, grants, reported) {
        const ends = new Map(Object.entries((reported ?? {})));
        let changed = false;
        for (const { grant_id: id } of grants.filter(recordsUse)) {
            const known = uses.get(id);
            if (!ends.has(id)) {
                if (known !== undefined)
                    this.#report(id, known);
                continue;
            }
            const end = ends.get(id);
            // An end that makes no sense is one that has passed.
            const earlier = Math.min(known ?? Infinity, typeof end === "number" ? end : 0);
            if (earlier !== known) {
                uses.set(id, earlier);
                changed = true;
            }
        }
        if (changed)
            void this.#afterSaving(this.#saving.then(() => this.#host.saveUses([...uses])));
    }
    /** Grants count only while the daemon that sent them is there. */
    #forget() {
        this.#port = null;
        this.#grants = [];
        this.#readsFront = false;
        this.#answers = new Set();
        this.#saidHides = false;
        this.#readsFindings = false;
        this.#saidReports = false;
        this.#asksAlly = false;
        this.#asksSites = false;
        this.#allyAnswer?.settle(undefined);
        for (const question of ["page", "pictures"]) {
            for (const host of [...this.#questions[question].keys()])
                this.#settle(question, host, null);
        }
    }
    async #take(port, message) {
        const sent = (message ?? {});
        const { time, grants, policy, uses, reads_front, answers_hosts, answers_pictures, asks_ally } = sent;
        const { ally, server, device } = this.#keys;
        const signedTime = await verifyServerTime(time, server, device);
        const clock = await this.#clock;
        const knownUses = await this.#uses;
        const envelopes = Array.isArray(grants) ? grants : [];
        const verified = await Promise.all(envelopes.map((envelope) => verifyGrant(envelope, ally, device)));
        const rules = await verifyPolicy(policy, ally, device);
        const knownRules = await this.#rules;
        if (this.#port !== port) {
            return;
        }
        const isAccepted = rules !== null && isForUser(rules, this.#keys) && isNewer(rules, knownRules);
        if (isAccepted) {
            this.#rules = Promise.resolve(rules);
            if (!hasListsOf(rules))
                console.error("vigil: the rules name a list of search words that this extension does not have");
            void this.#host
                .saveRules({ ally, device, ...rules })
                .catch((error) => console.error("vigil: signed rules not saved", error));
        }
        const usable = verified.filter((grant) => grant !== null && opensPages(grant));
        if (knownUses)
            this.#syncUses(knownUses, usable, uses);
        this.#grants = usable;
        const answers = [["page", answers_hosts], ["pictures", answers_pictures]];
        this.#answers = new Set(answers.filter(([, does]) => does === true).map(([question]) => question));
        this.#asksAlly = asks_ally === true;
        this.#asksSites = sent.asks_sites === true;
        this.#reportHides((isAccepted ? rules : knownRules)?.hide_unknown_site_images === true);
        this.#readsFindings = sent.reads_findings === true;
        void this.#tellReports();
        if (this.#readsFindings)
            this.#host.handleFindings();
        if (reads_front === true && !this.#readsFront) {
            this.#readsFront = true;
            this.tellFront(this.#front);
        }
        if (signedTime !== null && clock.accept(signedTime, time?.age_secs)) {
            await this.saveTime();
        }
    }
    /** Saves the time that was reached, so that a restart does not go back behind it. */
    async saveTime() {
        const reached = (await this.#clock).reached();
        if (reached > 0) {
            await this.#host.saveTime(reached).catch((error) => console.error("vigil: time not saved", error));
        }
    }
}
function isAnswer(message) {
    return typeof message?.host === "string";
}
/** The fields that are `null` in rules from an extension that did not know them. */
const LATER_FIELDS = ["keywords", "excluded_sites", "report_findings", "interrupts", "hide_unknown_site_images"];
/**
 * Whether `rules` replace `known`. An ally may sign for several people, each with versions of their own. The same version
 * does if an extension that did not know all of its fields stored it.
 */
function isNewer(rules, known) {
    if (!known)
        return true;
    const isFuller = rules.policy_version === known.policy_version &&
        LATER_FIELDS.some((field) => known[field] === null);
    return rules.user_id === known.user_id && (isFuller || rules.policy_version > known.policy_version);
}
/**
 * Whether these rules ask for findings, and say of which sites there are none. A name in that list that is not one of a
 * website could be meant for any site.
 */
export function asksForFindings(rules) {
    return rules?.report_findings === true && rules.excluded_sites?.every(isHostName) === true;
}
/** The kinds that open pages. */
function opensPages({ scope }) {
    return scope.type === "allow_domain" || scope.type === "pause_filtering";
}
/** `records_use` in crates/vigil-core/src/grant_use.rs. A pause lasts as long as its grant either way. */
function recordsUse({ scope, single_use }) {
    return single_use && scope.type === "allow_domain";
}
