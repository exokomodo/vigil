// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Gets an ally's grants and policy from the Vigil daemon on the same computer, through the program that the browser
// starts for this extension. A grant or a policy counts only with the signature of the ally, and a time only with that
// of the server. How long ago the server signed it is not signed.
import { SignedClock, verifyGrant, verifyPolicy, verifyServerTime, } from "./grants.js";
/** The name in the file that tells the browser about `vigil-browser-helper`. */
const NATIVE_HOST = "org.exokomodo.vigil";
/** How long a page that is blocked otherwise waits for the daemon after a start. */
const ANSWER_TIMEOUT_MS = 2000;
/** `SINGLE_USE_SECS` in crates/vigil-core/src/grant_use.rs. */
const SINGLE_USE_SECS = 3600;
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
    const isForKeys = rules.ally === keys.ally && rules.device === keys.device && isForUser(rules, keys);
    return isForKeys ? rules : null;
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
    }
    async #take(port, message) {
        const { time, grants, policy, uses, reads_front } = (message ?? {});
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
        if (rules && isForUser(rules, this.#keys) && isNewer(rules, knownRules)) {
            this.#rules = Promise.resolve(rules);
            void this.#host
                .saveRules({ ally, device, ...rules })
                .catch((error) => console.error("vigil: signed rules not saved", error));
        }
        const usable = verified.filter((grant) => grant !== null && opensPages(grant));
        if (knownUses)
            this.#syncUses(knownUses, usable, uses);
        this.#grants = usable;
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
/** Whether `rules` replace `known`. An ally may sign for several people, each with versions of their own. */
function isNewer(rules, known) {
    return !known || (rules.user_id === known.user_id && rules.policy_version > known.policy_version);
}
/** The kinds that open pages. */
function opensPages({ scope }) {
    return scope.type === "allow_domain" || scope.type === "pause_filtering";
}
/** `records_use` in crates/vigil-core/src/grant_use.rs. A pause lasts as long as its grant either way. */
function recordsUse({ scope, single_use }) {
    return single_use && scope.type === "allow_domain";
}
