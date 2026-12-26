// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Gets an ally's grants from the Vigil daemon on the same computer, through the program that the browser starts
// for this extension. A grant counts only with the signature of the ally, and a time only with that of the
// server. How long ago the server signed it is not signed.
import { SignedClock, verifyGrant, verifyServerTime } from "./grants.js";
/** The name in the file that tells the browser about `vigil-browser-helper`. */
const NATIVE_HOST = "org.exokomodo.vigil";
/** How long a page that is blocked otherwise waits for the daemon after a start. */
const ANSWER_TIMEOUT_MS = 2000;
function startClock(reached) {
    try {
        return new SignedClock(reached);
    }
    catch {
        return new SignedClock();
    }
}
export class DaemonLink {
    #keys;
    #host;
    #clock;
    #port = null;
    #grants = [];
    /** Settles when the daemon has answered, or will not. */
    #answered = Promise.resolve();
    /** `null` unless an administrator set the keys that grants are checked with. */
    static forPolicy(policy, host) {
        if (!policy?.ally_public_key || !policy.server_public_key || !policy.device_id) {
            return null;
        }
        const keys = { ally: policy.ally_public_key, server: policy.server_public_key, device: policy.device_id };
        return new DaemonLink(keys, host);
    }
    constructor(keys, host) {
        this.#keys = keys;
        this.#host = host;
        this.#clock = host.loadTime().then(startClock, () => startClock(undefined));
    }
    isFor(policy) {
        const { ally, server, device } = this.#keys;
        return (policy?.ally_public_key === ally && policy.server_public_key === server && policy.device_id === device);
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
    /** What an ally allows now, or `null` if nothing. With `wait`, it gives the daemon time to answer after a start. */
    async exceptions(wait) {
        if (wait)
            await this.#answered;
        const trustedNow = (await this.#clock).now();
        return trustedNow === null || this.#grants.length === 0
            ? null
            : { grants: this.#grants, clock: { trustedNow } };
    }
    /** Grants count only while the daemon that sent them is there. */
    #forget() {
        this.#port = null;
        this.#grants = [];
    }
    async #take(port, message) {
        const { time, grants } = (message ?? {});
        const { ally, server, device } = this.#keys;
        const signedTime = await verifyServerTime(time, server, device);
        const clock = await this.#clock;
        const envelopes = Array.isArray(grants) ? grants : [];
        const verified = await Promise.all(envelopes.map((envelope) => verifyGrant(envelope, ally, device)));
        if (this.#port !== port) {
            return;
        }
        this.#grants = verified.filter((grant) => grant !== null && isUsable(grant));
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
/** The kinds that open pages. The extension cannot tell when a single use is over, so it takes none of those. */
function isUsable({ scope, single_use }) {
    return !single_use && (scope.type === "allow_domain" || scope.type === "pause_filtering");
}
