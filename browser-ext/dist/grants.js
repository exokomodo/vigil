// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Checks an ally's grant and policy and the server's time inside the extension, so that whoever hands them over can
// neither make nor change one. They can still hold one back: a signature does not say that a time is recent. These
// are `verify_grant` and `verify_policy_with_unlisted_sites` in crates/vigil-core/src/crypto.rs and `verify_server_time` in protocol.rs. Both sides are tested with
// crates/vigil-core/testdata/browser_grants_kat.json and unlisted_sites_kat.json.
import { readInterrupts } from "./interrupts.js";
const GRANT_DOMAIN_PREFIX = "exokomodo-vigil:grant:v1\n";
const POLICY_DOMAIN_PREFIX = "exokomodo-vigil:policy:v1\n";
/** For a policy with `unlisted_sites`, so that a client from before that section refuses it. */
const POLICY_V2_DOMAIN_PREFIX = "exokomodo-vigil:policy:v2\n";
const SERVER_TIME_DOMAIN_PREFIX = "exokomodo-vigil:server-time:v1\n";
/** How long a signed time is good for. */
const MAX_TIME_AGE_SECS = 3600;
/** `DEFAULT_MAX_WALL_DRIFT_SECS` in crates/vigil-core/src/clock.rs. */
const MAX_DRIFT_SECS = 300;
// The bounds of `unlisted_sites` in crates/vigil-core/src/unlisted_sites.rs.
const MAX_LEARNING_SECS = 14 * 86_400;
const MAX_HELPER_HOSTS = 500;
const MAX_POLICY_BYTES = 400_000;
const SCOPES_WITH_VALUE = new Set(["allow_domain", "allow_app"]);
const SCOPES_WITHOUT_VALUE = new Set([
    "captive_portal_bypass",
    "pause_filtering",
    "travel_window",
    "unenroll",
]);
function isObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isCount(value) {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
export function isTextList(value) {
    return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}
/** The section `keywords` of a policy, or `null` for one that no device accepts. */
export function readKeywords(section = {}) {
    if (!isObject(section))
        return null;
    const { url_path_deny = [], search_query_deny_lists = [] } = section;
    return isTextList(url_path_deny) && isTextList(search_query_deny_lists) ? { url_path_deny, search_query_deny_lists } : null;
}
function toBase64Url(bytes) {
    return btoa(String.fromCharCode(...bytes))
        .replaceAll("+", "-")
        .replaceAll("/", "_")
        .replaceAll("=", "");
}
/** Reads unpadded base64url of exactly `length` bytes, in its only spelling. */
function fromBase64Url(text, length) {
    if (typeof text !== "string" || text.length !== Math.ceil((length * 4) / 3) || !/^[\w-]+$/.test(text)) {
        return null;
    }
    const bytes = Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (char) => char.charCodeAt(0));
    return toBase64Url(bytes) === text ? bytes : null;
}
/**
 * Whether everybody can make signatures for this key. The browser may accept such a key. It is a point of small
 * order: y is 0, 1, -1 or one of two others, in any spelling, and the top bit is the sign of x.
 */
function isWeakKey(key) {
    const y = Array.from(key, (byte, i) => (i === 31 ? byte & 0x7f : byte).toString(16).padStart(2, "0")).join("");
    return (/^0[01](00){31}$/.test(y) ||
        /^e[c-e](ff){30}7f$/.test(y) ||
        y === "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05" ||
        y === "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
}
/** Canonical JSON (RFC 8785). Throws on text that is not well-formed Unicode, which Rust does not read either. */
function canonicalJson(value) {
    if (Array.isArray(value)) {
        return `[${value.map(canonicalJson).join(",")}]`;
    }
    if (isObject(value)) {
        const fields = Object.keys(value)
            .sort()
            .map((key) => `${canonicalJson(key)}:${canonicalJson(value[key])}`);
        return `{${fields.join(",")}}`;
    }
    if (typeof value === "string" && /\p{Surrogate}/u.test(value)) {
        throw new TypeError("text is not well-formed");
    }
    return JSON.stringify(value);
}
async function isSignedBy(key, signature, message) {
    const signatureBytes = fromBase64Url(signature, 64);
    // The first half of a signature is a point too, and `verify_strict` refuses the same ones there.
    if (!signatureBytes || isWeakKey(key) || isWeakKey(signatureBytes.subarray(0, 32))) {
        return false;
    }
    const publicKey = await crypto.subtle.importKey("raw", key, "Ed25519", false, ["verify"]);
    return crypto.subtle.verify("Ed25519", publicKey, signatureBytes, message);
}
async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
function parseScope(scope) {
    if (!isObject(scope)) {
        return null;
    }
    const type = scope.type;
    if (SCOPES_WITH_VALUE.has(type) && typeof scope.value === "string") {
        return { type, value: scope.value };
    }
    return SCOPES_WITHOUT_VALUE.has(type) && (scope.value ?? null) === null ? { type } : null;
}
function parseGrant(grant) {
    if (!isObject(grant)) {
        return null;
    }
    const { grant_id, device_id, issued_by_moderator_id, reason, not_before, expires_at } = grant;
    const single_use = grant.single_use === undefined ? false : grant.single_use;
    const scope = parseScope(grant.scope);
    if (!scope ||
        typeof grant_id !== "string" ||
        typeof device_id !== "string" ||
        typeof issued_by_moderator_id !== "string" ||
        typeof reason !== "string" ||
        typeof single_use !== "boolean" ||
        !isCount(not_before) ||
        !isCount(expires_at)) {
        return null;
    }
    return { grant_id, device_id, scope, not_before, expires_at, single_use };
}
/** `is_host_name` in crates/vigil-core/src/content.rs. */
export function isHostName(host) {
    if (typeof host !== "string" || host.length > 253)
        return false;
    const labels = host.split(".");
    const top = labels.at(-1) ?? "";
    return (labels.length > 1 &&
        labels.every((label) => /^(?!-)[a-z0-9-]{1,63}$/.test(label) && !label.endsWith("-")) &&
        (/^[a-z]{2,}$/.test(top) || top.startsWith("xn--")));
}
/**
 * `check_unlisted_sites` in crates/vigil-core/src/unlisted_sites.rs: whether a device accepts this `section` of a policy
 * that begins at `notBefore` and takes `policyBytes`.
 */
function isUnlistedSites(section, notBefore, policyBytes) {
    if (!isObject(section) || policyBytes > MAX_POLICY_BYTES)
        return false;
    const { mode, list_sha256, starts_at, part_hosts = [], step_hosts = [] } = section;
    // Rust reads `null` here as no start at all.
    const start = starts_at ?? 0;
    if ((mode !== "known_sites" && mode !== "approved_only") ||
        typeof list_sha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(list_sha256) ||
        !isCount(notBefore) ||
        !isCount(start) ||
        start > notBefore + MAX_LEARNING_SECS) {
        return false;
    }
    const lists = [part_hosts, step_hosts];
    const areHosts = lists.every((list) => Array.isArray(list) && list.length <= MAX_HELPER_HOSTS && list.every(isHostName));
    const hosts = lists.flat();
    return areHosts && new Set(hosts).size === hosts.length;
}
/** `null` is a section too, which no device accepts. */
function hasUnlistedSites(policy) {
    return isObject(policy) && "unlisted_sites" in policy;
}
function parsePolicy(policy, deviceId) {
    if (!isObject(policy)) {
        return null;
    }
    const block_unlisted_sites = hasUnlistedSites(policy);
    const policyBytes = new TextEncoder().encode(canonicalJson(policy)).length;
    if (block_unlisted_sites && !isUnlistedSites(policy.unlisted_sites, policy.not_before, policyBytes)) {
        return null;
    }
    const interrupts = readInterrupts(policy.interrupts);
    const keywords = readKeywords(policy.keywords);
    if (!interrupts || !keywords) {
        return null;
    }
    const { user_id, policy_version, safesearch = {}, local_ai = {} } = policy;
    // Without a device, it is for all of the user's.
    if (typeof user_id !== "string" || !isCount(policy_version) || (policy.device_id ?? deviceId) !== deviceId) {
        return null;
    }
    if (!isObject(safesearch) || !isObject(local_ai)) {
        return null;
    }
    const { block_image_search = false, block_video_search = false } = safesearch;
    if (typeof block_image_search !== "boolean" || typeof block_video_search !== "boolean") {
        return null;
    }
    const { hide_unknown_site_images = false, known_sites_sha256 } = safesearch;
    if (typeof hide_unknown_site_images !== "boolean" || typeof (known_sites_sha256 ?? "") !== "string") {
        return null;
    }
    const { excluded_sites = [], enabled: report_findings = false } = local_ai;
    if (typeof report_findings !== "boolean") {
        return null;
    }
    const approved_sites = hide_unknown_site_images && isObject(policy.domains) ? (policy.domains.allow ?? []) : [];
    if (!isTextList(excluded_sites) || !isTextList(approved_sites)) {
        return null;
    }
    return {
        user_id,
        policy_version,
        block_image_search,
        block_video_search,
        keywords,
        block_unlisted_sites,
        excluded_sites,
        report_findings,
        interrupts,
        hide_unknown_site_images,
        approved_sites,
    };
}
/**
 * What the envelope holds, or `null` unless the ally with the key `allyPublicKey` signed it as what `prefixFor` says
 * about it.
 */
async function openEnvelope(envelope, prefixFor, allyPublicKey) {
    try {
        const key = fromBase64Url(allyPublicKey, 32);
        if (!key || !isObject(envelope) || typeof envelope.payload_jcs !== "string") {
            return null;
        }
        const keyId = `modkey_${toBase64Url((await sha256(key)).subarray(0, 12))}`;
        if (envelope.moderator_key_id !== keyId) {
            return null;
        }
        const text = envelope.payload_jcs;
        const payload = JSON.parse(text);
        if (canonicalJson(payload) !== text) {
            return null;
        }
        const encoder = new TextEncoder();
        const message = new Uint8Array([
            ...encoder.encode(prefixFor(payload)),
            ...(await sha256(encoder.encode(text))),
        ]);
        return (await isSignedBy(key, envelope.signature_ed25519, message)) ? payload : null;
    }
    catch {
        // Not JSON, or a browser without Ed25519.
        return null;
    }
}
/**
 * The grant in a signed envelope, or `null` unless the ally with the key `allyPublicKey` signed it for this
 * device. It says nothing about time: `evaluateUrl` compares that with the time of a `SignedClock`.
 */
export async function verifyGrant(envelope, allyPublicKey, deviceId) {
    const grant = parseGrant(await openEnvelope(envelope, () => GRANT_DOMAIN_PREFIX, allyPublicKey));
    return grant?.device_id === deviceId ? grant : null;
}
/**
 * The same for a policy, of which it checks only the fields that it returns. It says nothing about newer ones:
 * `daemon-link.ts` keeps the newest. When a policy begins is up to the daemon, which hands over the one in force.
 */
export async function verifyPolicy(envelope, allyPublicKey, deviceId) {
    const prefixFor = (policy) => hasUnlistedSites(policy) ? POLICY_V2_DOMAIN_PREFIX : POLICY_DOMAIN_PREFIX;
    return parsePolicy(await openEnvelope(envelope, prefixFor, allyPublicKey), deviceId);
}
/** The time in `signed`, or `null` unless the server with the key `serverPublicKey` signed it for this device. */
export async function verifyServerTime(signed, serverPublicKey, deviceId) {
    try {
        const key = fromBase64Url(serverPublicKey, 32);
        if (!key || !isObject(signed)) {
            return null;
        }
        const { server_unix_ts: time, latest_policy_version: version } = signed;
        if (!isCount(time) || !isCount(version)) {
            return null;
        }
        const message = new TextEncoder().encode(`${SERVER_TIME_DOMAIN_PREFIX}${deviceId}\n${time}\n${version}`);
        return (await isSignedBy(key, signed.server_time_sig_ed25519, message)) ? time : null;
    }
    catch {
        return null;
    }
}
/** Tells the time from what the server signed, because the user can set the clock of the computer. */
export class SignedClock {
    /** `time` was reached when `steadySecs` read `at`. `goodUntil` is another reading, if the time was signed. */
    #anchor;
    #steadySecs;
    #wallSecs;
    /** `reached` is what another `SignedClock` had reached before, or 0. The time never goes back behind it. */
    constructor(reached = 0, steadySecs = () => performance.now() / 1000, wallSecs = () => Date.now() / 1000) {
        if (!isCount(reached)) {
            throw new RangeError("not a time");
        }
        this.#steadySecs = steadySecs;
        this.#wallSecs = wallSecs;
        this.#anchor = { time: reached, at: steadySecs(), goodUntil: null };
    }
    #elapsed() {
        return Math.max(0, this.#steadySecs() - this.#anchor.at);
    }
    /** The latest time that was reached, to save for the next `SignedClock`. */
    reached() {
        return Math.floor(this.#anchor.time + (this.#anchor.goodUntil === null ? 0 : this.#elapsed()));
    }
    /**
     * Takes over a time that `verifyServerTime` returned. Returns `false` for one that is well behind the time
     * already reached. One that is a little behind only took longer to arrive, and does not turn the time back.
     *
     * `age` is how many seconds ago the server signed it, as the one who hands it over says. It is not signed and
     * may be wrong, so `now` compares the sum with the clock of the computer. Too large, it puts the time ahead,
     * and correct times are refused until they catch up.
     */
    accept(time, age = 0) {
        const reached = this.reached();
        if (!isCount(time) || !isCount(age) || age > MAX_TIME_AGE_SECS || time + age < reached - MAX_DRIFT_SECS) {
            return false;
        }
        const at = this.#steadySecs();
        this.#anchor = { time: Math.max(time + age, reached), at, goodUntil: at + MAX_TIME_AGE_SECS - age };
        return true;
    }
    /**
     * The time now, or `null` when it is not known: no signed time in the last hour, or the clock of the computer
     * says something else. No grant counts then.
     */
    now() {
        const time = this.reached();
        const { goodUntil } = this.#anchor;
        const isKnown = goodUntil !== null &&
            this.#steadySecs() <= goodUntil &&
            Math.abs(this.#wallSecs() - time) <= MAX_DRIFT_SECS;
        return isKnown ? time : null;
    }
}
