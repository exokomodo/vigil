// Makes the next version of rules that an ally signed: new dates and the newest list of sites, and nothing else. Tested
// against vigil-core with the same known answers as starter-rules.ts. Nothing here sends or stores anything.
import { NOT_VALID as WAIT_NOT_VALID, readSoloExit } from "./exit-wait.js";
import { holdsPrivateKey, parseObject, readEnvelope } from "./grant-text.js";
import { decodeSigningKey, isSignedWith, publicHalf } from "./key-text.js";
import { POLICY_PREFIX, canonicalJson, signedMessage } from "./signing.js";
import { sitesIn } from "./starter-rules.js";
const DAY_SECS = 86_400;
/** Days for which renewed rules are valid, like the first ones. */
const VALID_DAYS = 90;
const PRIVATE_KEY = "That file looks like a private key, not signed rules. Choose the file with the rules here, and enter the key below.";
const NOT_RULES = "That file does not hold signed rules. Choose the one that you saved after signing.";
const NOT_EXACT = "This page cannot write these rules again exactly as they are. Renew them with vigilctl fetch-lists and vigilctl sign-policy.";
function objectOf(value) {
    return typeof value === "object" && value !== null ? Object.fromEntries(Object.entries(value)) : {};
}
/** The rules in a signed file, or why they cannot be renewed here. The signature is checked with the key. */
export function readOldRules(text) {
    const envelope = readEnvelope(text);
    if (!envelope)
        return { problem: holdsPrivateKey(text) ? PRIVATE_KEY : NOT_RULES };
    const policy = parseObject(envelope.payload_jcs);
    if (!policy)
        return { problem: NOT_RULES };
    const { user_id, device_id = null, policy_version, issued_at, not_before, expires_at } = policy;
    if (typeof user_id !== "string" ||
        (device_id !== null && typeof device_id !== "string") ||
        typeof policy_version !== "number" ||
        typeof not_before !== "number" ||
        typeof expires_at !== "number") {
        return { problem: NOT_RULES };
    }
    // A number that JavaScript rounds would change the rules without anybody seeing it.
    if (canonicalJson(policy) !== envelope.payload_jcs || !Number.isSafeInteger(policy_version + 1)) {
        return { problem: NOT_EXACT };
    }
    // Nobody may sign invalid solo-exit settings, and this page would sign them again.
    if (readSoloExit(policy) === undefined)
        return { problem: WAIT_NOT_VALID };
    const { deny, list_bundle_sha256: list } = objectOf(policy.categories);
    const knownSites = objectOf(policy.unlisted_sites).list_sha256 ?? objectOf(policy.safesearch).known_sites_sha256 ?? null;
    return {
        envelope,
        policy,
        userId: user_id,
        deviceId: device_id,
        version: policy_version,
        issuedAt: typeof issued_at === "number" ? issued_at : null,
        startsAt: not_before,
        expiresAt: expires_at,
        denied: Array.isArray(deny) ? deny.map(String) : [],
        list: typeof list === "string" ? list.trim().toLowerCase() : null,
        namesKnownSites: knownSites !== null,
    };
}
/** Which rules are in the file and from when, and a warning if the file could be an old copy. */
export function ageOf(old, nowSecs, day) {
    const { version, issuedAt, expiresAt } = old;
    const from = `These rules are version ${version}, from ${issuedAt === null ? "an unknown date" : day(issuedAt)}.`;
    const reasons = [];
    if (issuedAt === null)
        reasons.push("do not say when they were made");
    else if (nowSecs - issuedAt > VALID_DAYS * DAY_SECS)
        reasons.push(`are more than ${VALID_DAYS} days old`);
    if (expiresAt <= nowSecs)
        reasons.push(`ended ${day(expiresAt)}`);
    const warning = reasons.length === 0
        ? null
        : `This could be an old copy: these rules ${reasons.join(" and ")}. If you have signed newer ones since, choose that file instead. In the console, What Changed in the Rules shows the newest version.`;
    return { from, warning };
}
/** Whether the key in its text form signed these rules. Throws `KeyTextError` if that is not a key. */
export async function isSignedByKey({ envelope }, keyText) {
    const seed = await decodeSigningKey(keyText);
    try {
        const { publicKey, keyId } = await publicHalf(seed);
        if (keyId !== envelope.moderator_key_id)
            return false;
        return await isSignedWith(publicKey, await signedMessage(POLICY_PREFIX, envelope.payload_jcs), envelope.signature_ed25519);
    }
    finally {
        seed.fill(0);
    }
}
/** The names of the denied categories. Parts of a choice for which `describe` says the same are one line. */
function linesFor(denied, choices, describe) {
    const groups = new Map();
    for (const category of new Set(denied)) {
        const name = choices.find(({ categories }) => categories.includes(category))?.name ?? category;
        groups.set(name, [...(groups.get(name) ?? []), category]);
    }
    return [...groups].flatMap(([name, categories]) => {
        const texts = categories.map(describe);
        const same = texts.every((text) => text === texts[0]);
        return categories.flatMap((category, index) => {
            const text = texts[index];
            if (!text || (same && index > 0))
                return [];
            return [same ? `${name}: ${text}` : `${name} (${category}): ${text}`];
        });
    });
}
/** What the next version of `old` says, and what that changes. */
export function renew(old, newest, older, choices, nowSecs, random, locale) {
    const count = (sites) => sites.toLocaleString(locale);
    const isUseful = newest !== null && old.denied.some((category) => sitesIn(newest, category) > 0);
    const isNew = isUseful && newest.sha256 !== old.list;
    const known = old.list !== null && Object.hasOwn(older, old.list) ? older[old.list] : undefined;
    const changeOf = (category) => known && Object.hasOwn(known, category) ? known[category] : undefined;
    const changes = [];
    const losses = [];
    let about;
    if (old.denied.length === 0) {
        about = "These rules block no kind of website, so they need no list of sites.";
    }
    else if (!isUseful) {
        const why = newest
            ? "The list on this server has no sites for what these rules block"
            : "This server has not fetched a list of sites";
        about = `${why}, so ${old.list === null ? "the rules still name none, and block no site for its kind" : "the rules keep the list that they name, without newer sites"}.`;
    }
    else if (!isNew) {
        about = "The rules already name the newest list of sites on this server. Only the dates change.";
    }
    else {
        changes.push(...linesFor(old.denied, choices, (category) => {
            const sites = sitesIn(newest, category);
            if (sites === 0)
                return "the new list has no sites, so nothing blocks it.";
            const change = changeOf(category);
            return change
                ? `${count(change.added)} sites added, ${count(change.removed)} removed.`
                : `${count(sites)} sites on the new list.`;
        }));
        if (old.list === null) {
            about = "The old rules named no list of sites. The new ones do, so these kinds of websites are blocked from now on.";
        }
        else if (known) {
            about = "The rules get the newest list of sites. This is different from the list that they had:";
            losses.push(...linesFor(old.denied, choices, (category) => {
                const change = changeOf(category);
                return change && change.removed * 10 > change.before
                    ? `${count(change.removed)} of ${count(change.before)} sites are no longer blocked.`
                    : null;
            }));
        }
        else {
            about = "The rules get the newest list of sites.";
            losses.push("This server cannot compare the old list with the new one, so nobody can say here what is different. The new list can block less.");
        }
    }
    const startsAt = Math.max(nowSecs, old.startsAt);
    const expiresAt = startsAt + VALID_DAYS * DAY_SECS;
    const version = old.version + 1;
    const examples = (kind) => isNew
        ? [...new Set(old.denied.flatMap((category) => changeOf(category)?.[kind] ?? []))].map((name) => name.replace(/^\*\./, ""))
        : [];
    return {
        payload: canonicalJson({
            ...old.policy,
            ...(isNew ? { categories: { ...objectOf(old.policy.categories), list_bundle_sha256: newest.sha256 } } : {}),
            policy_id: `pol_${nowSecs}_${random}`,
            policy_version: version,
            issued_at: nowSecs,
            not_before: startsAt,
            expires_at: expiresAt,
        }),
        version,
        startsAt,
        expiresAt,
        about,
        changes,
        losses,
        added: examples("examples_added"),
        removed: examples("examples_removed"),
    };
}
