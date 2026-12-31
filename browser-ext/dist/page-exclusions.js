// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Whether content analysis may look at a web page at all. It is asked before anything of the page is read. This is
// crates/vigil-core/src/page_exclusions.rs, and both are tested with
// crates/vigil-core/testdata/page_exclusions_kat.json. background.ts asks it
// which search engines to leave out while somebody types, and from which sites nothing is reported.
import { AUTOCOMPLETE, FIELD_PARTS, FIELD_WORDS, HOST_LABELS, NETWORK_NAMES, PRIVATE_PAGE_HOST_LABELS, PRIVATE_PAGE_PATH_SEGMENTS, SITES, } from "./private-sites.js";
import { HELP_SITES, PRIVATE_TOP_LEVELS, SHARED_SECOND_LEVELS } from "./usage.js";
/** By name, what is left out there: everything, or what begins with the parts of a path. */
const RULES = new Map();
for (const [kind, sites] of Object.entries(SITES)) {
    for (const entry of wordsIn(sites)) {
        const [name, ...path] = entry.split("/");
        RULES.set(name, [...(RULES.get(name) ?? []), { path, kind }]);
    }
}
const NETWORKS = new Set(wordsIn(NETWORK_NAMES));
const LABELS = new Map(Object.entries(HOST_LABELS));
const FILLS = new Set(wordsIn(AUTOCOMPLETE));
const PARTS = wordsIn(FIELD_PARTS);
const WORDS = new Set(wordsIn(FIELD_WORDS));
const PRIVATE_HOST_LABELS = new Set(wordsIn(PRIVATE_PAGE_HOST_LABELS));
const PRIVATE_PATH_SEGMENTS = new Set(wordsIn(PRIVATE_PAGE_PATH_SEGMENTS));
const PAGE_EXTENSIONS = new Set(["asp", "aspx", "htm", "html", "jsp", "php"]);
function wordsIn(text) {
    return text.split(/\s+/).filter(Boolean);
}
/**
 * Whether content analysis may look at `page`. It has to be asked again whenever the page changes its address or its
 * fields.
 *
 * `excludedSites` are those in the signed policy, or `null` if they are not known. A policy cannot open anything that is
 * left out here.
 */
export function judgePage(page, excludedSites) {
    const address = readAddress(page.url);
    if (typeof address === "string")
        return address;
    const kind = privateKind(address);
    if (kind)
        return kind;
    // Nobody can say which site a malformed entry was meant to protect.
    if (!excludedSites?.every(isHostName))
        return "unknown";
    if (namesAbove(address.host).some((name) => excludedSites.includes(name)))
        return "excluded_by_ally";
    if (!page.fields || !page.frames)
        return "unknown";
    if (isPrivatePage(address)) {
        const hasPrivateField = page.fields.some((field) => field.shown !== false && isPrivateField(field));
        if (hasPrivateField || page.frames.some(takesPayment))
            return "private_field";
    }
    return "may_analyse";
}
/** Reads an address as the browser writes it. One that is written in another way is not known. */
function readAddress(url) {
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(url)?.[1]?.toLowerCase();
    if (!scheme)
        return "unknown";
    if (scheme !== "http" && scheme !== "https")
        return "browser_page";
    const [, authority, path] = /^[^:]+:\/\/([^/?#]*)([^?#]*)/.exec(url) ?? [];
    if (authority === undefined || path === undefined)
        return "unknown";
    if (authority.startsWith("["))
        return "home_network";
    const host = /^([a-z0-9_.-]+?)\.?(?::[0-9]*)?$/i.exec(authority)?.[1]?.toLowerCase();
    if (!host)
        return "unknown";
    const top = host.includes(".") ? host.slice(host.lastIndexOf(".") + 1) : "";
    // The last part of a name is never a number, so this is an IP address.
    if (/^[0-9]*$/.test(top) || PRIVATE_TOP_LEVELS.has(top) || namesAbove(host).some((name) => NETWORKS.has(name))) {
        return "home_network";
    }
    const [name, ...rest] = host.split(".");
    const isSharedSuffix = rest.length === 1 && top.length === 2 && SHARED_SECOND_LEVELS.has(name);
    return isHostName(host) && !isSharedSuffix ? { host, path: pathParts(path) } : "unknown";
}
/** `is_host_name` in crates/vigil-core/src/content.rs. */
function isHostName(host) {
    const labels = host.split(".");
    const top = labels.at(-1) ?? "";
    return (host.length <= 253 &&
        labels.length > 1 &&
        labels.every((label) => /^(?!-)[a-z0-9-]{1,63}$/.test(label) && !label.endsWith("-")) &&
        (/^[a-z]{2,}$/.test(top) || top.startsWith("xn--")));
}
/** Why Vigil itself leaves out everything at this address, if it does. */
function privateKind({ host, path }) {
    const names = namesAbove(host);
    const rules = names.flatMap((name) => RULES.get(name) ?? []);
    const listed = rules.find((rule) => rule.path.every((part, at) => path[at] === part));
    if (listed)
        return listed.kind;
    if (names.some((name) => HELP_SITES.has(name)))
        return "help";
    // `mail.example.com` is the mail of a company, and `mail.ru` a site of that name.
    return names.length > 2 ? (LABELS.get(host.slice(0, host.indexOf("."))) ?? null) : null;
}
/** `host` and every name above it: `a.example.com`, `example.com`, `com`. */
function namesAbove(host) {
    const labels = host.split(".");
    return labels.map((_, at) => labels.slice(at).join("."));
}
function pathParts(path) {
    return path
        .split("/")
        .filter(Boolean)
        .map(toSmallLetters);
}
/** Changes only the letters of ASCII, as Rust does. */
function toSmallLetters(text) {
    return text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
}
/**
 * Whether this address is a dedicated sign-in, authentication or checkout page.
 *
 * On ordinary content pages, embedded login forms and payment widgets are skipped at the
 * field/frame level instead of excluding the entire page.
 */
function isPrivatePage({ host, path }) {
    const dot = host.indexOf(".");
    if (dot > 0 && host.indexOf(".", dot + 1) > 0 && PRIVATE_HOST_LABELS.has(host.slice(0, dot))) {
        return true;
    }
    return path.some((part) => {
        const ext = part.lastIndexOf(".");
        const stem = ext > 0 && PAGE_EXTENSIONS.has(part.slice(ext + 1)) ? part.slice(0, ext) : part;
        return PRIVATE_PATH_SEGMENTS.has(stem);
    });
}
function takesPayment({ url, shown }) {
    const address = shown === false ? "unknown" : readAddress(url);
    return typeof address !== "string" && privateKind(address) === "finance";
}
function isPrivateField({ kind, autocomplete, name }) {
    const fills = wordsIn(toSmallLetters(autocomplete));
    // The words of a name such as `card-number`, `card_number` or `cardNumber`.
    const words = toSmallLetters(name.replace(/([a-z0-9])(?=[A-Z])/g, "$1 "))
        .split(/[^a-z0-9]+/)
        .filter(Boolean);
    const joined = words.join("");
    return (toSmallLetters(kind.trim()) === "password" ||
        fills.some((fill) => fill.startsWith("cc-") || FILLS.has(fill)) ||
        PARTS.some((part) => joined.includes(part)) ||
        words.some((word) => WORDS.has(word)));
}
