// Reads what an access request asks for, writes the vigilctl command that signs it, and checks a pasted
// grant before it is sent. The server checks the signature. Nothing here takes a private key.
const SCOPE_NAMES = {
    allow_domain: "allow_domain",
    domain: "allow_domain",
    allow_app: "allow_app",
    app: "allow_app",
    pause_filtering: "pause_filtering",
    pause_all: "pause_filtering",
    captive_portal_bypass: "captive_portal_bypass",
    captive: "captive_portal_bypass",
    travel_window: "travel_window",
    travel: "travel_window",
    unenroll: "unenroll",
};
export function readScope(requested) {
    const [, name = "", value] = /^([a-z_]+)(?::(.*))?$/su.exec(requested.trim()) ?? [];
    const type = Object.hasOwn(SCOPE_NAMES, name) ? SCOPE_NAMES[name] : undefined;
    if (!type)
        return null;
    const takesValue = type === "allow_domain" || type === "allow_app";
    const trimmed = value?.trim();
    if (takesValue !== Boolean(trimmed) || (!takesValue && value !== undefined))
        return null;
    return { type, value: trimmed ?? null };
}
const COMMAND_SCOPES = {
    allow_domain: "domain:",
    allow_app: "app:",
    pause_filtering: "pause_all",
    captive_portal_bypass: "captive_portal_bypass",
    travel_window: "travel_window",
    unenroll: "unenroll",
};
const LONGEST_REASON = 200;
// The characters that sh, fish, PowerShell or cmd.exe treat specially inside double quotes, and those that
// a terminal acts on when text is pasted. The rest of the command holds no text that a user can write.
export function textForCommand(text) {
    const safe = text.replace(/[\p{C}\p{Z}"“”„\\$`!%]+/gu, " ").trim();
    return [...safe].slice(0, LONGEST_REASON).join("").trim();
}
function reasonForCommand(request) {
    return textForCommand(request.user_reason) || `Approved ${request.id}`;
}
/** The name of the site, when a request is for a site and everything under it. */
export function wholeSiteName(scope) {
    return scope.type === "allow_domain" && scope.value?.startsWith("*.") ? scope.value.slice(2) : null;
}
export function signGrantCommand(request, moderatorId, onlyName = false) {
    const scope = readScope(request.requested_scope);
    if (!scope)
        return null;
    const value = (onlyName ? wholeSiteName(scope) : null) ?? scope.value ?? "";
    const plain = [
        ["device-id", request.device_id, /^dev_[A-Za-z0-9_-]+$/],
        ["scope", COMMAND_SCOPES[scope.type] + value, /^(domain:\*\.)?[A-Za-z0-9 ._:/@+-]+$/],
        ["ttl-secs", String(request.requested_ttl_s), /^[0-9]+$/],
        ["issued-by", moderatorId, /^[A-Za-z0-9_-]+$/],
        ["request ID", request.id, /^[A-Za-z0-9_-]+$/],
    ];
    if (plain.some(([, value, allowed]) => !allowed.test(value)))
        return null;
    const options = [
        ...plain.slice(0, 4).map(([name, value]) => `--${name}="${value}"`),
        `--reason="${reasonForCommand(request)}"`,
        `--key="PATH-TO-YOUR-KEY-FILE"`,
    ];
    return `vigilctl sign-grant ${options.join(" ")}`;
}
export function holdsPrivateKey(text) {
    const compact = text.replace(/[\s\p{C}-]/gu, "");
    return (/vigil_[a-z]+_v[0-9]/i.test(compact) ||
        /(?:secret|private)\w*\\?":/i.test(compact) ||
        /BEGIN[A-Z]*PRIVATEKEY/.test(compact) ||
        /^[A-Za-z0-9_+/=-]{40,70}$/.test(text.replace(/\s/g, "")));
}
export function parseObject(text) {
    try {
        const value = JSON.parse(text);
        return typeof value === "object" && value !== null && !Array.isArray(value)
            ? Object.fromEntries(Object.entries(value))
            : null;
    }
    catch {
        return null;
    }
}
export function readEnvelope(text) {
    const { payload_jcs, moderator_key_id, signature_ed25519 } = parseObject(text) ?? {};
    if (typeof payload_jcs !== "string")
        return null;
    if (typeof moderator_key_id !== "string" || !/^modkey_[A-Za-z0-9_-]{16}$/.test(moderator_key_id)) {
        return null;
    }
    if (typeof signature_ed25519 !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature_ed25519)) {
        return null;
    }
    return { payload_jcs, moderator_key_id, signature_ed25519 };
}
function allowsWhatWasAsked(granted, asked) {
    if (typeof granted !== "object" || granted === null)
        return false;
    const { type, value = null } = granted;
    if (type !== asked.type)
        return false;
    return type === "allow_domain" && typeof value === "string"
        ? value.toLowerCase() === asked.value?.toLowerCase()
        : value === asked.value;
}
function singleNameOf(granted, asked) {
    const site = wholeSiteName(asked)?.toLowerCase();
    if (!site || typeof granted !== "object" || granted === null)
        return null;
    const { type, value } = granted;
    if (type !== "allow_domain" || typeof value !== "string")
        return null;
    const name = value.toLowerCase();
    return !name.includes("*") && (name === site || name.endsWith(`.${site}`)) ? name : null;
}
/** How what was granted compares with what was asked for, or null if Vigil cannot read the request. */
export function compareWithAsked(granted, requested) {
    const asked = readScope(requested);
    if (asked === null)
        return null;
    if (allowsWhatWasAsked(granted, asked))
        return "same";
    const site = wholeSiteName(asked)?.toLowerCase();
    if (!site || granted.type !== "allow_domain")
        return "other";
    const name = granted.value?.toLowerCase().replace(/^\*\./, "") ?? "";
    return name === site || name.endsWith(`.${site}`) ? "less" : "other";
}
export function checkGrant(text, request, nowSecs) {
    if (text.trim() === "")
        return { problem: "empty" };
    if (holdsPrivateKey(text))
        return { problem: "private_key" };
    const envelope = readEnvelope(text);
    const grant = envelope && parseObject(envelope.payload_jcs);
    if (!envelope || !grant || typeof grant.grant_id !== "string")
        return { problem: "not_a_grant" };
    if (typeof grant.expires_at !== "number")
        return { problem: "not_a_grant" };
    const { single_use = false } = grant;
    if (typeof single_use !== "boolean")
        return { problem: "not_a_grant" };
    if (grant.device_id !== request.device_id)
        return { problem: "other_device" };
    const asked = readScope(request.requested_scope);
    if (!asked)
        return { problem: "other_scope" };
    const onlyName = singleNameOf(grant.scope, asked);
    if (onlyName === null && !allowsWhatWasAsked(grant.scope, asked))
        return { problem: "other_scope" };
    if (grant.expires_at < nowSecs)
        return { problem: "expired" };
    // `records_use` in crates/vigil-core/src/grant_use.rs. One use of the other kinds lasts until the grant ends.
    const oneUse = single_use && (asked.type === "allow_domain" || asked.type === "allow_app");
    return { envelope, expiresAt: grant.expires_at, onlyName, oneUse };
}
