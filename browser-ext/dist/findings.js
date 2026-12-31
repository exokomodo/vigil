// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What the extension reports to the ally when the signed rules ask for it: of what kind a search or a page was, where it
// was seen, and what became of it. Never the words, the address, the name of the website or anything of the page. This
// file has no field for them, and the daemon would not read one.
/** `category` of the lists in data/explicit-terms.toml. The other lists have none, so nothing is reported for them. */
const CATEGORY_BY_LIST = new Map([
    ["cc0-explicit-terms-v1", "adult"],
    ["cc0-bypass-terms-v1", "proxy-bypass"],
]);
/** What a block was about, from its reason and detail. `null` if nothing is reported for such a block. */
export function recognisedIn(reason, detail) {
    if (reason === "adult_label")
        return { category: "adult", surface: "page" };
    if (reason !== "search_query_keyword_deny")
        return null;
    const category = CATEGORY_BY_LIST.get(detail?.split(":")[0] ?? "");
    return category ? { category, surface: "search" } : null;
}
const NOT_TOLD = "Vigil has not told anybody about this search.";
/** Until `reportWords` can say it. */
export const FINDING_OUT = "Finding out whether your ally hears about this…";
const NOT_KNOWN = "This page could not find out whether your ally hears about this.";
const THINGS = {
    search: {
        adult: "a search for adult content was blocked",
        "proxy-bypass": "a search for ways around the filter was blocked",
    },
    page: {
        adult: "a page that labels itself as adult was blocked",
        "proxy-bypass": "a page about ways around the filter was blocked",
    },
};
/**
 * What the block page says about reports. `isReported` is whether such blocks are reported, and `null` if nobody could
 * say. The result is `null` if there is nothing to say.
 */
export function reportWords(address, isReported) {
    const reason = address.get("reason");
    const recognised = recognisedIn(reason, address.get("detail"));
    if (!recognised || isReported === false)
        return reason === "search_query_keyword_deny" ? NOT_TOLD : null;
    if (isReported === null)
        return NOT_KNOWN;
    const { category, surface } = recognised;
    const hidden = surface === "search" ? "what you searched for or on which website" : "which page or website it was";
    return `Your rules ask Vigil to report this. Your ally sees that ${THINGS[surface][category]}, when, and on which device. They do not see ${hidden}.`;
}
/** `SAME_SECS` in crates/vigil-daemon/src/browser_findings.rs. One search is judged by its tab and by its document. */
const SAME_MS = 60_000;
const MOST_HELD = 100;
function isFinding(value) {
    const { category, surface, action, at } = (value ?? {});
    return ((category === "adult" || category === "proxy-bypass") &&
        (surface === "search" || surface === "page") &&
        (action === "block" || action === "none") &&
        Number.isFinite(at));
}
function readHeld(stored) {
    if (stored === undefined)
        return { findings: [], isLossy: false };
    const { findings, isLossy } = (stored ?? {});
    const all = Array.isArray(findings) ? findings : [];
    const known = all.filter(isFinding);
    const isWhole = Array.isArray(findings) && known.length === all.length && isLossy === false;
    return { findings: known, isLossy: !isWhole };
}
/** Holds findings until the daemon takes them, also while the browser is closed. */
export class HeldFindings {
    #store;
    /** One after the other, because the tab and its document report at the same time. */
    #work = Promise.resolve();
    #held = null;
    #last = new Map();
    #isLossy = false;
    constructor(store) {
        this.#store = store;
    }
    /** Whether a finding was lost since the browser started, or before that without the daemon hearing of it. */
    get isLossy() {
        return this.#isLossy;
    }
    /** Holds `finding`, unless it is the same as one less than a minute before. */
    add(finding) {
        return this.#change((held) => {
            const { category, surface, action, at } = finding;
            const kind = `${category} ${surface} ${action}`;
            if (Math.abs(at - (this.#last.get(kind) ?? -Infinity)) < SAME_MS)
                return false;
            this.#last.set(kind, at);
            if (held.findings.length < MOST_HELD)
                held.findings.push({ category, surface, action, at });
            else
                this.#lose(held);
            return true;
        });
    }
    /** Gives each finding to `send`, which says whether the daemon has it, and holds on to the others. */
    deliver(send) {
        return this.#change((held) => {
            const left = held.findings.filter((finding) => !send(finding));
            const isChanged = left.length < held.findings.length;
            held.findings = left;
            return isChanged;
        });
    }
    /** The daemon knows that findings were lost. `isLossy` goes on saying so until the script ends. */
    noteLossTold() {
        return this.#change((held) => {
            const wasLossy = held.isLossy;
            held.isLossy = false;
            return wasLossy;
        });
    }
    /** Settles when what was stored is read. */
    ready() {
        return this.#change(() => false);
    }
    #lose(held) {
        held.isLossy = true;
        this.#isLossy = true;
        console.error("vigil: finding not held for the daemon");
    }
    async #load() {
        const held = await this.#store.load().then(readHeld, () => ({ findings: [], isLossy: true }));
        if (held.isLossy)
            this.#isLossy = true;
        return held;
    }
    /** Saves what `change` did to the findings if it says that it did something. They stay in memory if that fails. */
    #change(change) {
        const done = this.#work.then(async () => {
            const held = await (this.#held ??= this.#load());
            if (change(held))
                await this.#store.save(held);
        });
        const settled = done.catch(() => {
            // They are still in memory, but this browser cannot promise to keep them.
            this.#isLossy = true;
            console.error("vigil: findings not saved");
        });
        this.#work = settled;
        return settled;
    }
}
