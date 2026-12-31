// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Places to get help that `blocked.html` shows. Each is one of `help_sites` in
// data/list-sources.toml, which `usage.ts` never names.
/** Also shown when the extension has no usable settings and opens nothing else. */
export const ANY_COUNTRY = {
    name: "Find A Helpline",
    about: "Over 170 countries. Lists helplines to call, text or chat with.",
    url: "https://findahelpline.com/",
};
/** By search list. A list that is not here has nothing to do with something people get help for. */
export const HELP_BY_LIST = new Map([
    [
        "cc0-explicit-terms-v1",
        [
            {
                name: "Sex Addicts Anonymous",
                about: "Many countries. Meetings in person, online and by phone, also about pornography.",
                url: "https://saa-recovery.org/",
            },
            ANY_COUNTRY,
        ],
    ],
    [
        "cc0-gambling-terms-v1",
        [
            {
                name: "Gamblers Anonymous",
                about: "Many countries. Meetings in person, online and by phone.",
                url: "https://gamblersanonymous.org/",
            },
            {
                name: "Gambling Therapy",
                about: "Any country. Support online.",
                url: "https://www.gamblingtherapy.org/",
            },
            {
                name: "GamCare",
                about: "Great Britain. Helpline and chat.",
                url: "https://www.gamcare.org.uk/",
            },
            {
                name: "National Council on Problem Gambling",
                about: "United States. Helpline to call, text or chat with.",
                url: "https://www.ncpgambling.org/",
            },
            ANY_COUNTRY,
        ],
    ],
    [
        "cc0-alcohol-terms-v1",
        [
            {
                name: "Alcoholics Anonymous",
                about: "Many countries. Meetings in person, online and by phone.",
                url: "https://www.aa.org/",
            },
            {
                name: "SMART Recovery",
                about: "Many countries. Meetings in person and online, without a religious side.",
                url: "https://smartrecovery.org/",
            },
            {
                name: "SAMHSA",
                about: "United States. Helpline by phone at any hour, also about treatment.",
                url: "https://www.samhsa.gov/find-help",
            },
            {
                name: "FRANK",
                about: "Great Britain. Helpline, chat and information about alcohol and drugs.",
                url: "https://www.talktofrank.com/",
            },
            ANY_COUNTRY,
        ],
    ],
]);
/** Where to get help with what a block was about, from the reason and detail that `evaluateUrl` gave. */
export function helpFor(reason, detail) {
    if (reason === "adult_label") {
        return HELP_BY_LIST.get("cc0-explicit-terms-v1") ?? [];
    }
    if (reason !== "search_query_keyword_deny" || !detail) {
        return [];
    }
    const [list = ""] = detail.split(":");
    return HELP_BY_LIST.get(list) ?? [];
}
