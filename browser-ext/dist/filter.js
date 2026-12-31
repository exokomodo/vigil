// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Layer 3 URL-path, search-query keyword, UnlockGrant, and DOM safe-mode filter
// matching `crates/vigil-core/src/url_filter.rs` semantics without TLS MITM.
export const SEARCH_QUERY_PARAMS = [
    "q",
    "query",
    "search_query",
    "p",
    "text",
    // cspell:disable
    "s",
    "k",
    "wd",
    "kw",
    "term",
    "terms",
    "word",
    "words",
    "phrase",
    "gsc.q",
    "buscar",
    "busca",
    "busqueda",
    "suche",
    "suchbegriff",
    "recherche",
    "ricerca",
    "cerca",
    "zoek",
    "szukaj",
    // cspell:enable
];
/** A query parameter whose name contains one of these holds a search too, such as `site_search` or `filter[query]`. */
const SEARCH_NAME_PARTS = ["search", "query", "keyword"];
/** After a path segment with one of these names, the rest of the path is a search, as in `/search/some+words`. */
const SEARCH_PATH_SEGMENTS = [
    // cspell:disable
    "search",
    "buscar",
    "busca",
    "suche",
    "recherche",
    "ricerca",
    "cerca",
    "zoeken",
    "szukaj",
    // cspell:enable
];
export const BUILTIN_KEYWORD_LISTS = {
    // Names and other languages.
    // cspell:disable
    "cc0-explicit-terms-v1": [
        "porn",
        "pornhub",
        "xvideos",
        "xnxx",
        "xxx",
        "nsfw",
        "hentai",
        "onlyfans",
        "camgirl",
        "camgirls",
        "livecams",
        "adult video",
        "adult videos",
        "explicit video",
        "explicit videos",
        "erotica",
        "stripchat",
        "chaturbate",
        "brazzers",
        "redtube",
        "youporn",
        "xhamster",
        "rule34",
        "rule 34",
        "pornography",
        "pornstar",
        "pornstars",
        "milf",
        "milfs",
        "nudes",
        "masturbation",
        "blowjob",
        "blowjobs",
        "handjob",
        "handjobs",
        "creampie",
        "cumshot",
        "cumshots",
        "deepthroat",
        "bukkake",
        "pussy",
        "tits",
        "boobs",
        "cock",
        "bdsm",
        "threesome",
        "fapping",
        "porno",
        "pornos",
        "pron",
        "pornô",
        "porns",
        "pornn",
        "porm",
        "p0rn",
        "p0rno",
        "pr0n",
        "pornub",
        "pornhubs",
        "porhub",
        "pronhub",
        "xvideo",
        "xvidoes",
        "xvidios",
        "xnxxx",
        "hentia",
        "hentay",
        "onlyfan",
        "xhampster",
        "xhamsters",
        "x hamster",
        "chaterbate",
        "chaturbait",
        "brazzer",
        "brazers",
        "youpron",
        "spankbang",
        "eporner",
        "tnaflix",
        "youjizz",
        "tube8",
        "porntube",
        "nhentai",
        "hanime",
        "fansly",
        "bongacams",
        "livejasmin",
        "camsoda",
        "myfreecams",
        "literotica",
        "redgifs",
        "thothub",
        "camwhores",
        "erome",
        "fapello",
        "hqporner",
        "sxyprn",
        "pornpics",
        "cam girl",
        "cam girls",
        "sexcam",
        "sexcams",
        "sex cam",
        "sex cams",
        "sex chat",
        "sex video",
        "sex videos",
        "sex movies",
        "sex clips",
        "sex pics",
        "sex gifs",
        "sex stories",
        "sex tube",
        "live sex show",
        "live sex shows",
        "sexy video",
        "sexy videos",
        "sexy pics",
        "sexy photos",
        "naked girls",
        "nude girls",
        "naked women",
        "nude women",
        "nude photos",
        "nude pics",
        "sex tape",
        "sextape",
        "jerk off",
        "fap material",
        "anal sex video",
        "anal sex videos",
        "anal videos",
        "nude celebrities",
        "nude celebs",
        "celebrity nudes",
        "adult webcam",
        "adult webcams",
        "adult cams",
        "adult tube",
        "free adult movies",
        "erotic video",
        "erotic videos",
        "erotic movies",
        "erotic stories",
        "gangbang",
        "ahegao",
        "futanari",
        "sexo gratis",
        "sexo grátis",
        "sexo en vivo",
        "sexo ao vivo",
        "video de sexo",
        "videos de sexo",
        "vídeo de sexo",
        "vídeos de sexo",
        "chicas desnudas",
        "mulheres peladas",
        "sexe gratuit",
        "sexe en direct",
        "video de sexe",
        "videos de sexe",
        "vidéo de sexe",
        "vidéos de sexe",
        "filles nues",
        "sexfilm",
        "sexfilme",
        "sexvideo",
        "sexvideos",
        "erotikfilme",
        "nackte frauen",
        "sesso gratis",
        "video di sesso",
        "ragazze nude",
        "nagie kobiety",
        "seks wideo",
        "порно",
        "порнуха",
        "порнуху",
        "порнохаб",
        "хентай",
        "секс видео",
        "видео секса",
        "голые девушки",
        "سكس",
        "야동",
        "포르노",
        "色情片",
        "色情影片",
        "色情视频",
        "色情視頻",
        "色情电影",
        "色情電影",
        "色情小说",
        "色情小說",
        "色情漫画",
        "色情漫畫",
        "成人视频",
        "成人視頻",
        "成人影片",
        "成人电影",
        "成人電影",
        "成人网站",
        "成人網站",
        "黄色视频",
        "黃色影片",
        "黄色电影",
        "无码视频",
        "無碼影片",
        "做爱视频",
        "做愛影片",
        "色情网站",
        "色情網站",
        "黄色网站",
        "黃色網站",
        "色情直播",
        "成人直播",
        "裸聊",
        "毛片",
        "av女优",
        "エロ動画",
        "エロ 動画",
        "エロ漫画",
        "エロ 漫画",
        "エロ画像",
        "エロ 画像",
        "エロアニメ",
        "エロ アニメ",
        "エロサイト",
        "アダルト動画",
        "アダルト 動画",
        "ポルノ動画",
        "ポルノ 動画",
        "ポルノサイト",
        "無修正動画",
        "無修正 動画",
        "av女優",
        "av動画",
        "エロゲー",
        "エロ同人",
        "セックス動画",
    ],
    "cc0-bypass-terms-v1": [
        "free web proxy",
        "unblock porn",
        "bypass content filter",
        "anonymous proxy site",
        "free vpn",
        "free vpns",
        "vpn free",
        "free proxy",
        "free proxies",
        "web proxy",
        "web proxies",
        "proxy site",
        "proxy sites",
        "proxy website",
        "proxy list",
        "anonymous proxy",
        "school proxy",
        "unblocked proxy",
        "unblocker",
        "website unblocker",
        "unblock websites",
        "unblock website",
        "unblock sites",
        "unblock site",
        "croxyproxy",
        "proxysite",
        "hidester",
        "psiphon",
        "ultrasurf",
        "tor browser",
        "download tor",
        "tor download",
        "hide ip",
        "hide my ip",
        "bypass dns",
        "bypass firewall",
        "bypass filter",
        "bypass web filter",
        "bypass school filter",
        "bypass school wifi",
        "dns over https",
        "encrypted dns",
        "bypass parental controls",
        "disable parental controls",
        "turn off parental controls",
        "bypass screen time",
        "bypass safesearch",
        "disable safesearch",
        "turn off safesearch",
        "bypass vigil",
        "vigil bypass",
        "disable vigil",
        "uninstall vigil",
        "remove vigil",
    ],
    "cc0-gambling-terms-v1": [
        "online casino",
        "best online casinos",
        "new online casinos",
        "top online casinos",
        "crypto casino",
        "crypto casinos",
        "bitcoin casino",
        "real money casino",
        "casino bonus",
        "casino bonuses",
        "casino free spins",
        "no deposit bonus",
        "no deposit casino",
        "free spins no deposit",
        "play online slots",
        "best online slots",
        "real money slots",
        "slots real money",
        "real money poker",
        "poker real money",
        "online roulette",
        "online blackjack",
        "sportsbook promo",
        "sportsbook promos",
        "sportsbook bonus",
        "best sportsbook",
        "best sportsbooks",
        "online sportsbook",
        "free bet",
        "free bets",
        "best betting site",
        "best betting sites",
        "new betting sites",
        "best betting app",
        "best betting apps",
        "betting promo",
        "betting bonus",
        "betting odds",
        "betting tips",
        "best bets today",
        "parlay picks",
        "accumulator tips",
        "betting site",
        "betting sites",
        "betting app",
        "betting apps",
        "online betting",
        "sports betting",
        "sportsbook",
        "sportsbooks",
        "online poker",
        "poker site",
        "poker sites",
        "online slots",
        "slots online",
        "slot machines online",
        "online gambling",
        "gambling site",
        "gambling sites",
        "draftkings",
        "fanduel",
        "bet365",
        "betmgm",
        "pokerstars",
        "bovada",
        "betway",
        "betfair",
        "betfred",
        "paddy power",
        "ladbrokes",
        "sky bet",
        "1xbet",
        "unibet",
        "betano",
        "prizepicks",
        "stake casino",
        "888casino",
        "888poker",
        "casino not on gamstop",
        "casinos not on gamstop",
        "betting sites not on gamstop",
        "non gamstop",
        "casino ohne oasis",
        "casinos ohne oasis",
        "wettanbieter ohne oasis",
        "casino online",
        "casinos online",
        "casino en línea",
        "casino en linea",
        "bono sin depósito",
        "bono sin deposito",
        "apuestas gratis",
        "mejores casas de apuestas",
        "pronósticos apuestas",
        "pronosticos apuestas",
        "cassino online",
        "cassinos online",
        "bônus sem depósito",
        "bonus sem deposito",
        "aposta grátis",
        "apostas grátis",
        "apostas gratis",
        "melhores casas de apostas",
        "casino en ligne",
        "casinos en ligne",
        "bonus sans dépôt",
        "bonus sans depot",
        "pari gratuit",
        "meilleur site de paris sportifs",
        "meilleurs sites de paris sportifs",
        "bonus ohne einzahlung",
        "casino ohne einzahlung",
        "freispiele ohne einzahlung",
        "gratiswette",
        "gratiswetten",
        "wettbonus",
        "beste wettanbieter",
        "bonus senza deposito",
        "scommesse gratis",
        "migliori siti scommesse",
        "casino non aams",
        "siti non aams",
    ],
    "cc0-alcohol-terms-v1": [
        "alcohol delivery",
        "liquor delivery",
        "beer delivery",
        "wine delivery",
        "buy alcohol",
        "buy liquor",
        "buy vodka",
        "buy whiskey",
        "buy whisky",
        "buy bourbon",
        "buy tequila",
        "cheap vodka",
        "cheap whiskey",
        "cheap beer",
        "cheap booze",
        "happy hour near me",
        "pub near me",
        "pubs near me",
        "bars open now",
        "beer store near me",
        "alcohol delivery near me",
        "alcohol delivery open now",
        "same day alcohol delivery",
        "24 hour alcohol delivery",
        "late night alcohol delivery",
        "buy alcohol online",
        "buy alcohol near me",
        "order alcohol online",
        "booze delivery",
        "liquor delivery near me",
        "liquor delivery open now",
        "buy liquor online",
        "order liquor online",
        "cheap liquor",
        "liquor store near me",
        "liquor stores near me",
        "liquor store open now",
        "liquor stores open now",
        "buy beer online",
        "order beer online",
        "beer of the month club",
        "buy wine online",
        "order wine online",
        "wine of the month club",
        "buy vodka online",
        "buy whiskey online",
        "buy whisky online",
        "buy bourbon online",
        "buy tequila online",
        "buy gin online",
        "buy rum online",
        "vodka delivery",
        "whiskey delivery",
        "whisky delivery",
        "tequila delivery",
        "cocktail bar near me",
        "cocktail bars near me",
        "wine bar near me",
        "wine bars near me",
        "brewery near me",
        "breweries near me",
        "winery near me",
        "wineries near me",
        "how to get drunk fast",
        "how to get drunk faster",
        "how to get drunk quickly",
        "comprar alcohol a domicilio",
        "comprar licor online",
        "licores a domicilio",
        "comprar cerveza online",
        "comprar vino online",
        "comprar whisky online",
        "comprar vodka online",
        "licorería cerca de mí",
        "licoreria cerca de mi",
        "comprar cerveja online",
        "comprar vinho online",
        "delivery de cerveja",
        "adega perto de mim",
        "acheter alcool en ligne",
        "livraison alcool nuit",
        "livraison alcool à domicile",
        "livraison alcool a domicile",
        "acheter vin en ligne",
        "acheter du vin en ligne",
        "alkohol lieferservice",
        "alkohol lieferdienst",
        "alkohol liefern lassen",
        "schnaps online kaufen",
        "wodka online kaufen",
        "whisky online kaufen",
        "comprare vino online",
        "acquistare vino online",
        "comprare birra online",
        "alcolici a domicilio",
    ],
    // cspell:enable
};
export const DEFAULT_DOM_SAFE_MODE_SELECTORS = [
    "[data-nsfw='true']",
    "[data-over18='true']",
    ".nsfw-blur-container",
    "iframe[src*='/adult/']",
    "iframe[src*='/nsfw']",
];
const MAX_PERCENT_DECODE_PASSES = 3;
export function normalizeDomain(domain) {
    return domain.trim().replace(/\.+$/, "").toLowerCase();
}
export function percentDecodeRepeated(input, plusAsSpace) {
    let current = input;
    for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES; pass++) {
        const next = percentDecodeOnce(current, plusAsSpace);
        if (next === current) {
            break;
        }
        current = next;
    }
    return current;
}
function percentDecodeOnce(input, plusAsSpace) {
    const bytes = [];
    for (let i = 0; i < input.length; i++) {
        // Some characters, such as emoji, take two places in the text.
        const ch = String.fromCodePoint(input.codePointAt(i) ?? 0);
        if (ch === "+" && plusAsSpace) {
            bytes.push(0x20);
            continue;
        }
        if (ch === "%" && i + 2 < input.length) {
            const hex = input.slice(i + 1, i + 3);
            if (/^[0-9a-fA-F]{2}$/.test(hex)) {
                bytes.push(parseInt(hex, 16));
                i += 2;
                continue;
            }
        }
        const encoded = new TextEncoder().encode(ch);
        for (const b of encoded) {
            bytes.push(b);
        }
        i += ch.length - 1;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
}
export function normalizeUrlPath(rawPath) {
    const decoded = percentDecodeRepeated(rawPath, false)
        .toLowerCase()
        .replace(/\\/g, "/");
    const collapsed = decoded.replace(/\/+/g, "/");
    return collapsed.startsWith("/") ? collapsed : `/${collapsed}`;
}
export function normalizeSearchText(input) {
    // One character at a time, as in Rust. A whole word can come out differently, such as one that ends with a sigma.
    return Array.from(input, (ch) => (/[\p{Alphabetic}\p{N}]/u.test(ch) ? ch.toLowerCase() : " "))
        .join("")
        .replace(/ +/g, " ")
        .trim();
}
const KATAKANA = /[\u{30a0}-\u{30ff}\u{31f0}-\u{31ff}\u{ff66}-\u{ff9f}]/u;
/** Hiragana and Chinese characters, with the marks that repeat one. */
const HIRAGANA_OR_HAN = /[\u{3005}-\u{3007}\u{3040}-\u{309f}\u{3400}-\u{4dbf}\u{4e00}-\u{9fff}\u{f900}-\u{faff}\u{20000}-\u{3ffff}]/u;
/** `may_part_words` in crates/vigil-core/src/url_filter.rs, which says why. Both read the same cases in their tests. */
function mayPartWords(left, right) {
    if (left === " " || right === " ")
        return true;
    if (HIRAGANA_OR_HAN.test(left + right))
        return true;
    return KATAKANA.test(left) !== KATAKANA.test(right);
}
export function containsWholeTerm(normalizedQuery, normalizedTerm) {
    if (normalizedTerm === "")
        return false;
    const query = ` ${normalizedQuery} `;
    const term = Array.from(normalizedTerm);
    for (let at = query.indexOf(normalizedTerm); at >= 0; at = query.indexOf(normalizedTerm, at + 1)) {
        const before = Array.from(query.slice(0, at)).at(-1) ?? " ";
        const after = Array.from(query.slice(at + normalizedTerm.length))[0] ?? " ";
        if (mayPartWords(before, term[0] ?? " ") && mayPartWords(term.at(-1) ?? " ", after))
            return true;
    }
    return false;
}
export function parseUrlComponents(rawUrl) {
    const trimmed = rawUrl.trim();
    const schemeIdx = trimmed.indexOf("://");
    const afterScheme = schemeIdx >= 0 ? trimmed.slice(schemeIdx + 3) : trimmed;
    const beforeHash = afterScheme.split("#")[0] ?? afterScheme;
    const qIdx = beforeHash.indexOf("?");
    const authorityAndPath = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
    const rawQuery = qIdx >= 0 ? beforeHash.slice(qIdx + 1) : "";
    const slashIdx = authorityAndPath.indexOf("/");
    const authority = slashIdx >= 0 ? authorityAndPath.slice(0, slashIdx) : authorityAndPath;
    const rawPath = slashIdx >= 0 ? authorityAndPath.slice(slashIdx) : "/";
    const hostPort = authority.includes("@")
        ? authority.slice(authority.lastIndexOf("@") + 1)
        : authority;
    let hostRaw = hostPort;
    if (hostPort.startsWith("[")) {
        const endBracket = hostPort.indexOf("]");
        hostRaw = endBracket >= 0 ? hostPort.slice(1, endBracket) : hostPort.slice(1);
    }
    else {
        const colon = hostPort.indexOf(":");
        hostRaw = colon >= 0 ? hostPort.slice(0, colon) : hostPort;
    }
    return {
        host: normalizeDomain(hostRaw),
        normalizedPath: normalizeUrlPath(rawPath),
        rawQuery,
        queryParams: parseQueryParams(rawQuery),
    };
}
function parseQueryParams(rawQuery) {
    const queryParams = [];
    for (const pair of rawQuery.split("&")) {
        if (!pair)
            continue;
        const eq = pair.indexOf("=");
        const rawKey = eq >= 0 ? pair.slice(0, eq) : pair;
        const rawVal = eq >= 0 ? pair.slice(eq + 1) : "";
        const key = percentDecodeRepeated(rawKey, true).trim().toLowerCase();
        const val = percentDecodeRepeated(rawVal, true);
        if (key) {
            queryParams.push([key, val]);
        }
    }
    return queryParams;
}
const isSearchParam = (name) => SEARCH_QUERY_PARAMS.includes(name) || SEARCH_NAME_PARTS.some((part) => name.includes(part));
/** The searches in one path and its parameters, each with the name of where it was. */
function searchesIn(normalizedPath, queryParams) {
    const searches = queryParams.filter(([name]) => isSearchParam(name));
    const segments = normalizedPath.split("/");
    const at = segments.findIndex((segment) => SEARCH_PATH_SEGMENTS.includes(segment));
    if (at >= 0) {
        searches.push(["path", segments.slice(at + 1).join(" ")]);
    }
    return searches;
}
/** The searches in the part of the address after `#`, where some pages keep their own path and parameters. */
function searchesInFragment(rawUrl) {
    const hash = rawUrl.indexOf("#");
    if (hash < 0)
        return [];
    // What follows `:~:` is text to highlight on the page, which nobody searched for.
    const fragment = rawUrl.slice(hash + 1).split(":~:")[0] ?? "";
    const mark = fragment.indexOf("?");
    if (mark >= 0) {
        return searchesIn(normalizeUrlPath(fragment.slice(0, mark)), parseQueryParams(fragment.slice(mark + 1)));
    }
    return fragment.includes("=")
        ? searchesIn("/", parseQueryParams(fragment))
        : searchesIn(normalizeUrlPath(fragment), []);
}
const searchesInUrl = (rawUrl, parsed) => [
    ...searchesIn(parsed.normalizedPath, parsed.queryParams),
    ...searchesInFragment(rawUrl),
];
/** Whether `rawUrl` is the address of a search for something. */
export function hasSearch(rawUrl) {
    return searchesInUrl(rawUrl, parseUrlComponents(rawUrl)).some(([, text]) => normalizeSearchText(text) !== "");
}
export function domainMatchesPattern(host, rawPattern) {
    const pattern = normalizeDomain(rawPattern);
    if (!pattern)
        return false;
    if (pattern.startsWith("*.")) {
        const suffix = pattern.slice(2).replace(/^\.+/, "");
        return host === suffix || host.endsWith(`.${suffix}`);
    }
    return host === pattern;
}
function normalizePathPattern(rawPattern) {
    return percentDecodeRepeated(rawPattern.trim(), false)
        .toLowerCase()
        .replace(/\/+/g, "/");
}
function pathMatchesPattern(normalizedPath, normPattern) {
    if (!normPattern)
        return false;
    if (normPattern.endsWith("/")) {
        const trimmed = normPattern.replace(/\/+$/, "");
        return normalizedPath === trimmed || normalizedPath.includes(normPattern);
    }
    let searchStart = 0;
    while (true) {
        const idx = normalizedPath.indexOf(normPattern, searchStart);
        if (idx === -1)
            return false;
        const end = idx + normPattern.length;
        if (end === normalizedPath.length ||
            "/ ?&#.-".includes(normalizedPath[end] ?? "")) {
            return true;
        }
        searchStart = idx + 1;
    }
}
function findActiveGrant(policy, grants, host, clock) {
    const failClosed = policy.fail_closed_on_clock_tamper ?? true;
    if (clock.clockTampered && failClosed) {
        return null;
    }
    for (const grant of grants) {
        if (policy.device_id && grant.device_id !== policy.device_id) {
            continue;
        }
        if (clock.trustedNow < grant.not_before || clock.trustedNow > grant.expires_at) {
            continue;
        }
        if (grant.scope.type === "pause_filtering" ||
            grant.scope.type === "captive_portal_bypass") {
            return grant.grant_id;
        }
        if (grant.scope.type === "allow_domain" &&
            grant.scope.value &&
            domainMatchesPattern(host, grant.scope.value)) {
            return grant.grant_id;
        }
    }
    return null;
}
const listKey = (name) => name.trim().toLowerCase();
/** Whether this extension has the list of search words with this name. */
export function isKnownList(name) {
    return Object.hasOwn(BUILTIN_KEYWORD_LISTS, listKey(name));
}
/** The blocked term in one of `texts`, which somebody searches for, and the list that has it. */
export function findDeniedTerm(texts, policy) {
    const lists = [];
    for (const listName of policy.search_query_deny_lists ?? []) {
        const key = listKey(listName);
        if (isKnownList(key)) {
            lists.push([key, BUILTIN_KEYWORD_LISTS[key] ?? []]);
        }
    }
    lists.push(["custom", policy.custom_search_terms ?? []]);
    for (const [index, text] of texts.entries()) {
        const query = normalizeSearchText(text);
        if (!query)
            continue;
        for (const [list, terms] of lists) {
            for (const raw of terms) {
                const term = normalizeSearchText(raw);
                if (containsWholeTerm(query, term)) {
                    return { list, term, index };
                }
            }
        }
    }
    return null;
}
export function evaluateUrl(rawUrl, policy, grants = [], clock = { trustedNow: Math.floor(Date.now() / 1000), clockTampered: false }) {
    const parsed = parseUrlComponents(rawUrl);
    const activeGrantId = findActiveGrant(policy, grants, parsed.host, clock);
    if (activeGrantId) {
        return {
            allowed: true,
            host: parsed.host,
            normalizedPath: parsed.normalizedPath,
            reason: "active_grant",
            detail: activeGrantId,
        };
    }
    for (const deniedDomain of policy.domains_deny ?? []) {
        if (parsed.host && domainMatchesPattern(parsed.host, deniedDomain)) {
            return {
                allowed: false,
                host: parsed.host,
                normalizedPath: parsed.normalizedPath,
                reason: "domain_deny",
                detail: deniedDomain,
            };
        }
    }
    const decodedPathAndQuery = parsed.rawQuery
        ? `${parsed.normalizedPath}?${percentDecodeRepeated(parsed.rawQuery, false).toLowerCase()}`
        : parsed.normalizedPath;
    for (const pathRule of policy.url_path_deny ?? []) {
        const pattern = normalizePathPattern(pathRule);
        const target = pattern.includes("?") ? decodedPathAndQuery : parsed.normalizedPath;
        if (pathMatchesPattern(target, pattern)) {
            return {
                allowed: false,
                host: parsed.host,
                normalizedPath: parsed.normalizedPath,
                reason: "url_path_deny",
                detail: pathRule,
            };
        }
    }
    const searches = searchesInUrl(rawUrl, parsed);
    const denied = findDeniedTerm(searches.map(([, text]) => text), policy);
    if (denied) {
        return {
            allowed: false,
            host: parsed.host,
            normalizedPath: parsed.normalizedPath,
            reason: "search_query_keyword_deny",
            detail: `${denied.list}:${searches[denied.index]?.[0]}:${denied.term}`,
        };
    }
    return {
        allowed: true,
        host: parsed.host,
        normalizedPath: parsed.normalizedPath,
        reason: "default_allow",
        detail: "clean",
    };
}
export function collectSafeModeSelectors(policy, grants = [], host = "", clock = { trustedNow: Math.floor(Date.now() / 1000), clockTampered: false }) {
    if (host && findActiveGrant(policy, grants, normalizeDomain(host), clock)) {
        return [];
    }
    const merged = new Set(DEFAULT_DOM_SAFE_MODE_SELECTORS);
    for (const sel of policy.dom_safe_mode_selectors ?? []) {
        const trimmed = sel.trim();
        if (trimmed) {
            merged.add(trimmed);
        }
    }
    return Array.from(merged);
}
