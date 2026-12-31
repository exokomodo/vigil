# Vigil Curated Data & Taxonomies (`CC0-1.0`)

This directory contains ExoKomodo-authored non-code data artifacts for Vigil:

- `safesearch.toml` — DNS SafeSearch and Restricted Mode rewrite targets (Google, YouTube, Bing, DuckDuckGo, Pixabay).
- `explicit-terms.toml` — Baseline `CC0-1.0` search-query keyword deny lists (`cc0-explicit-terms-v1`, `cc0-bypass-terms-v1`, `cc0-gambling-terms-v1`, `cc0-alcohol-terms-v1`).
- `content-categories.toml` — What a finding of on-device content analysis can be about. A keyword list names one of these categories, unless none fits. They are not categories of apps.
- `app-categories.toml` — Categories of foreground apps for usage reports.
- `app-list.toml` — Common social and video apps on Linux by process name, Snap name and Flatpak ID, and common messaging and video apps on a Mac by bundle ID. The daemon sorts apps with it.
- `gambling-apps.txt` — Android apps for betting, by package name, with the store page that was read for each. A phone with Device Owner blocks them while the policy blocks the app category `gambling`. The file says what belongs in it. Look again every three months.
- `site-categories.toml` — Well-known websites and the app category that each is mainly for. The browser extension has a copy.
- `page-exclusions.toml` — Websites and form fields that on-device content analysis never looks at, and where each list comes from. Part of it was taken from [Wikidata](https://www.wikidata.org), which is `CC0-1.0` too. Nothing uses it yet, and it does not change reports about time.
- `page-words.toml` — Words and pairs of words with weights, by which the [text judge](../docs/text-judge.md) tells the text of an adult website from other text. Written by hand for Vigil. Nothing calls the judge yet. The browser extension has a copy.
- `cross-check-rules.toml` — Versioned rules that compare a device's signals and record disagreements as findings. The server loads another file with `--cross-check-rules`.
- `shared-domains.toml` — Hosting domains under which anybody can have a site. A request for everything under one is refused.
- `starter-sites.toml` — What stays open when a policy blocks every site that nobody listed: time, certificate checks and system updates. No client enforces such a policy yet.
- `list-sources.toml` — Where `vigilctl fetch-lists` downloads lists of sites, how it checks them, and places to get help that no list may block. The lists themselves are not here, except the six of Vigil's own below.
- `known-site-sources.toml` — Where `vigilctl compile-known-sites` gets the list of known sites from, the licence and credit of each source, and how it is checked. The sources themselves are not here.
- `known-site-names.toml` — Hosts that deliver parts of pages, do sign-in or payment, or serve programs, chosen by hand, and sites that show other sites and so are never known sites. The file says what belongs in it.
- `search-engines.txt` — Search engines for the category `search-engines`, which `vigilctl fetch-lists` downloads like the other lists.
- `ai-companions.txt`, `ai-assistants.txt` — AI tools for the categories `ai-companions` and `ai-assistants`, downloaded in the same way. The first is blocked in every starter profile. Each file says what decides where a tool belongs, and when somebody last looked. Look again every three months.
- `ai-coding-tools.txt` — What AI coding tools and other programs connect to, for the category `ai-coding-tools`, downloaded in the same way. No starter profile blocks it. The file says what belongs in it and what stays out, and which page was read for each host and when. Look again every three months.
- `dating.txt` — Well-known dating and hook-up sites that the other list for the category `dating` lacks. `vigilctl fetch-lists` puts both together.
- `high-risk-trading.txt` — Crypto exchanges and sites for trading that works like betting, for the category `high-risk-trading`, downloaded in the same way. The file says what belongs in it, and which page was read for each name and when. Look again every three months.
- `alcohol.txt` — Shops, delivery services, clubs and brands for beer, wine and spirits, and sites about cocktails, bars and ratings, for the category `alcohol`, downloaded in the same way. The file says what belongs in it and what stays out, and which page was read for each name and when. Look again every three months.
- `block-choices.toml` — What an ally can choose to block, in plain words, and the category names that each choice stands for.
- `profiles/` — Built-in daily accountability starter policy templates (`standard.toml`, `strict.toml`, `focus.toml`) aligned with `vigilctl init-policy`.
- Future curated domain/keyword taxonomies and starter policy templates authored directly by ExoKomodo contributors.

## Third-Party Blocklist Hygiene

Upstream third-party blocklists (such as OISD, HaGeZi, or StevenBlack) and third-party model weights are **never relicensed** into `data/`. Operators fetch external lists at deployment time or maintain them separately with their upstream licenses intact.

## License

All files in `data/` are dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](./LICENSE)** (`CC0-1.0`).
