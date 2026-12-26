// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// What well-known websites are mainly for, so that the daemon can sort time in the browser without learning the
// website. A copy of data/site-categories.toml.

// Site names, not words.
// cspell:disable
export const SITES = {
  social: [
    "facebook.com", "instagram.com", "x.com", "twitter.com", "reddit.com", "tiktok.com", "pinterest.com",
    "tumblr.com", "threads.com", "threads.net", "bsky.app", "mastodon.social", "snapchat.com", "linkedin.com",
    "quora.com", "9gag.com", "imgur.com", "vk.com", "nextdoor.com",
  ],
  messaging: [
    "discord.com", "whatsapp.com", "telegram.org", "messenger.com", "slack.com", "outlook.com", "proton.me",
    "zoom.us",
  ],
  video: [
    "youtube.com", "netflix.com", "twitch.tv", "hulu.com", "disneyplus.com", "primevideo.com", "hbomax.com",
    "max.com", "peacocktv.com", "paramountplus.com", "crunchyroll.com", "vimeo.com", "dailymotion.com",
    "kick.com", "rumble.com", "tubitv.com", "pluto.tv", "plex.tv", "bilibili.com",
  ],
  audio: [
    "spotify.com", "soundcloud.com", "pandora.com", "deezer.com", "tidal.com", "bandcamp.com", "audible.com",
  ],
  games: [
    "steampowered.com", "roblox.com", "epicgames.com", "minecraft.net", "battle.net", "chess.com",
    "lichess.org", "itch.io", "poki.com", "crazygames.com", "miniclip.com", "coolmathgames.com",
  ],
  shopping: [
    "amazon.com", "ebay.com", "etsy.com", "walmart.com", "target.com", "bestbuy.com", "aliexpress.com",
    "temu.com", "shein.com",
  ],
  news: [
    "nytimes.com", "washingtonpost.com", "theguardian.com", "cnn.com", "bbc.com", "foxnews.com",
    "reuters.com", "apnews.com", "npr.org",
  ],
  reading: [
    "goodreads.com", "wattpad.com", "webtoons.com",
  ],
  education: [
    "khanacademy.org", "coursera.org", "edx.org", "udemy.com", "duolingo.com", "quizlet.com",
  ],
  productivity: [
    "office.com", "notion.so", "trello.com", "asana.com", "atlassian.net", "dropbox.com",
  ],
  development: [
    "github.com", "gitlab.com", "stackoverflow.com",
  ],
  creativity: [
    "figma.com", "canva.com",
  ],
  travel: [
    "booking.com", "airbnb.com", "expedia.com", "tripadvisor.com",
  ],
} as const;
// cspell:enable

export type SiteCategory = keyof typeof SITES | "browsers";

const CATEGORY_OF: ReadonlyMap<string, SiteCategory> = new Map(
  Object.entries(SITES).flatMap(([category, sites]) => sites.map((site) => [site, category as SiteCategory] as const)),
);

/** The category of the website with the registrable domain `domain`, or "browsers" if it is not known or not named. */
export function categoryOfSite(domain: string | undefined): SiteCategory {
  return (domain === undefined ? undefined : CATEGORY_OF.get(domain)) ?? "browsers";
}
