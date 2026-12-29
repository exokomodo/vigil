// Reads the innocent websites in websites.txt as they are today, because pages of an encyclopedia have no menus, no
// buttons and no shop. The numbers change with the websites, and some answer no program. Nothing of a page is kept.

import fs from "node:fs";

const TIMEOUT_MS = 15_000;
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', nbsp: " " };

function textOf(html) {
  return html
    .replace(/<!--[\s\S]*?-->|<(style|script|svg|noscript|template)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<\/?(?:b|i|em|strong|span|a|sup|sub|small|abbr)\b[^>]*>/gi, " ")
    .replace(/<[^>]*>/g, "\n")
    .replace(/&(?:#(\d+)|#x([0-9a-f]+)|(\w+));/gi, (_, decimal, hex, name) =>
      name ? (ENTITIES[name] ?? " ") : String.fromCodePoint(decimal ? Number(decimal) : Number.parseInt(hex, 16)),
    )
    .replace(/\s*\n\s*/g, "\n")
    .trim();
}

export function pageFromHtml(html) {
  const inside = (pattern) => [...html.matchAll(pattern)].map(([, text]) => textOf(text)).join("\n");
  return {
    title: textOf(/<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1] ?? ""),
    headings: inside(/<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]>/gi),
    text: textOf(/<body\b[\s\S]*/i.exec(html)?.[0] ?? html),
  };
}

/** Each website with its group, and with its page or `null` if it did not answer. */
export async function loadWebsites(listFile) {
  const websites = [];
  let group = "";
  for (const line of fs.readFileSync(listFile, "utf8").split("\n")) {
    if (line.startsWith("## ")) group = line.slice(3);
    else if (line.startsWith("https://")) websites.push({ group, url: line });
  }
  const waiting = [...websites];
  const work = async () => {
    for (let website = waiting.shift(); website; website = waiting.shift()) {
      website.page = await fetch(website.url, {
        headers: { "User-Agent": "page-text-measurement/1.0", Accept: "text/html" },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      })
        .then(async (response) => (response.ok ? pageFromHtml(await response.text()) : null))
        .catch(() => null);
    }
  };
  await Promise.all(Array.from({ length: 8 }, work));
  return websites;
}
