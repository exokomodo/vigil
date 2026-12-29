// Downloads the innocent pages that the text judge is measured on, and takes the title, the headings and the text out of
// them. samples.json has their revisions, so everybody measures the same pages. The texts stay in target/, because their
// licence (CC BY-SA, for Wikinews CC BY) is not that of this repository.

import fs from "node:fs";
import path from "node:path";

/** As many as Wikimedia gives in one answer. It lets a program without a name ask only a few times a minute. */
const AT_ONCE = 50;
const TRIES = 10;

/** Asks a wiki, and waits as long as it says when it has had enough. */
export async function askWiki(wiki, parameters) {
  const body = new URLSearchParams({ action: "query", format: "json", formatversion: "2", ...parameters });
  for (let attempt = 1; ; attempt += 1) {
    const response = await fetch(`https://${wiki}/w/api.php`, {
      method: "POST",
      headers: { "User-Agent": "page-text-measurement/1.0" },
      body,
    });
    if (response.ok) return response.json();
    if (attempt === TRIES) throw new Error(`${wiki} answered ${response.status}`);
    const seconds = Number(response.headers.get("retry-after")) || 10;
    console.error(`${wiki} asks to wait ${seconds} seconds`);
    await new Promise((resolve) => setTimeout(resolve, (seconds + 1) * 1000));
  }
}

/** Takes out what stands between `open` and `close`, also when it is nested. */
function without(text, open, close, isMeant = () => true) {
  let out = "";
  const starts = [];
  for (let at = 0; at < text.length; ) {
    if (text.startsWith(open, at)) {
      starts.push(isMeant(text.slice(at + open.length, at + open.length + 40)));
      if (!starts.includes(true)) out += open;
      at += open.length;
    } else if (starts.length > 0 && text.startsWith(close, at)) {
      if (!starts.includes(true)) out += close;
      starts.pop();
      at += close.length;
    } else {
      if (!starts.includes(true)) out += text[at];
      at += 1;
    }
  }
  return out;
}

/** The title, headings and text of a page from its wiki source, roughly as a person sees them. */
export function pageFrom(title, source) {
  let text = source.replace(/<!--[\s\S]*?-->|<ref[^>/]*\/>|<(ref|math|gallery|timeline)\b[^>]*>[\s\S]*?<\/\1>/gi, " ");
  text = without(text, "{{", "}}");
  // Pictures and categories. `:` first makes it a link to one.
  text = without(text, "[[", "]]", (inside) => /^\s*[\p{L} ]+:\S/u.test(inside) && !/^\s*:/.test(inside));
  text = text
    .replace(/\[\[(?:[^\]|]*\|)?([^\]]*)\]\]/g, "$1")
    .replace(/\[https?:\S+ ?([^\]]*)\]/g, "$1")
    .replace(/^(?:\{\||\|\}|\|-|[|!]).*$/gm, (line) => line.replace(/[\w-]+="[^"]*"|^[{|}!+-]+|[|!]{2}/g, " "))
    .replace(/<[^>]*>/g, " ")
    .replace(/'{2,}/g, "")
    .replace(/&nbsp;/g, " ");
  const headings = [...text.matchAll(/^=+ *(.+?) *=+ *$/gm)].map(([, heading]) => heading);
  return { title, headings: headings.join("\n"), text: text.replace(/^=+ *(.+?) *=+ *$/gm, "$1").trim() };
}

export const fileOf = (folder, { wiki, revision }) => path.join(folder, `${wiki}-${revision}.json`);

/** Every sample with its page. What is in `folder` already is not downloaded again. */
export async function loadSamples(listFile, folder) {
  fs.mkdirSync(folder, { recursive: true });
  const samples = Object.entries(JSON.parse(fs.readFileSync(listFile, "utf8"))).flatMap(([use, groups]) =>
    Object.entries(groups).flatMap(([group, wikis]) =>
      Object.entries(wikis).flatMap(([wiki, revisions]) => revisions.map((revision) => ({ use, group, wiki, revision }))),
    ),
  );
  const missing = Map.groupBy(
    samples.filter((sample) => !fs.existsSync(fileOf(folder, sample))),
    ({ wiki }) => wiki,
  );
  for (const [wiki, wanted] of missing) {
    for (let from = 0; from < wanted.length; from += AT_ONCE) {
      const revids = wanted.slice(from, from + AT_ONCE).map(({ revision }) => revision);
      const { query } = await askWiki(wiki, { prop: "revisions", rvprop: "ids|content", rvslots: "main", revids: revids.join("|") });
      savePages(folder, wiki, query.pages);
    }
  }
  return samples.map((sample) => ({ ...sample, page: JSON.parse(fs.readFileSync(fileOf(folder, sample), "utf8")) }));
}

export function savePages(folder, wiki, pages) {
  for (const { title, revisions = [] } of pages) {
    for (const { revid, slots } of revisions) {
      fs.writeFileSync(fileOf(folder, { wiki, revision: revid }), JSON.stringify(pageFrom(title, slots.main.content)));
    }
  }
}

export const wordCount = ({ title, headings, text }) => `${title} ${headings} ${text}`.match(/[\p{Alphabetic}\p{N}]+/gu)?.length ?? 0;
