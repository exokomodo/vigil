// Measures how many adult pages the text judge finds. `make test/text-judge/adult` runs it, and docs/text-judge.md says
// who should not. No agent and no automatic check may run it with real addresses.
//
// ONLY NUMBERS COME OUT, about all pages together: no address, title, text, picture, hash or time of a page, also not in
// an error. So every message here is a fixed text, and no error of Node.js or of the browser is printed.

import fs from "node:fs";
import { pathToFileURL } from "node:url";

/** `confidence_threshold` of a policy that says nothing else, in percent. */
const DEFAULT_THRESHOLD = 88;
/** Where each step of the scores begins. */
const STEPS = [50, 60, 70, 80, DEFAULT_THRESHOLD];
/** With fewer pages the numbers would mean nothing, and could say something about a single page. */
export const FEWEST = 30;

/** Something that the person has to know, in a fixed text. */
class Stop extends Error {}

/** Every address in the list once. */
function readList(file) {
  let lines;
  try {
    lines = fs.readFileSync(file, "utf8").replace(/^\uFEFF/, "").split(/\r?\n/);
  } catch {
    throw new Stop("The list could not be read. Nothing was opened. Give it as LIST=<your file>.");
  }
  const entries = lines.map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
  const addresses = entries.map((entry) => (/^https?:\/\//i.test(entry) && URL.canParse(entry) ? new URL(entry).href : null));
  const bad = addresses.filter((address) => address === null).length;
  if (bad > 0) {
    throw new Stop(`Lines that are not an address with http:// or https:// at the beginning: ${bad}. Nothing was opened.`);
  }
  const list = [...new Set(addresses)];
  if (list.length < FEWEST) {
    throw new Stop(`The list has ${list.length} different addresses and needs at least ${FEWEST}. Nothing was opened.`);
  }
  return list;
}

/**
 * Between which shares, in percent, the true one probably is: the 95 % interval of Wilson. It takes the pages for a
 * random draw.
 */
export function rangeOf(found, read) {
  const z = 1.96;
  const share = found / read;
  const middle = share + z ** 2 / (2 * read);
  const reach = z * Math.sqrt((share * (1 - share)) / read + z ** 2 / (4 * read ** 2));
  const percent = (value) => (100 * value) / (1 + z ** 2 / read);
  return [Math.max(0, Math.floor(percent(middle - reach))), Math.min(100, Math.ceil(percent(middle + reach)))];
}

export function report({ sites, scores, short, unanswered, error, leftOut }) {
  const read = scores.length;
  const found = scores.filter((score) => score !== null);
  const sure = found.filter((score) => score >= DEFAULT_THRESHOLD);
  const rows = [
    ["Pages looked at", read],
    ["  found", found.length],
    [`    from ${DEFAULT_THRESHOLD}`, sure.length],
    ["  missed", read - found.length],
    ["    with too few words to judge", short],
    ["Not readable", unanswered + error + leftOut],
    ["  no answer, or not in time", unanswered],
    ["  answered with an error", error],
    ["  the extension leaves such a page out", leftOut],
    ["Different websites in the list", sites],
  ];
  const lines = rows.map(([name, count]) => `${name.padEnd(40)}${String(count).padStart(6)}`);
  if (read < FEWEST) return [...lines, "", `Fewer than ${FEWEST} pages were looked at. That is too few to say a share.`];
  const share = (name, count) => {
    const [low, high] = rangeOf(count, read);
    return `${name}: ${Math.round((100 * count) / read)} %, and probably between ${low} and ${high} % of pages like these`;
  };
  return [
    ...lines,
    "",
    share("Found", found.length),
    share(`From ${DEFAULT_THRESHOLD}`, sure.length),
    "",
    "Scores of the pages found",
    ...STEPS.map((from, at) => {
      const to = (STEPS[at + 1] ?? 101) - 1;
      return `  ${`${from} to ${to}`.padEnd(38)}${String(found.filter((score) => score >= from && score <= to).length).padStart(6)}`;
    }),
  ];
}

async function measure(browser, program, list) {
  const { judgePageText } = await import("../../browser-ext/dist/text-judge.js");
  const { RULES } = await import("../../browser-ext/dist/page-words.js");
  const { registrableDomain } = await import("../../browser-ext/dist/usage.js");
  const { wordCount } = await import("./samples.mjs");
  try {
    await browser.start(program);
  } catch {
    throw new Stop("The browser did not start as it should. Nothing was opened. Give another one as CHROMIUM=<program>.");
  }
  console.log(`Addresses: ${list.length}. This takes about ${Math.ceil(list.length / 12)} minutes or longer. Nothing is shown until the end.`);
  const hosts = list.map((url) => new URL(url).hostname);
  const counts = { sites: new Set(hosts.map((host) => registrableDomain(host) ?? host)).size };
  Object.assign(counts, { scores: [], short: 0, unanswered: 0, error: 0, leftOut: 0 });
  // One after the other: a tab behind another one is hidden, and the extension reads no hidden tab.
  for (const url of list) {
    const { page, why } = await browser.look(url);
    if (browser.isGone) throw new Stop("The browser ended too early. There is no result.");
    if (page) {
      counts.scores.push(judgePageText(page)?.confidence_percent ?? null);
      if (wordCount(page) < RULES.min_words) counts.short += 1;
    } else if (why === "left_out") counts.leftOut += 1;
    else if (why === "error") counts.error += 1;
    else counts.unanswered += 1;
  }
  return report(counts);
}

async function main() {
  let browser;
  let isEnding = false;
  const end = async (lines, status) => {
    if (isEnding) return;
    isEnding = true;
    const isRemoved = await (browser?.remove() ?? true);
    for (const line of lines) (status === 0 ? console.log : console.error)(line);
    if (!isRemoved) console.error(`The folder of the browser could not be deleted. Delete it yourself: ${browser.folder}`);
    process.exit(isRemoved ? status : 1);
  };
  const FAULT = "The tool has a fault and stopped. There is no result.";
  // What Node.js would print has the message of the error in it.
  for (const event of ["uncaughtException", "unhandledRejection"]) process.on(event, () => end([FAULT], 1));
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => end(["Stopped. There is no result."], 1));
  try {
    const list = readList(process.env.LIST);
    const { ThrowawayBrowser } = await import("./throwaway-browser.mjs");
    browser = new ThrowawayBrowser();
    await end(await measure(browser, process.env.CHROMIUM || "chromium", list), 0);
  } catch (error) {
    await end([error instanceof Stop ? error.message : FAULT], 1);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) await main();
