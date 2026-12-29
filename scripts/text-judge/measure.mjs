// Measures the text judge: how often it is wrong on innocent pages, and what it costs. `make test/text-judge` runs it.
// It prints numbers and which page they are about, and never words of a page.

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

import { fileOf, loadSamples } from "./samples.mjs";
import { loadWebsites } from "./websites.mjs";

/** `confidence_threshold` of a policy that says nothing else, in percent. */
const DEFAULT_THRESHOLD = 88;
const ROUNDS = 2000;
/** `MIXED_CHARS` in the tests of crates/vigil-core/src/text_judge.rs. */
const MIXED_CHARS = 600;

/** The memory in use after everything that is not needed was dropped. Needs `--expose-gc`. */
function memoryInUse() {
  globalThis.gc();
  return process.memoryUsage().heapUsed;
}
// The first import loads what Node.js itself needs for one.
await import("data:text/javascript,");
const before = memoryInUse();
const { judgePageText, MAX_CHARS } = await import("../../browser-ext/dist/text-judge.js");
const { RULES } = await import("../../browser-ext/dist/page-words.js");
judgePageText({ title: "", headings: "", text: "word ".repeat(100) });
const kept = memoryInUse() - before;

const root = path.resolve(import.meta.dirname, "../..");
const folder = path.join(root, "target/text-judge");
const [set = "report"] = process.argv.slice(2);

function table(title, samples, nameOf) {
  console.log(`\n${title}`);
  const rows = new Map();
  for (const sample of samples) {
    const row = rows.get(sample.group) ?? { pages: 0, "any finding": 0, [`from ${DEFAULT_THRESHOLD}`]: 0 };
    rows.set(sample.group, row);
    row.pages += 1;
    const confidence = judgePageText(sample.page)?.confidence_percent;
    if (confidence === undefined) continue;
    row["any finding"] += 1;
    if (confidence >= DEFAULT_THRESHOLD) row[`from ${DEFAULT_THRESHOLD}`] += 1;
    sample.wrong = `${nameOf(sample)} (${sample.group}): ${confidence}`;
  }
  const all = {};
  for (const row of rows.values()) for (const [name, count] of Object.entries(row)) all[name] = (all[name] ?? 0) + count;
  console.table(Object.fromEntries([...rows, ["all", all]]));
  for (const { wrong } of samples) if (wrong) console.log(`  wrong: ${wrong}`);
}

const pages = path.join(folder, "pages");
const everything = await loadSamples(path.join(import.meta.dirname, "samples.json"), pages);
const cases = JSON.parse(fs.readFileSync(path.join(root, "crates/vigil-core/testdata/text_judge_kat.json"), "utf8"));
const standIns = cases.filter(({ found }) => found?.confidence_percent === 100);
// vigil-core compares its own verdicts with these. An innocent page alone gives nothing on both sides, which would prove
// little, so the second verdict is about a stand-in together with the beginning of the page.
const percentOf = (page) => judgePageText(page)?.confidence_percent ?? null;
const verdicts = everything.map((sample) => {
  const { title, text } = sample.page;
  const mixed = { title, headings: standIns[0].text, text: Array.from(text).slice(0, MIXED_CHARS).join("") };
  return [path.basename(fileOf(pages, sample)), [percentOf(sample.page), percentOf(mixed)]];
});
fs.writeFileSync(path.join(folder, "verdicts.json"), JSON.stringify(Object.fromEntries(verdicts)));
// Pages that only point to another one, and others that are too short to be judged, would make the numbers look better.
const wordCount = ({ title, headings, text }) => `${title} ${headings} ${text}`.match(/[\p{Alphabetic}\p{N}]+/gu)?.length ?? 0;
const samples = everything.filter(({ use, page }) => use === set && wordCount(page) >= RULES.min_words);
table(`Encyclopedia and news, the pages to ${set}`, samples, ({ wiki, revision }) => `https://${wiki}/?oldid=${revision}`);

if (process.argv.includes("--websites")) {
  const websites = await loadWebsites(path.join(import.meta.dirname, "websites.txt"));
  // A page that is built by scripts, or that asks whether somebody is a robot, has hardly any text to judge.
  const read = websites.filter(({ page }) => page && wordCount(page) >= 100);
  table("Websites as they are today", read, ({ url }) => url);
  const others = websites.filter((website) => !read.includes(website));
  console.log(`  ${others.length} more did not answer or had fewer than 100 words: ${others.map(({ url }) => url).join(" ")}`);
}

// How much else a page may say. The stand-ins hold little but words that the judge knows, and a real page holds names and
// titles too. This adds words that weigh nothing, until the stand-in is not found any more.
const mostOthers = ({ title, headings, text }, from) => {
  const length = wordCount({ title, headings, text });
  let others = 0;
  const isFound = (count) =>
    (judgePageText({ title, headings, text: `${text}${" item".repeat(count)}` })?.confidence_percent ?? 0) >= from;
  while (isFound(others + 1)) others += 1;
  return Math.round((100 * others) / (others + length));
};
console.log("\nHow much of a page can be words that the judge does not know, before a stand-in is missed, in percent:");
for (const from of [50, DEFAULT_THRESHOLD]) {
  console.log(`  from ${from}: ${standIns.map((page) => mostOthers(page, from)).join(", ")}`);
}

// What a look costs, on pages that have at least as much text as is read.
const long = samples.filter(({ page }) => page.text.length >= MAX_CHARS).map(({ page }) => page);
const times = [];
for (let round = 0; round < ROUNDS; round += 1) {
  const start = performance.now();
  judgePageText(long[round % long.length]);
  times.push(performance.now() - start);
}
const first = times[0];
times.sort((a, b) => a - b);
const at = (part) => times[Math.floor((times.length - 1) * part)].toFixed(2);
console.log(`\nTime for ${MAX_CHARS} characters: first ${first.toFixed(2)} ms, median ${at(0.5)}, 99 of 100 ${at(0.99)}, longest ${at(1)}`);

// What a look leaves behind before it is collected. It says nothing if the memory was collected while it ran.
const looks = long.slice(0, 20).map((page) => {
  const start = memoryInUse();
  judgePageText(page);
  return process.memoryUsage().heapUsed - start;
});
console.log(`Memory: ${Math.round(kept / 1000)} kB to keep, and at most ${Math.round(Math.max(...looks) / 1000)} kB for one look`);

const scripts = ["page-words.js", "text-judge.js"].map((name) => fs.readFileSync(path.join(root, "browser-ext/dist", name)));
const bytes = scripts.map((script) => [script.length, zlib.gzipSync(script).length]);
console.log(`Added scripts: ${bytes[0][0] + bytes[1][0]} bytes, ${bytes[0][1] + bytes[1][1]} compressed`);
