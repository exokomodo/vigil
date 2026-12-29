// Zero-dependency Node.js unit tests for the judge of page text (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// No message here has words of a page in it, only the number of the case.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { judgePageText, MAX_CHARS } from "../dist/text-judge.js";
import { importSource } from "./sources.mjs";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
// vigil-core judges the same cases in `text_judge.rs`.
const cases = JSON.parse(read("../../crates/vigil-core/testdata/text_judge_kat.json")).map(
  ({ found, title, headings, text, repeat = 1, then = "" }) => ({
    found,
    page: { title, headings, text: text.repeat(repeat) + then },
  }),
);
const toml = read("../../data/page-words.toml");

/** What browser-ext/src/page-words.ts has to be. */
function copyOfData() {
  const lists = toml.split("[[words]]").slice(1).map((list) => {
    const terms = [...list.matchAll(/^ {4}"([^"]+)",$/gm)].map(([, term]) => term);
    const lines = [""];
    for (const term of terms) {
      if (lines.at(-1).length + term.length > 112) lines.push("");
      lines.push(`${lines.pop()} ${term},`.trim());
    }
    lines.push(lines.pop().slice(0, -1));
    return `  [\n    ${/^weight = (-?\d+)$/m.exec(list)[1]},\n    \`\n${lines.map((line) => `    ${line}\n`).join("")}    \`,\n  ],\n`;
  });
  const rules = toml.split("[rules]\n")[1].split("[[words]]")[0];
  const settings = [...rules.matchAll(/^(\w+) = (.+)$/gm)].map(([, name, value]) => `  ${name}: ${value},\n`);
  return `// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// A copy of data/page-words.toml, which says what belongs in it. Do not edit it: change that file, and
// tests/text-judge.test.mjs says what this one has to be.

export const CATEGORY = "${/^category = "([\w-]+)"$/m.exec(toml)[1]}";

export const RULES = {
${settings.join("")}} as const;

/** Weights, each with its words and pairs of words. */
// cspell:disable
export const TERMS: readonly (readonly [number, string])[] = [
${lists.join("")}];
`;
}

test("the extension has the data of data/page-words.toml", () => {
  // Not assert.equal, which would print both files.
  const copy = copyOfData();
  if (process.env.WRITE_PAGE_WORDS) fs.writeFileSync(new URL("../src/page-words.ts", import.meta.url), copy);
  assert.ok(read("../src/page-words.ts") === copy, "WRITE_PAGE_WORDS=1 make test/unit/browser-ext writes page-words.ts");
});

test("the shared cases are judged as written, by the source and by the compiled file", async () => {
  const source = await importSource("text-judge.ts");
  assert.ok(cases.length > 20);
  cases.forEach(({ page, found }, at) => {
    assert.deepEqual(judgePageText(page), found, `case ${at}`);
    assert.deepEqual(source.judgePageText(page), found, `case ${at} in src`);
  });
});

test("a verdict is a kind and a number and nothing else", () => {
  const verdicts = cases.map(({ page }) => judgePageText(page)).filter(Boolean);
  assert.ok(verdicts.length > 3);
  for (const verdict of verdicts) {
    assert.deepEqual(Object.keys(verdict), ["category", "confidence_percent"]);
    assert.ok(Number.isInteger(verdict.confidence_percent) && verdict.confidence_percent <= 100);
  }
});

test("characters count once, whatever place they take, and a cut word does not count", () => {
  const page = cases.find(({ found }) => found).page;
  const text = `${page.title} ${page.headings} ${page.text}`;
  const judge = (filler) => judgePageText({ title: "", headings: "", text: filler + text });
  // Hieroglyphs are letters outside the basic plane, so each is two places long in a string.
  assert.notEqual(judge(`${"𓀀".repeat(MAX_CHARS - text.length - 1)} `), null);
  assert.equal(judge(`${"𓀀".repeat(MAX_CHARS - 20)} `), null);
});
