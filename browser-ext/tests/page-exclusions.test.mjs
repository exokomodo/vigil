// Zero-dependency Node.js unit tests for what content analysis never looks at (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import { judgePage } from "../dist/page-exclusions.js";
import { subjectOf } from "../dist/usage.js";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
// vigil-core judges the same examples in `page_exclusions.rs`.
const examples = JSON.parse(read("../../crates/vigil-core/testdata/page_exclusions_kat.json"));
const toml = read("../../data/page-exclusions.toml");

const listAt = (name, text = toml) =>
  [...new RegExp(`^${name} = \\[\\n([^\\]]*)^\\]`, "m").exec(text)[1].matchAll(/^ +"([^"]+)"/gm)].map(([, entry]) => entry);
const siteLists = toml.split("[[lists]]").slice(1).map((text) => ({
  kind: /^kind = "(\w+)"/m.exec(text)[1],
  sites: listAt("sites", text),
}));

/** What browser-ext/src/private-sites.ts has to be. */
function copyOfData() {
  const wrap = (words) => {
    const lines = [""];
    for (const word of words) {
      if (lines.at(-1).length + word.length > 114) lines.push("");
      lines.push(`${lines.pop()} ${word}`.trim());
    }
    return `\`\n${lines.map((line) => `  ${line}\n`).join("")}\``;
  };
  const kinds = [...new Set(siteLists.map(({ kind }) => kind))];
  const sites = kinds.map(
    (kind) => `  ${kind}: ${wrap(siteLists.filter((list) => list.kind === kind).flatMap((list) => list.sites))},\n`,
  );
  const labels = [...toml.split("[host_labels]")[1].split("\n[")[0].matchAll(/^(\w+) = "(\w+)"$/gm)];
  const privatePages = toml.split("[private_pages]")[1].split("\n[[")[0];
  return `// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// A copy of data/page-exclusions.toml, which says where each name comes from. Do not edit it: change that file, and
// tests/page-exclusions.test.mjs says what this one has to be.

// cspell:disable
export const NETWORK_NAMES = ${wrap(listAt("network_names"))};

export const HOST_LABELS = {
${labels.map(([, label, kind]) => `  ${label}: "${kind}",\n`).join("")}} as const;

export const AUTOCOMPLETE = ${wrap(listAt("autocomplete"))};
export const FIELD_PARTS = ${wrap(listAt("parts"))};
export const FIELD_WORDS = ${wrap(listAt("words"))};
export const PRIVATE_PAGE_HOST_LABELS = ${wrap(listAt("host_labels", privatePages))};
export const PRIVATE_PAGE_PATH_SEGMENTS = ${wrap(listAt("path_segments", privatePages))};

export const SITES = {
${sites.join("")}} as const;
`;
}

test("the extension has the data of data/page-exclusions.toml", () => {
  assert.ok(siteLists.flatMap(({ sites }) => sites).length > 1000);
  assert.equal(read("../src/private-sites.ts"), copyOfData());
});

test("the shared examples are judged as written", () => {
  assert.ok(examples.length > 80);
  for (const { url, found, excluded_sites = [], fields = [], frames = [] } of examples) {
    const page = {
      url,
      fields: fields?.map((field) => ({ kind: "text", autocomplete: "", name: "", shown: null, ...field })) ?? null,
      frames: frames?.map((frame) => ({ shown: null, ...frame })) ?? null,
    };
    assert.equal(judgePage(page, excluded_sites), found, JSON.stringify({ url, excluded_sites, fields, frames }));
  }
});

test("a site whose name is kept out of reports about time is never looked at", () => {
  const usage = read("../src/usage.ts");
  const names = [/SENSITIVE_DOMAINS[^{]*= \{([^}]*)\}/, /HELP_SITES[^(]*\(\[([^\]]*)\]/].flatMap((list) =>
    [...list.exec(usage)[1].matchAll(/^ +"([^"]+)"/gm)].map(([, name]) => name),
  );
  assert.ok(names.length >= 50);
  for (const name of names) {
    const verdict = judgePage({ url: `https://www.${name}/a`, fields: [], frames: [] }, []);
    assert.match(verdict, /^(finance|health|password_manager|help)$/, name);
  }
});

test("sites that are only here still count by name in reports about time", () => {
  assert.equal(subjectOf("https://www.sparkasse.de/")["url.registered_domain"], "sparkasse.de");
});
