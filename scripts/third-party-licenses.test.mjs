import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  alternatives,
  choose,
  compiledIn,
  identify,
  readKept,
  render,
  sourceNotices,
  standardLibrary,
  textsOf,
} from "./third-party-licenses.mjs";

const SCRIPT = fileURLToPath(new URL("third-party-licenses.mjs", import.meta.url));
const MIT = `Holder of the MIT text

Permission is hereby granted, free of charge, to any person obtaining a copy of this software.
The above copyright notice and this permission notice shall be included in all copies.`;
const APACHE = `Apache License
Version 2.0, January 2004
TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION
${"The long rest of the text. ".repeat(20)}`;
const ALLOWED = new Set(["MIT", "Apache-2.0", "ISC"]);

function withFolder(files, action) {
  const dir = mkdtempSync(path.join(tmpdir(), "vigil-licenses-"));
  try {
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      writeFileSync(path.join(dir, name), text);
    }
    return action(dir);
  } finally {
    rmSync(dir, { recursive: true });
  }
}

test("licence expressions are read with their precedence", () => {
  assert.deepEqual(alternatives("MIT"), [["MIT"]]);
  assert.deepEqual(alternatives("MIT/Apache-2.0"), [["MIT"], ["Apache-2.0"]]);
  assert.deepEqual(alternatives("ISC AND (MIT OR Apache-2.0)"), [["ISC", "MIT"], ["ISC", "Apache-2.0"]]);
  assert.deepEqual(alternatives("MIT OR ISC AND Zlib"), [["MIT"], ["ISC", "Zlib"]]);
  assert.deepEqual(alternatives("Apache-2.0 WITH LLVM-exception OR MIT"), [["Apache-2.0", "LLVM-exception"], ["MIT"]]);
  for (const wrong of ["", "MIT OR", "(MIT", "MIT ISC", "AND MIT", "MIT WITH"]) {
    assert.throws(() => alternatives(wrong), /cannot read/, wrong);
  }
});

test("a sentence that names a licence is not its text", () => {
  assert.deepEqual(identify(MIT), ["MIT"]);
  assert.deepEqual(identify(APACHE), ["Apache-2.0"]);
  assert.deepEqual(identify("Licensed under the Apache License, Version 2.0 or the MIT license"), []);
});

test("the licence that is picked is allowed and has a text", () => {
  const both = [
    { name: "LICENSE-APACHE", text: APACHE },
    { name: "LICENSE-MIT", text: MIT },
    { name: "NOTICE", text: APACHE },
    { name: "COPYRIGHT", text: "Some words about the copyright" },
  ];
  const picked = choose("MIT OR Apache-2.0", both, ALLOWED);
  assert.equal(picked.license, "MIT");
  assert.deepEqual(picked.files.map((file) => file.name), ["LICENSE-MIT", "NOTICE", "COPYRIGHT"]);
  assert.equal(choose("MIT OR Apache-2.0", both.slice(0, 1), ALLOWED).license, "Apache-2.0");
  assert.equal(choose("MIT AND Apache-2.0", both, ALLOWED).files.length, 4);
});

test("a package without a text, or with a licence that is not allowed, is refused", () => {
  assert.throws(() => choose("MIT", [], ALLOWED), /no text for its licence/);
  assert.throws(() => choose("MIT", [{ name: "LICENSE", text: "See the website." }], ALLOWED), /no text/);
  assert.throws(() => choose("MIT AND ISC", [{ name: "LICENSE", text: MIT }], ALLOWED), /no text/);
  assert.throws(() => choose("GPL-3.0-only", [{ name: "LICENSE", text: MIT }], ALLOWED), /does not allow/);
});

test("only what is compiled in counts, and a macro counts without its own dependencies", () => {
  const tree = [
    "0app v1.0.0 (/w/app)",
    "1library v2.0.0",
    "2deep v3.0.0",
    "1macro v1.0.0 (proc-macro)",
    "2parser v1.0.0",
    "",
    "0other v1.0.0 (/w/other)",
    "1library v2.0.0 (*)",
    "1only-other v0.1.0+spec-1",
  ].join("\n");
  assert.deepEqual(Object.fromEntries(compiledIn(tree, ["app", "other"])), {
    "app 1.0.0": ["app"],
    "library 2.0.0": ["app", "other"],
    "macro 1.0.0": ["app"],
    "deep 3.0.0": ["app", "other"],
    "other 1.0.0": ["other"],
    "only-other 0.1.0+spec-1": ["other"],
  });
  assert.throws(() => compiledIn(tree, ["missing"]), /does not list missing/);
});

test("licence files are found in every folder, and notices in the sources", () => {
  const files = {
    "LICENSE-MIT": MIT,
    NOTICE: "A notice",
    "third_party/part/LICENSE": "Terms of the part",
    "LICENSES/ISC": "Terms in a folder of licences",
    "src/license.rs": "fn main() {}",
    "src/lib.rs": "// Copyright 2020 Somebody\n\nfn main() {}\n",
    "src/same.c": "/* Copyright 2020 Somebody */\n",
    "tests/test.rs": "// Copyright 2021 Tester\n",
    "terms.txt": "Terms that Cargo.toml names",
  };
  withFolder(files, (dir) => {
    const { files: found, notices } = textsOf(dir, "terms.txt");
    assert.deepEqual(
      found.map((file) => file.name).sort(),
      ["LICENSE-MIT", "LICENSES/ISC", "NOTICE", "terms.txt", "third_party/part/LICENSE"],
    );
    assert.deepEqual(notices.map((notice) => notice.name), ["src/lib.rs"]);
  });
});

test("notices in C and assembly are cut out of the comments", () => {
  const source = [
    "/*",
    "** 2001-09-15",
    "**",
    "** The author disclaims copyright to this source code.",
    "**",
    "*************************************************************************",
    "** This file does something.",
    "*/",
    "#include <copyright 2020 by nobody>",
    "/* An ordinary comment */",
    "// Copyright (c) 2015, Someone",
    "// All rights reserved.",
    "int x;",
  ].join("\n");
  assert.deepEqual(sourceNotices(source), [
    " The author disclaims copyright to this source code.",
    " Copyright (c) 2015, Someone\n All rights reserved.",
  ]);
});

test("kept texts need their package, licence and source", () => {
  const good = "Package: maven a:b 1.0\nLicense: MIT\nSource: LICENSE https://example.org/LICENSE\n";
  const kept = withFolder({ "b-1.0/package.txt": good, "b-1.0/LICENSE": MIT }, readKept);
  assert.equal(kept.get("maven a:b 1.0").files[0].source, "https://example.org/LICENSE");
  const without = good.replace(/Source.*\n/, "");
  assert.throws(() => withFolder({ "b/package.txt": without, "b/LICENSE": MIT }, readKept), /do not agree on LICENSE/);
  assert.throws(() => withFolder({ "b/package.txt": good }, readKept), /do not agree on LICENSE/);
  assert.throws(() => withFolder({ "b/package.txt": `${good}Note: x\n`, "b/LICENSE": MIT }, readKept), /has a line/);
});

test("the notices of the Rust standard library are read for the crates in it", () => {
  const html = `<h2 id="longer-version">Longer</h2><p><b>License:</b> MIT</p><p><b>Copyright:</b> A &#38; B</p>
<h2 id="out-of-tree-dependencies">Others</h2>
<h3>📦 in-it-1.0.0</h3><p><b>License:</b> MIT OR ISC</p>
<details><summary><code>LICENSE</code></summary><pre>
Copyright &#60;x&#62;</pre></details>
<h3>📦 not-in-it-1.0.0</h3><p><b>License:</b> MIT</p>`;
  const library = standardLibrary(html, new Set(["in_it"]));
  assert.match(library.text, /Copyright: A & B/);
  assert.deepEqual(library.licenses, ["MIT"]);
  assert.deepEqual(library.packages, [
    { name: "in-it", version: "1.0.0", license: "MIT OR ISC", files: [{ name: "LICENSE", text: "Copyright <x>" }] },
  ]);
  assert.throws(() => standardLibrary("<html></html>", new Set()), /not known/);
});

test("a text that comes twice is printed once", () => {
  const section = (name) => ({ name, facts: ["Licence: MIT"], files: [{ name: "LICENSE", text: `${MIT}\n` }] });
  const text = render({ title: "T", intro: "I", sections: [section("a 1"), section("b 1")] });
  assert.equal(text.split("Holder of the MIT text").length, 2);
  assert.match(text, /--- LICENSE: the same as text 1\n/);
});

test("the file for this computer has SQLite, ring and the standard library", () => {
  withFolder({}, (dir) => {
    const output = path.join(dir, "out.txt");
    execFileSync("node", [SCRIPT, "--output", output]);
    const text = readFileSync(output, "utf8");
    assert.match(text, /^libsqlite3-sys \d/m);
    assert.match(text, /The author disclaims copyright to this source code/);
    assert.match(text, /^ring \d/m);
    assert.match(text, /^--- LICENSE-BoringSSL/m);
    assert.match(text, /^Rust standard library \d/m);
    assert.doesNotMatch(text, /^={100}\nvigil-/m);
  });
});

test("a library for Android without a kept text stops the script, and no file is written", () => {
  withFolder({}, (dir) => {
    const output = path.join(dir, "out.txt");
    const args = [SCRIPT, "--output", output, "--package", "vigil-ffi", "--maven", "org.example:new:1.0"];
    const result = spawnSync("node", args, { encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /org\.example:new:1\.0: no licence text is kept/);
    assert.throws(() => readFileSync(output));
  });
});
