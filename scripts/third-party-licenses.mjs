#!/usr/bin/env node
// Writes one file with the name, version, licence and licence texts of everything from others that is compiled into
// Vigil's programs. `make build/licenses` runs it, and so do the release, the Debian package and the Android app.
//
// Which packages are compiled in comes from Cargo and Gradle, and the texts come from the packages. No list is kept
// by hand. A package without a text stops the script. CONTRIBUTING.md says what to do then.
//
//   scripts/third-party-licenses.mjs --output FILE [--target TRIPLE...] [--package NAME...] [--built-with NAME...]
//                                    [--maven GROUP:ARTIFACT:VERSION...]
//
// Without --package it is for the programs of a release archive, and without --target for this computer. --built-with
// names packages that the same cargo command builds, because they can turn on features of shared dependencies.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const KEPT = path.join(ROOT, "third-party", "licenses");

const flat = (text) =>
  text
    .replace(/^[ \t]*(?:\/\/[/!]?|\/\*+|\*+\/?|#+|;+|--|dnl)(?=\s|$)/gm, " ")
    .replace(/[“”]/g, '"')
    .replace(/[–—]/g, "-")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();

// Words that are only in the full text of a licence, not in a sentence that refers to it.
const KNOWN = [
  ["Apache-2.0", (t) => t.includes("terms and conditions for use, reproduction, and distribution") && t.includes("apache license")],
  ["LLVM-exception", (t) => t.includes("llvm exceptions to the apache 2.0 license")],
  ["MIT", (t) => t.includes("permission is hereby granted, free of charge, to any person obtaining") && t.includes("permission notice")],
  ["MIT-0", (t) => t.includes("permission is hereby granted, free of charge, to any person obtaining") && !t.includes("permission notice")],
  ["BSD-3-Clause", (t) => t.includes("redistribution and use in source and binary forms") && t.includes("endorse or promote")],
  ["BSD-2-Clause", (t) => t.includes("redistribution and use in source and binary forms") && !t.includes("endorse or promote")],
  ["ISC", (t) => /permission to use, copy, modify, and(\/or)? distribute this software for any purpose with or without fee is hereby granted, provided/.test(t)],
  ["0BSD", (t) => /permission to use, copy, modify, and(\/or)? distribute this software for any purpose with or without fee is hereby granted\./.test(t)],
  ["Zlib", (t) => t.includes("the origin of this software must not be misrepresented")],
  ["Unicode-3.0", (t) => t.includes("unicode license v3")],
  ["CDLA-Permissive-2.0", (t) => t.includes("community data license agreement - permissive - version 2.0")],
  ["BSL-1.0", (t) => t.includes("boost software license - version 1.0")],
  ["Unlicense", (t) => t.includes("this is free and unencumbered software released into the public domain")],
  ["CC0-1.0", (t) => t.includes("cc0 1.0 universal")],
  ["MPL-2.0", (t) => t.includes("mozilla public license version 2.0")],
];

/** The SPDX IDs of the licences whose full text is in `text`. */
export function identify(text) {
  const words = flat(text);
  return KNOWN.filter(([, matches]) => matches(words)).map(([id]) => id);
}

/** The ways to satisfy an SPDX expression, each a list of licence IDs that all apply. */
export function alternatives(expression) {
  // Cargo's old syntax: a slash means OR.
  const tokens = expression.replaceAll("/", " OR ").match(/[()]|[^\s()]+/g) ?? [];
  let at = 0;
  const unexpected = () => new Error(`cannot read the licence expression "${expression}"`);
  const one = () => {
    const token = tokens[at++];
    if (token === "(") {
      const inner = any();
      if (tokens[at++] !== ")") throw unexpected();
      return inner;
    }
    if (token === undefined || /^(\)|AND|OR|WITH)$/.test(token)) throw unexpected();
    if (tokens[at] !== "WITH") return [[token]];
    at += 2;
    if (tokens[at - 1] === undefined) throw unexpected();
    return [[token, tokens[at - 1]]];
  };
  const all = () => {
    let result = one();
    while (tokens[at] === "AND") {
      at++;
      const right = one();
      result = result.flatMap((a) => right.map((b) => [...new Set([...a, ...b])]));
    }
    return result;
  };
  const any = () => {
    const result = all();
    while (tokens[at] === "OR") {
      at++;
      result.push(...all());
    }
    return result;
  };
  const result = any();
  if (at !== tokens.length) throw unexpected();
  return result;
}

/**
 * Picks the licence that Vigil uses a package under, and the texts to ship. `files` is a list of `{ name, text }`.
 * A text is left out only when it is nothing but an alternative that was not picked.
 */
export function choose(expression, files, allowed) {
  const texts = files.map((file) => ({ ...file, ids: identify(file.text) }));
  const present = new Set(texts.flatMap((file) => file.ids));
  const options = alternatives(expression);
  const permitted = options.filter((ids) => ids.every((id) => allowed === undefined || allowed.has(id)));
  if (permitted.length === 0) throw new Error(`deny.toml does not allow its licence, ${expression}`);
  const complete = permitted.filter((ids) => ids.every((id) => present.has(id)));
  if (complete.length === 0) throw new Error(`it has no text for its licence, ${expression}`);
  const length = (ids) => texts.filter((file) => file.ids.some((id) => ids.includes(id))).reduce((sum, file) => sum + file.text.length, 0);
  const chosen = complete.reduce((best, ids) => (length(ids) < length(best) ? ids : best));
  const refused = new Set(options.flat().filter((id) => !chosen.includes(id)));
  const kept = texts.filter(
    (file) => /notice/i.test(file.name) || file.ids.length === 0 || !file.ids.every((id) => refused.has(id)),
  );
  return { license: chosen.join(" AND ").replace(" AND LLVM-exception", " WITH LLVM-exception"), files: kept };
}

const isLicenceFile = (name) =>
  /(^|[-_.])(un)?licen[sc]es?([-_.]|$)|^(copying|copyright|notice|patents|authors|contributors)([-_.]|$)/i.test(name) &&
  !/\.(rs|c|h|toml|json|ya?ml|py|sh|js|ts|html)$/i.test(name);
const SOURCE = /\.(c|h|cc|cpp|hpp|inc|s|asm|m|mm|rs)$/i;

function filesBelow(dir, inside = "") {
  return readdirSync(path.join(dir, inside), { withFileTypes: true })
    .sort((a, b) => (a.name < b.name ? -1 : 1))
    .flatMap((entry) => {
      const name = path.posix.join(inside, entry.name);
      if (entry.isDirectory()) return filesBelow(dir, name);
      return entry.isFile() ? [name] : [];
    });
}

const NOTICE =
  /copyright\b(?! notice)[^\n]*(\d{4}|\bby\b|authors|developers)|©|disclaims copyright|public domain|SPDX-License/i;

/** The comments in a source file that say who holds the copyright or what the terms are. */
export function sourceNotices(source) {
  const comments = [];
  const pattern = /\/\*[\s\S]*?\*\/|(?:^[ \t]*(?:\/\/|#|;).*(?:\r?\n|$))+/gm;
  for (const [comment] of source.matchAll(pattern)) {
    // A line of stars separates the notice from the description that follows it.
    for (const part of comment.replace(/^\/\*+|\*+\/$/g, "").split(/^[ \t]*\*{10,}.*$/m)) {
      const text = part
        .split("\n")
        // Directives and attributes also start with a number sign.
        .filter((line) => !/^\s*#\s*(!?\[|(include|define|if|ifdef|ifndef|endif|else|elif|undef|pragma|error)\b)/.test(line))
        .map((line) => line.replace(/^\s*(?:\/\/[/!]?|\*+(?=\s|$)|#+(?=\s|$)|;+)/, "").trimEnd())
        .filter((line) => !/^\s*(\d{4}[- ]\w+[- ]\d+)\s*$/.test(line))
        .join("\n");
      if (NOTICE.test(text)) comments.push(trimBlankLines(text));
    }
  }
  return comments;
}

const trimBlankLines = (text) => text.replace(/^(?:[ \t]*\r?\n)+/, "").trimEnd();
const read = (file) => readFileSync(file, "utf8").replace(/^\uFEFF/, "").replaceAll("\r\n", "\n");

/** The texts in the source of a package: its licence files, and the notices in its source files. */
export function textsOf(dir, licenseFile) {
  const names = filesBelow(dir);
  const files = names
    .filter((name) => isLicenceFile(path.posix.basename(name)) || /(^|\/)licen[sc]es\//i.test(name) && !SOURCE.test(name))
    .map((name) => ({ name, text: read(path.join(dir, name)) }));
  if (licenseFile && !files.some((file) => path.resolve(dir, file.name) === path.resolve(dir, licenseFile))) {
    files.push({ name: licenseFile, text: read(path.resolve(dir, licenseFile)) });
  }
  const shipped = files.map((file) => flat(file.text)).join(" ");
  const notices = new Map();
  for (const name of names.filter((name) => SOURCE.test(name) && !/^(tests|benches|examples)\//.test(name))) {
    for (const text of sourceNotices(read(path.join(dir, name)))) {
      const key = flat(text);
      if (!shipped.includes(key) && !notices.has(key)) notices.set(key, { name, text });
    }
  }
  return { files: files.filter((file) => file.text.trim() !== ""), notices: [...notices.values()] };
}

/** The texts that this repository keeps for packages that ship none, by package. */
export function readKept(dir) {
  const kept = new Map();
  if (!existsSync(dir)) return kept;
  for (const name of readdirSync(dir)) {
    const base = path.join(dir, name);
    const fields = read(path.join(base, "package.txt")).trim().split("\n").map((line) => line.match(/^(Package|License|Source): (.+)$/));
    if (fields.includes(null)) throw new Error(`${name}/package.txt has a line that is not Package, License or Source`);
    const values = (key) => fields.filter((field) => field[1] === key).map((field) => field[2]);
    const sources = new Map(values("Source").map((source) => source.split(" ")));
    const files = readdirSync(base).filter((file) => file !== "package.txt");
    for (const file of new Set([...files, ...sources.keys()])) {
      if (!files.includes(file) || !/^https:\/\//.test(sources.get(file) ?? "")) {
        throw new Error(`${name}/package.txt and the files beside it do not agree on ${file}`);
      }
    }
    if (values("License").length !== 1 || values("Package").length === 0) {
      throw new Error(`${name}/package.txt needs a Package line and one License line`);
    }
    const texts = files.map((file) => ({ name: file, source: sources.get(file), text: read(path.join(base, file)) }));
    for (const id of values("Package")) kept.set(id, { license: values("License")[0], files: texts });
  }
  return kept;
}

/** Reads `cargo tree --prefix depth`. Returns the packages that the code of `roots` contains, without themselves. */
export function compiledIn(tree, roots) {
  const children = new Map();
  const macros = new Set();
  const parents = [];
  for (const line of tree.split("\n").filter(Boolean)) {
    const match = line.match(/^(\d+)(\S+) v(\S+)(.*)$/);
    if (match === null) throw new Error(`cannot read this line of cargo tree: ${line}`);
    const depth = Number(match[1]);
    const id = `${match[2]} ${match[3]}`;
    if (match[4].includes("(proc-macro)")) macros.add(id);
    if (!children.has(id)) children.set(id, new Set());
    if (depth > 0) children.get(parents[depth - 1]).add(id);
    parents[depth] = id;
  }
  const users = new Map();
  for (const root of roots) {
    const start = [...children.keys()].find((id) => id.startsWith(`${root} `));
    if (start === undefined) throw new Error(`cargo tree does not list ${root}`);
    const seen = new Set([start]);
    // Sets take in what is added while they are read. The code of a macro runs in the compiler, but what it writes
    // is compiled in. What the macro itself depends on is not.
    for (const id of seen) if (!macros.has(id)) for (const child of children.get(id)) seen.add(child);
    for (const id of seen) users.set(id, [...(users.get(id) ?? []), root]);
  }
  return users;
}

const unescape = (html) =>
  html
    .replace(/&#(\d+);/g, (_, code) => String.fromCodePoint(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCodePoint(parseInt(code, 16)))
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&amp;", "&");
// What is outside the tags. It has no "<" before the escapes are read.
const outsideTags = (html) => [...html.matchAll(/(?:^|>)([^<]*)/g)].map(([, text]) => text).join("");
const plain = (html) => unescape(outsideTags(html)).replace(/[ \t]+/g, " ").replace(/\s*\n\s*/g, "\n").trim();

/**
 * Reads the notices that Rust ships for its standard library. `linked` has the names of the crates that are in the
 * library for the targets, as they are in file names.
 */
export function standardLibrary(html, linked) {
  const [, own, crates] = html.match(/<h2 id="longer-version">([\s\S]*?)<h2 id="out-of-tree-dependencies">([\s\S]*)$/) ?? [];
  if (own === undefined) throw new Error("the notices of the Rust standard library have a form that is not known");
  const packages = crates
    .split(/<h3>/)
    .slice(1)
    .map((section) => {
      const [, name, version] = section.match(/^\S+ (\S+?)-(\d\S*)<\/h3>/) ?? [];
      if (name === undefined) throw new Error("the notices of the Rust standard library have a form that is not known");
      const files = [...section.matchAll(/<summary><code>([\s\S]*?)<\/code><\/summary>\s*<pre>\n?([\s\S]*?)<\/pre>/g)];
      return {
        name,
        version,
        license: plain(section.match(/<b>License:<\/b>([\s\S]*?)<\/p>/)?.[1] ?? ""),
        files: files.map(([, file, text]) => ({ name: unescape(file), text: unescape(text) })),
      };
    })
    .filter(({ name }) => linked.has(name.replaceAll("-", "_")));
  // Later sections of `own` name every licence of the library's own files.
  const licenses = [...own.matchAll(/<b>License:<\/b>([\s\S]*?)<\/p>/g)].map((match) => plain(match[1]));
  return { text: plain(own).replace(/\nFile\/Directory:/g, "\n\nFile/Directory:"), licenses, packages };
}

const heading = (title, line = "=") => `${line.repeat(100)}\n${title}\n${line.repeat(100)}\n`;

/** Puts the sections into one text. A text that was printed before is referred to by its number. */
export function render({ title, intro, sections }) {
  const numbers = new Map();
  const body = sections.map(({ name, facts, files }) => {
    const parts = files.map(({ name: file, source, text }) => {
      const label = source === undefined ? file : `${file}, from ${source}`;
      const key = trimBlankLines(text);
      if (numbers.has(key)) return `--- ${label}: the same as text ${numbers.get(key)}\n`;
      numbers.set(key, numbers.size + 1);
      return `--- ${label} (text ${numbers.size})\n\n${key}\n`;
    });
    return [heading(name), ...facts, "", ...parts].join("\n");
  });
  const list = sections.map(({ name, facts }) => `  ${name}: ${facts[0].replace(/^Licence: /, "")}`);
  return `${[heading(title), intro, "", ...list, "", ...body].join("\n")}\n`;
}

const run = (command, ...args) => execFileSync(command, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 28 }).trimEnd();

function rustSections(targets, allowed) {
  const documents = path.join(run("rustc", "--print", "sysroot"), "share", "doc", "rust");
  const linked = new Set();
  for (const target of targets) {
    const dir = run("rustc", "--print", "target-libdir", "--target", target);
    const libraries = existsSync(dir) ? readdirSync(dir).filter((name) => name.endsWith(".rlib")) : [];
    if (libraries.length === 0) throw new Error(`the Rust standard library for ${target} is not installed`);
    for (const library of libraries) linked.add(library.replace(/^lib(.*)-[0-9a-f]+\.rlib$/, "$1"));
  }
  const notices = path.join(documents, "COPYRIGHT-library.html");
  if (!existsSync(notices)) throw new Error(`the Rust toolchain has no ${notices}`);
  const library = standardLibrary(read(notices), linked);
  const own = [...new Set(library.licenses.flatMap((license) => alternatives(license).flat()))].sort();
  const version = run("rustc", "--version").split(" ")[1];
  return [
    {
      name: `Rust standard library ${version}`,
      facts: [`Licence: ${library.licenses[0]}, with parts under other licences as listed`, "", library.text],
      files: own.map((id) => ({ name: `${id}.txt`, text: read(path.join(documents, "licenses", `${id}.txt`)) })),
    },
    ...library.packages.map(({ name, version: crate, license, files }) => {
      const chosen = failWith(`${name} ${crate}, in the Rust standard library`, () => choose(license, files, allowed));
      return {
        name: `${name} ${crate} (in the Rust standard library)`,
        facts: licenceFacts(chosen.license, license),
        files: chosen.files,
      };
    }),
  ];
}

const licenceFacts = (chosen, offered) => [
  `Licence: ${chosen}`,
  ...(chosen === offered ? [] : [`Offered under: ${offered}`]),
];

function failWith(name, action) {
  try {
    return action();
  } catch (error) {
    throw new Error(`${name}: ${error.message}`);
  }
}

function main() {
  const many = { type: "string", multiple: true, default: [] };
  const { values } = parseArgs({
    options: { output: { type: "string" }, package: many, "built-with": many, target: many, maven: many },
  });
  if (!values.output) throw new Error("--output is needed");
  const roots = values.package.length > 0 ? values.package : ["vigil-server", "vigil-daemon", "vigil-cli"];
  const targets = values.target.length > 0 ? values.target : [run("rustc", "-vV").match(/^host: (.*)$/m)[1]];

  const list = readFileSync(path.join(ROOT, "deny.toml"), "utf8").match(/^\[licenses\][\s\S]*?^allow = \[([\s\S]*?)^\]/m);
  if (list === null) throw new Error("deny.toml has no list of licences");
  const allowed = new Set([...list[1].matchAll(/^\s*"([^"]+)"/gm)].map((match) => match[1]));

  const kept = readKept(KEPT);
  const metadata = JSON.parse(run("cargo", "metadata", "--locked", "--format-version", "1"));
  const packages = new Map(metadata.packages.map((item) => [`${item.name} ${item.version}`, item]));
  const users = new Map();
  for (const target of targets) {
    const built = [...new Set([...roots, ...values["built-with"]])].flatMap((name) => ["-p", name]);
    const tree = run("cargo", "tree", "--locked", "-e", "normal", "--prefix", "depth", "--target", target, ...built);
    for (const [id, by] of compiledIn(tree, roots)) {
      users.set(id, [...new Set([...(users.get(id) ?? []), ...by])]);
    }
  }

  const problems = [];
  const attempt = (action) => {
    try {
      return [action()];
    } catch (error) {
      problems.push(error.message);
      return [];
    }
  };
  const fromKept = (key, name, facts) => {
    const { license, files } = kept.get(key);
    const chosen = choose(license, files);
    return { name, facts: [...licenceFacts(chosen.license, license), ...facts], files };
  };

  const crates = [...users].sort(([a], [b]) => (a < b ? -1 : 1)).flatMap(([id, by]) => {
    const item = packages.get(id);
    if (item === undefined) throw new Error(`cargo metadata does not list ${id}`);
    // The packages of this workspace are Vigil itself.
    if (metadata.workspace_members.includes(item.id)) return [];
    return attempt(() => failWith(id, () => {
      const facts = [...(item.repository ? [`Source: ${item.repository}`] : []), `In: ${by.join(", ")}`];
      const { files, notices } = textsOf(path.dirname(item.manifest_path), item.license_file);
      const extra = notices.map(({ name, text }) => ({ name: `notice in ${name}`, text }));
      if (kept.has(`crate ${id}`)) {
        const section = fromKept(`crate ${id}`, id, facts);
        return { ...section, files: [...section.files, ...files, ...extra] };
      }
      if (!item.license) throw new Error("it does not name its licence");
      const chosen = choose(item.license, files, allowed);
      return { name: id, facts: [...licenceFacts(chosen.license, item.license), ...facts], files: [...chosen.files, ...extra] };
    }));
  });
  const maven = [...new Set(values.maven)].sort().flatMap((coordinates) => attempt(() => failWith(coordinates, () => {
    const [, name, version] = coordinates.match(/^([^:]+:[^:]+):([^:]+)$/) ?? [];
    if (!kept.has(`maven ${name} ${version}`)) throw new Error("no licence text is kept for this version");
    return fromKept(`maven ${name} ${version}`, `${name} ${version}`, []);
  })));
  const rust = attempt(() => rustSections(targets, allowed)).flat();
  if (problems.length > 0) {
    throw new Error(`${problems.join("\n")}\nCONTRIBUTING.md, "Licences of dependencies", says what to do.`);
  }

  const text = render({
    title: "Licences of the third-party software in Vigil",
    intro: [
      "Vigil itself is under MIT-0. It contains the packages below, which keep their own licences.",
      `This file is for ${roots.join(", ")} on ${targets.join(", ")}.`,
      "scripts/third-party-licenses.mjs made it from the packages that were compiled in.",
    ].join("\n"),
    sections: [...crates, ...maven, ...rust],
  });
  mkdirSync(path.dirname(path.resolve(values.output)), { recursive: true });
  writeFileSync(values.output, text);
  console.log(`${values.output}: ${crates.length + maven.length} packages and the Rust standard library`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
  }
}
