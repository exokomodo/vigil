// Zero-dependency Node.js unit tests for the colors that are copies of those of the console (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const read = (path) => fs.readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");

/** What the first two `:root` blocks of `css` declare: the light look, and what the dark one changes. */
function looksIn(css) {
  const [light, dark] = [...css.matchAll(/:root \{([^}]*)\}/g)].map(
    ([, block]) => new Map([...block.matchAll(/(--[\w-]+): ([^;]+);/g)].map(([, name, value]) => [name, value])),
  );
  return { light, dark };
}

/** The hex value behind the role `name`, in light or in dark. */
function valueOf(name, { light, dark }, isDark) {
  const value = (isDark && dark.get(name)) || light.get(name);
  const [, next] = /^var\((.+)\)$/.exec(value) ?? [];
  return next ? valueOf(next, { light, dark }, isDark) : value;
}

/** The contrast of two hex colors, as WCAG 2 defines it. */
function contrast(...colors) {
  const [low, high] = colors
    .map((color) => {
      const [r, g, b] = color
        .match(/[\da-f]{2}/gi)
        .map((part) => parseInt(part, 16) / 255)
        .map((part) => (part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    })
    .sort((a, b) => a - b);
  return (high + 0.05) / (low + 0.05);
}

const ofConsole = looksIn(read("web/dist/styles.css"));
const page = looksIn(read("browser-ext/blocked.html"));

test("the block page has the values of the console, in light and in dark", () => {
  assert.ok(page.light.size > 20 && page.dark.size > 5, "both looks were found");
  for (const look of ["light", "dark"]) {
    for (const [name, value] of page[look]) assert.equal(value, ofConsole[look].get(name), `${name}, ${look}`);
  }
  for (const name of page.light.keys()) assert.equal(page.dark.has(name), ofConsole.dark.has(name), `${name} in dark`);
});

test("the block page writes no color outside those values", () => {
  const [, rules] = /<\/?style>[^]*?prefers-color-scheme[^}]*\}\s*\}([^]*?)<\/style>/.exec(read("browser-ext/blocked.html"));
  assert.doesNotMatch(rules, /#[\da-f]{3,8}\b(?=[^{}]*;)|rgb|hsl/i);
});

test("the notice about hidden pictures has the values of the console, in light and in dark", () => {
  const found = [...read("browser-ext/src/content.ts").matchAll(/"(--color-[\w-]+)": "light-dark\((#\w+), (#\w+)\)"/g)];
  assert.equal(found.length, 4);
  for (const [, name, light, dark] of found) {
    assert.equal(light, valueOf(name, ofConsole, false), `${name}, light`);
    assert.equal(dark, valueOf(name, ofConsole, true), `${name}, dark`);
  }
});

test("text on the block page has enough contrast, in light and in dark", () => {
  for (const isDark of [false, true]) {
    for (const [text, background] of [
      ["--color-text", "--color-bg"],
      ["--color-text", "--color-bg-raised"],
      ["--color-text-secondary", "--color-bg-raised"],
      ["--color-action-text", "--color-action-solid"],
      ["--color-status-warn-text", "--color-status-warn-bg"],
    ]) {
      const found = contrast(valueOf(text, page, isDark), valueOf(background, page, isDark));
      assert.ok(found >= 4.5, `${text} on ${background}: ${found.toFixed(1)}`);
    }
  }
});
