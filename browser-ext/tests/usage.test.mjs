// Unit tests for the extension's active-tab time collector (`node --test`).
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import * as distUsage from "../dist/usage.js";
import * as tsUsage from "../src/usage.ts";
import * as distCategories from "../dist/site-categories.js";
import * as tsCategories from "../src/site-categories.ts";

/** `help_sites` in data/list-sources.toml. */
const listSources = fs.readFileSync(new URL("../../data/list-sources.toml", import.meta.url), "utf8");
const helpSites = [.../^help_sites = \[\n([^\]]*)^\]/m.exec(listSources)[1].matchAll(/^ +"([^"]+)"/gm)].map(([, site]) => site);

/** The website and the category of every entry in data/site-categories.toml. */
const siteCategories = fs.readFileSync(new URL("../../data/site-categories.toml", import.meta.url), "utf8");
const categorized = [...siteCategories.matchAll(/^([a-z]+) = \[\n([^\]]*)^\]/gm)].flatMap(([, category, sites]) =>
  [...sites.matchAll(/^ +"([^"]+)"/gm)].map(([, site]) => [site, category]),
);

for (const [label, { SITES, categoryOfSite }] of [
  ["dist/site-categories.js", distCategories],
  ["src/site-categories.ts", tsCategories],
]) {
  test(`[${label}] has the websites of data/site-categories.toml`, () => {
    assert.ok(categorized.length > 50);
    const copied = Object.entries(SITES).flatMap(([category, sites]) => sites.map((site) => [site, category]));
    assert.deepEqual(copied, categorized);
    for (const [site, category] of categorized) {
      assert.equal(categoryOfSite(site), category);
      // The category of a website that is kept without its name would say something about it.
      assert.equal(tsUsage.subjectOf(`https://www.${site}/`)["url.registered_domain"], site);
    }
    assert.equal(categoryOfSite("example.com"), "browsers");
    assert.equal(categoryOfSite(undefined), "browsers");
  });
}

const MIN = 60_000;
const HOUR = 60 * MIN;
/** 2026-12-20 08:00 UTC. */
const T0 = 1_797_753_600_000;
const utc = () => 0;

for (const [label, mod] of [
  ["dist/usage.js", distUsage],
  ["src/usage.ts", tsUsage],
]) {
  const site = (domain) => ({
    "vigil.app.id": mod.BROWSER_APP_ID,
    "vigil.app.category": "browsers",
    "url.registered_domain": domain,
  });
  const run = (steps, offset = utc) =>
    steps.reduce((state, [subject, at]) => mod.switchTo(state, subject, at, offset), mod.emptyUsageState());

  test(`[${label}] reduces a host to its registrable domain as vigil-core does`, () => {
    const cases = {
      "www.example.com": "example.com",
      "a.b.Example.COM.": "example.com",
      "sam.github.io": "github.io",
      "xn--bcher-kva.xn--p1ai": "xn--bcher-kva.xn--p1ai",
      "1password.com": "1password.com",
      "news.bbc.co.uk": null,
      "example.com.au": null,
      "localhost": null,
      "printer.local": null,
      "nas.home": null,
      "127.0.0.1": null,
      "[::1]": null,
      "com": null,
      "": null,
      "-bad.com": null,
      "under_score.com": null,
      "example.c": null,
      "example.c0m": null,
      [`${"a".repeat(64)}.com`]: null,
    };
    for (const [host, expected] of Object.entries(cases)) {
      assert.equal(mod.registrableDomain(host), expected, host);
    }
  });

  test(`[${label}] names the site of a page and nothing more`, () => {
    assert.deepEqual(mod.subjectOf("https://user:pw@www.example.com:8443/secret/path?q=term#frag"), site("example.com"));
    for (const url of ["chrome://newtab/", "about:blank", "file:///home/me/notes.txt", "http://192.168.1.4/", "not a url", ""]) {
      assert.deepEqual(mod.subjectOf(url), { "vigil.app.id": mod.BROWSER_APP_ID, "vigil.app.category": "browsers" }, url);
    }
  });

  test(`[${label}] reports banking, health and password managers by category only`, () => {
    const cases = {
      "https://www.chase.com/accounts": "finance",
      "https://paypal.com/": "finance",
      "https://www.mayoclinic.org/diseases": "health",
      "https://vault.bitwarden.com/#/vault": "productivity",
      "https://my.1password.com/": "productivity",
    };
    for (const [url, category] of Object.entries(cases)) {
      assert.deepEqual(mod.subjectOf(url), { "vigil.app.id": mod.BROWSER_APP_ID, "vigil.app.category": category }, url);
    }
    const state = run([[mod.subjectOf("https://www.chase.com/"), T0], [null, T0 + 5 * MIN]]);
    assert.doesNotMatch(JSON.stringify(state), /chase/);
  });

  test(`[${label}] adds up time per domain within an hour`, () => {
    const state = run([
      [site("example.com"), T0],
      [site("docs.rs"), T0 + 2 * MIN],
      [site("example.com"), T0 + 3 * MIN],
      [site("example.com"), T0 + 4 * MIN], // a checkpoint changes nothing
      [null, T0 + 5 * MIN + 999],
    ]);
    assert.deepEqual(mod.usageReport(state), {
      records: [
        { start_unix_ts: T0 / 1000, utc_offset_min: 0, foreground_seconds: 240, attributes: site("example.com") },
        { start_unix_ts: T0 / 1000, utc_offset_min: 0, foreground_seconds: 60, attributes: site("docs.rs") },
      ],
      events: [],
    });
    assert.equal(state.active, null);
  });

  test(`[${label}] keeps fractions of a second across checkpoints`, () => {
    const steps = [];
    for (let i = 0; i <= 10; i += 1) steps.push([site("example.com"), T0 + i * 1_500]);
    steps.push([null, T0 + 10 * 1_500]);
    assert.equal(mod.usageReport(run(steps)).records[0].foreground_seconds, 15);
  });

  test(`[${label}] splits time at full hours of local time`, () => {
    const halfHourAhead = () => 330; // UTC+5:30, so local hours start at hh:30 UTC
    const start = T0 + 20 * MIN;
    const state = run(
      [
        [site("example.com"), start],
        [site("example.com"), start + 2 * MIN],
        [site("example.com"), start + 4 * MIN],
        [site("example.com"), start + 6 * MIN],
        [site("example.com"), start + 8 * MIN],
        [site("example.com"), start + 10 * MIN],
        [site("example.com"), start + 12 * MIN],
        [site("example.com"), start + 14 * MIN],
        [null, start + 15 * MIN],
      ],
      halfHourAhead,
    );
    assert.deepEqual(
      mod.usageReport(state).records.map((r) => [r.start_unix_ts, r.utc_offset_min, r.foreground_seconds]),
      [
        [(T0 - 30 * MIN) / 1000, 330, 600],
        [(T0 + 30 * MIN) / 1000, 330, 300],
      ],
    );
    for (const { start_unix_ts: ts, utc_offset_min: off } of mod.usageReport(state).records) {
      assert.equal((ts + off * 60) % 3600, 0);
    }
  });

  test(`[${label}] pauses while idle, unfocused or without a tab`, () => {
    const state = run([
      [site("example.com"), T0],
      [null, T0 + MIN], // idle
      [null, T0 + 2 * MIN], // still idle
      [site("example.com"), T0 + 30 * MIN], // active again
      [null, T0 + 31 * MIN], // window lost focus
    ]);
    assert.equal(mod.usageReport(state).records[0].foreground_seconds, 120);
  });

  test(`[${label}] credits nothing for a stretch nobody watched`, () => {
    // The browser was closed or the computer asleep: no checkpoint arrived.
    const state = run([[site("example.com"), T0], [site("example.com"), T0 + mod.MAX_UNWATCHED_MS + 1], [null, T0 + mod.MAX_UNWATCHED_MS + MIN + 1]]);
    assert.equal(mod.usageReport(state).records[0].foreground_seconds, 60);
    const backwards = run([[site("example.com"), T0], [null, T0 - MIN]]);
    assert.deepEqual(mod.usageReport(backwards).records, []);
  });

  test(`[${label}] forgets buckets older than the server accepts`, () => {
    const old = run([[site("old.example"), T0 - 40 * 24 * HOUR], [null, T0 - 40 * 24 * HOUR + MIN]]);
    const state = mod.switchTo(mod.switchTo(old, site("example.com"), T0, utc), null, T0 + MIN, utc);
    assert.deepEqual(
      mod.usageReport(state).records.map((r) => r.attributes["url.registered_domain"]),
      ["example.com"],
    );
  });

  test(`[${label}] never names a place to get help`, () => {
    assert.ok(helpSites.length >= 25);
    assert.deepEqual([...mod.HELP_SITES].sort(), [...helpSites].sort());
    for (const site of helpSites) {
      for (const url of [`https://${site}/meetings`, `https://www.${site}/`]) {
        const attributes = mod.subjectOf(url);
        assert.ok(!("url.registered_domain" in attributes), url);
        // Of a name such as example.org.uk the extension keeps nothing, whatever the site is.
        const category = mod.registrableDomain(site) ? "health" : "browsers";
        assert.equal(attributes["vigil.app.category"], category, url);
      }
    }
  });

  test(`[${label}] takes such a name out of what an earlier version stored`, () => {
    const named = (domain) => ({ ...mod.subjectOf("https://example.com/"), "url.registered_domain": domain });
    const record = (attributes) => ({ start_ms: T0, utc_offset_min: 0, foreground_ms: 2 * MIN, attributes });
    const health = mod.subjectOf("https://www.webmd.com/");
    const state = mod.readUsageState({
      active: { attributes: named("samaritans.org"), since: T0 },
      records: [record(named("aa.org")), record(named("example.com")), record(health), record(named("rainn.org"))],
    });
    assert.deepEqual(state, {
      active: { attributes: health, since: T0 },
      records: [{ ...record(health), foreground_ms: 6 * MIN }, record(named("example.com"))],
    });
  });

  test(`[${label}] reads back only a state it wrote`, () => {
    const state = run([[site("example.com"), T0]]);
    assert.deepEqual(mod.readUsageState(JSON.parse(JSON.stringify(state))), state);
    for (const stored of [undefined, null, 3, "x", {}, { records: "x", active: null }, { records: [], active: 3 }]) {
      assert.deepEqual(mod.readUsageState(stored), mod.emptyUsageState());
    }
  });
}
