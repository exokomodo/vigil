// Unit tests for the address of the page that a tab shows.
// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import test from "node:test";
import assert from "node:assert/strict";

import { pageAddress } from "../dist/page-address.js";

const PAGE = "https://example.test/a?b=1&c=%2F#d";

test("a web page has its own address", () => {
  for (const url of [PAGE, "http://example.test/", "HTTPS://EXAMPLE.TEST/"]) assert.equal(pageAddress(url), url);
});

test("a view of a page has the address of the page", () => {
  const encoded = encodeURIComponent(PAGE);
  for (const url of [
    `view-source:${PAGE}`,
    `View-Source: ${PAGE}`,
    `view-source:view-source:${PAGE}`,
    `about:reader?url=${encoded}`,
    `about:Reader?theme=dark&url=${encoded}`,
    `about:reader?url=%20${encoded}`,
    `view-source:about:reader?url=${encoded}`,
    `chrome-distiller://5b909e55_62f7be93/?title=A&time=1&url=${encoded}`,
    `chrome-distiller://5b909e55_62f7be93?url=${encoded}`,
    `read:${PAGE}`,
  ]) {
    assert.equal(pageAddress(url), PAGE, url);
  }
});

test("other addresses are of no web page", () => {
  for (const url of [
    "",
    "about:blank",
    "about:reader",
    "about:reader?url=",
    "about:reader?theme=dark",
    "view-source:",
    "view-source:about:blank",
    "chrome-distiller://5b909e55/?entry_id=1",
    `chrome-distiller://5b909e55/#?url=${encodeURIComponent(PAGE)}`,
    "read:",
    "file:///tmp/https://example.test/",
    `moz-extension://id/blocked.html?url=${encodeURIComponent(PAGE)}`,
  ]) {
    assert.equal(pageAddress(url), null, url);
  }
});
