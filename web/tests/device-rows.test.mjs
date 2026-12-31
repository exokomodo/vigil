import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { DEVICE_COLUMNS, deviceRowsHtml } from "../dist/device-rows.js";

const cells = Object.fromEntries(DEVICE_COLUMNS.map((column) => [column, `<b>${column} value</b>`]));
const rows = (changes = {}, place = 0) =>
  deviceRowsHtml({ name: "Desk", label: "Desk", cells, tools: ["<code>dev_1</code>"], topics: ["<div>Not blocked</div>"], ...changes }, place);

test("the columns are those of the table in the page", () => {
  const page = readFileSync(new URL("../dist/index.html", import.meta.url), "utf8");
  const table = page.slice(0, page.indexOf('id="devices-tbody"')).split("<table").at(-1);
  const headers = Array.from(table.matchAll(/<th [^>]*>([^<]+)</g), ([, name]) => name);
  assert.deepEqual(headers, ["Device", ...DEVICE_COLUMNS]);
});

test("the state and the last heartbeat come first, and each value has the name of its column", () => {
  assert.deepEqual(DEVICE_COLUMNS.slice(0, 2), ["Dead-Man State", "Last Heartbeat"]);
  for (const column of DEVICE_COLUMNS) {
    assert.ok(rows().includes(`aria-hidden="true">${column}</span><div><b>${column} value</b></div>`), column);
  }
});

test("the detail belongs to its device, also where two have the same name", () => {
  const html = rows({ label: "Desk (dev_2)" }, 3);
  assert.match(html, /<th role="rowheader" scope="row" id="device-name-3">Desk<\/th>/);
  assert.match(html, /colspan="7" aria-colspan="7" headers="device-name-3"/);
  assert.match(html, /role="group" aria-label="Details of Desk \(dev_2\)"/);
});

test("nothing in the detail is folded away, and an empty topic leaves no gap", () => {
  const html = rows({ topics: ["", "<div>Not blocked</div>", ""] });
  assert.equal(html.match(/class="device-topic"/g).length, 1);
  assert.match(html, /<div>Not blocked<\/div>/);
  assert.doesNotMatch(html, /<details|hidden(?!=")/);
});

test("a name cannot add markup", () => {
  const html = rows({ name: "<img src=x>", label: '"><img src=x>' });
  assert.doesNotMatch(html, /<img/);
});
