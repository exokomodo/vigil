import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import {
  addSteps,
  checkSites,
  excludedSection,
  reportSection,
  setupExcludedSites,
  setupSiteForm,
} from "../dist/excluded-sites.js";

const label = (id) => ({ dev_laptop: "Laptop", dev_phone: "Phone" })[id] ?? id;
const ENTRY = { device_ids: ["dev_laptop"], not_in_use_device_ids: [], version: 3, reports_findings: true, sites: ["example.com"] };

/** As much of an element as the list and the form here use. */
class StandInElement {
  textContent = "";
  value = "";
  children = [];
  listeners = {};
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }
  setAttribute() {}
  reset() {}
  shown() {
    return [this.textContent, ...this.children.map((child) => child.shown())].join("\n");
  }
}

function standInDocument(t) {
  const elements = new Map();
  const byId = (id) => {
    if (!elements.has(id)) elements.set(id, new StandInElement());
    return elements.get(id);
  };
  globalThis.document = { getElementById: byId, createElement: () => new StandInElement() };
  t.after(() => delete globalThis.document);
  return byId;
}

/** Answers like the server for a few names, and keeps what it was asked. */
function server() {
  const asked = [];
  const request = async (path, init) => {
    const { sites } = JSON.parse(init.body);
    asked.push([path, init.method, sites]);
    return sites.map((site) =>
      site === "github.io" ? { problem: "shared_domain" } : site === "new.test" ? { problem: "later" } : { site: site.replace(/^www\./, "") }
    );
  };
  return { asked, request };
}

test("only the names of sites are sent, and each refused entry says why", async () => {
  const { asked, request } = server();
  const typed = "https://www.example.com/private?q=1\n\n github.io, example.com\n*.example.org\nnot a site\nnew.test";
  const { sites, refused } = await checkSites(typed, { request });
  assert.deepEqual(asked, [
    ["/api/v1/mod/excluded-sites/check", "POST", ["www.example.com", "github.io", "example.com", "new.test"]],
  ]);
  assert.deepEqual(sites, ["example.com"]);
  assert.deepEqual(refused.map(({ typed }) => typed), ["github.io", "*.example.org", "not a site", "new.test"]);
  assert.match(refused[0].why, /strangers/);
  assert.match(refused[1].why, /without a star/);
  assert.match(refused[3].why, /does not know/);
  await assert.rejects(checkSites("example.com", { request: async () => [] }));
});

test("nothing is sent if nothing typed is a site", async () => {
  const { asked, request } = server();
  assert.equal((await checkSites("nothing", { request })).refused.length, 1);
  assert.deepEqual(asked, []);
});

test("unknown sites are not shown as none", () => {
  const text = (change) => excludedSection({ ...ENTRY, ...change }, label);
  assert.match(text({}).heading, /^Laptop: Added in version 3/);
  assert.deepEqual(text({}).sites, ["example.com"]);
  assert.match(text({ sites: null }).heading, /unknown/);
  assert.match(text({ sites: [] }).heading, /No ally added a site/);
  assert.match(text({ version: null, sites: [] }).heading, /no rules yet/);
  assert.match(text({ not_in_use_device_ids: ["dev_laptop"] }).notes[0], /may be another one: Laptop/);
});

test("the person learns whether reports are on and all that is in one, and unknown is not off", () => {
  const section = (change) => reportSection({ ...ENTRY, ...change }, label);
  const text = (change) => [section(change).heading, ...section(change).notes].join(" ");
  assert.match(text({}), /^Laptop: On in version 3 of the rules\..*never has the words, the address or name of the website/);
  assert.match(text({}), /which of these it was, when, on which device, and whether it was blocked/);
  assert.match(text({}), /During a pause these can open, and are still reported/);
  assert.match(text({ reports_findings: false }), /^Laptop: Off in version 3/);
  for (const reports_findings of [null, undefined]) assert.match(text({ reports_findings }), /^Laptop: Unknown/);
  assert.match(text({ version: null, reports_findings: false }), /no rules yet/);
  assert.match(text({ not_in_use_device_ids: ["dev_laptop"] }), /may be different there: Laptop/);
});

test("the steps have the sites as the files of rules write them", () => {
  const codes = addSteps(["a.example", "b.example"]).map(({ code }) => code);
  assert.deepEqual(codes.slice(0, 3), [
    '"a.example", "b.example"',
    'excluded_sites = ["a.example", "b.example"]',
    '"excluded_sites": ["a.example", "b.example"],',
  ]);
});

test("the list says so when it could not be loaded, and an older answer is dropped", async (t) => {
  const byId = standInDocument(t);
  t.mock.method(console, "error", () => {});
  const answers = [];
  const list = setupExcludedSites("user", {
    request: () => new Promise((resolve, reject) => answers.push({ resolve, reject })),
  });
  const shown = () => byId("user-excluded-sites").shown();
  const first = list.show("usr_1", label);
  const second = list.show("usr_2", label);
  answers[1].resolve([{ ...ENTRY, sites: ["second.example"] }]);
  await second;
  answers[0].resolve([ENTRY]);
  await first;
  assert.match(shown(), /second\.example/);
  assert.match(byId("user-finding-reports").shown(), /On in version 3/);
  assert.doesNotMatch(shown(), /example\.com/);
  const third = list.show("usr_2", label);
  answers[2].reject(new Error("broken"));
  await third;
  const both = () => [shown(), byId("user-finding-reports").shown()];
  for (const text of both()) assert.match(text, /unknown/);
  list.showUnavailable();
  for (const text of both()) assert.match(text, /unknown/);
});

test("the form shows what a site loosens and forgets the answer when the sites change", async (t) => {
  const byId = standInDocument(t);
  const statuses = [];
  const { asked, request } = server();
  const form = setupSiteForm({ request, setStatus: (...status) => statuses.push(status) });
  const typed = byId("sites-typed");
  const shown = () => byId("sites-result").shown();
  await form.submit();
  assert.equal(statuses.at(-1)[1], true);
  typed.value = "a.example\n".repeat(501);
  await form.submit();
  assert.match(statuses.at(-1)[0], /at most 500/);
  assert.deepEqual(asked, []);

  typed.value = "example.com\ngithub.io";
  await form.submit();
  assert.match(shown(), /Refused[^]*github\.io: Anybody[^]*Can be added[^]*example\.com[^]*loosens the rules/);
  typed.listeners.input();
  assert.doesNotMatch(shown(), /example\.com/);
  typed.value = "github.io";
  await form.submit();
  assert.doesNotMatch(shown(), /Can be added/);
});

test("both views say what the list does today, and that nothing reads pages yet", () => {
  const page = fs.readFileSync(new URL("../dist/index.html", import.meta.url), "utf8");
  const cards = page.split("<h3>Sites That Are Left Out</h3>").slice(1);
  assert.equal(cards.length, 2);
  for (const card of cards) {
    assert.match(card.slice(0, 600), /No Vigil client reads the text.*Nothing is reported from.*on a search engine.*before it is sent.*connected to Vigil on Linux/);
  }
});
