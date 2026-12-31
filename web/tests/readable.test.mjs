import test from "node:test";
import assert from "node:assert/strict";

import * as dist from "../dist/readable.js";
import * as source from "../src/readable.ts";

const TS = Date.UTC(2026, 11, 23, 18, 2, 38) / 1000;
const LONDON = { locale: "en-GB", timeZone: "Europe/London" };
const AUCKLAND = { locale: "en-GB", timeZone: "Pacific/Auckland" };

for (const [name, readable] of Object.entries({ dist, source })) {
  const {
    askedHtml,
    browserCoverageHtml,
    canModeratorAct,
    checkInTimeHtml,
    categoryCoverageHtml,
    codeHtml,
    eventFields,
    eventFieldsHtml,
    eventKindHtml,
    formatDuration,
    appBlocksHtml,
    lateReleaseHtml,
    limitEnforcementHtml,
    unnamedConnectionsHtml,
    unlistedSitesHtml,
    hiddenPicturesHtml,
    deviceLabels,
    deviceStateHtml,
    localDay,
    localTime,
    moodBadgeHtml,
    namedHtml,
    roleBadgeHtml,
    roleLabel,
    scopeHtml,
    scopeWordsHtml,
    supportCodesHtml,
    severityBadgeHtml,
    stateBadgeHtml,
    tierBadgeHtml,
    timeHtml,
  } = readable;
  const pairs = (value) =>
    eventFields(typeof value === "string" ? value : JSON.stringify(value)).map((field) => [
      field.label,
      field.value,
    ]);

  test(`${name}: a time is shown in the reader's time zone`, () => {
    assert.equal(localTime(TS, LONDON), "23 Dec 2026, 18:02:38");
    assert.equal(localTime(TS, AUCKLAND), "24 Dec 2026, 07:02:38");
    assert.equal(localDay(TS, LONDON), "23 Dec 2026");
    assert.equal(localDay(TS, AUCKLAND), "24 Dec 2026");
    assert.equal(localTime(null, LONDON), "never");
  });

  test(`${name}: a release that was reported late shows both times`, () => {
    const late = {
      kind: "CLEAN_UNENROLL",
      event_ts: TS,
      received_at: TS + 86_400,
      metadata_json: '{"release_id":"rel_1","reported_late":true,"handed_over_at":1}',
    };
    const html = lateReleaseHtml(late, LONDON);
    assert.match(html, /The device says that it accepted the release on <time[^>]*>23 Dec 2026, 18:02:38<.*heard of it on <time[^>]*>24 Dec 2026/);
    for (const other of [
      { kind: "UNINSTALL_ATTEMPT" },
      { metadata_json: '{"release_id":"rel_1"}' },
      { metadata_json: '{"reported_late":"true"}' },
      { metadata_json: "null" },
      { metadata_json: "no JSON" },
    ]) {
      assert.equal(lateReleaseHtml({ ...late, ...other }), "");
    }
  });

  test(`${name}: a check-in says when a button was pressed and whether that arrived late`, () => {
    const time = (ts) => timeHtml(ts, LONDON);
    assert.equal(checkInTimeHtml(TS, undefined, LONDON), time(TS));
    assert.equal(checkInTimeHtml(TS, TS - 299, LONDON), `Asked on a device ${time(TS - 299)}`);
    assert.equal(
      checkInTimeHtml(TS, TS - 300, LONDON),
      `Asked on a device ${time(TS - 300)}, arrived later, ${time(TS)}`
    );
  });

  test(`${name}: the full timestamp stays available`, () => {
    assert.equal(
      timeHtml(TS, AUCKLAND),
      '<time datetime="2026-12-23T18:02:38Z" title="2026-12-23T18:02:38Z (UTC)">24 Dec 2026, 07:02:38</time>'
    );
    assert.equal(timeHtml(null), "never");
  });

  test(`${name}: a time that is no date is shown as received`, () => {
    for (const ts of [-1, 1.5, 1e300, Number.MAX_SAFE_INTEGER]) {
      assert.equal(localTime(ts), String(ts));
      assert.equal(timeHtml(ts), String(ts));
      assert.deepEqual(pairs({ reported_ts: ts })[0], ["Reported time", String(ts)]);
    }
  });

  test(`${name}: a duration has at most two units`, () => {
    assert.equal(formatDuration(0), "0s");
    assert.equal(formatDuration(59), "59s");
    assert.equal(formatDuration(3600), "1h");
    assert.equal(formatDuration(90_061), "1d 1h");
  });

  test(`${name}: a name comes before the ID, and an ID without a name is still shown`, () => {
    assert.equal(namedHtml("Laptop", "dev_1"), "<strong>Laptop</strong> <code>dev_1</code>");
    assert.equal(namedHtml(undefined, "dev_1"), "<code>dev_1</code>");
    assert.equal(
      namedHtml("<b>", '"><i>'),
      "<strong>&lt;b&gt;</strong> <code>&quot;&gt;&lt;i&gt;</code>"
    );
  });

  test(`${name}: devices are named without their full codes, and can be told apart`, () => {
    const label = deviceLabels([
      { id: "dev_64aaf40e138d", name: "Laptop" },
      { id: "dev_1111222233334444", name: "Phone" },
      { id: "dev_5555666677778888", name: " Phone " },
      { id: "dev_9999000011112222", name: "  " },
    ]);
    assert.equal(label("dev_64aaf40e138d"), "Laptop");
    assert.equal(label("dev_1111222233334444"), "Phone (11112222)");
    assert.equal(label("dev_5555666677778888"), "Phone (55556666)");
    assert.equal(label("dev_9999000011112222"), "Device 99990000");
    assert.equal(label("dev_abcdef0123456789"), "Device abcdef01");
  });

  test(`${name}: a scope is shown in words, and its code only in the details`, () => {
    assert.equal(scopeWordsHtml("domain:example.org"), "<strong>Allow example.org (only this name)</strong>");
    assert.equal(scopeWordsHtml("allow_domain:example.org"), "<strong>Allow example.org (only this name)</strong>");
    assert.equal(
      scopeWordsHtml("domain:*.example.org"),
      "<strong>Allow example.org and everything under it</strong>"
    );
    assert.equal(scopeWordsHtml("allow_app:chat"), "<strong>Allow app chat</strong>");
    assert.equal(scopeWordsHtml("domain:"), "<code>domain:</code>");
    assert.equal(scopeWordsHtml("pause_filtering"), "<strong>Pause filtering</strong>");
    assert.equal(scopeWordsHtml("new:<b>"), "<code>new:&lt;b&gt;</code>");
    const codes = supportCodesHtml(["domain:<i>", "dev_1"]);
    assert.match(codes, /^<details[^]*Codes for support<[^]*domain:&lt;i&gt;[^]*dev_1/);
    assert.match(supportCodesHtml(["dev_1"]), />Code for support</);
  });

  test(`${name}: text between backticks becomes code, and stays escaped`, () => {
    assert.equal(codeHtml("Run `a <b>` now"), "Run <code>a &lt;b&gt;</code> now");
    assert.equal(codeHtml("one ` alone"), "one ` alone");
  });

  test(`${name}: event details become labelled fields`, () => {
    assert.deepEqual(
      pairs({
        reason: "rules changed",
        reapplied: false,
        reapply_error: null,
        elapsed_sec: 90_061,
        server_down_sec: 0,
        heartbeat_grace_sec: 1,
      }),
      [
        ["Reason", "rules changed"],
        ["Rules put back", "no"],
        ["Error putting rules back", "no value"],
        ["Silent for", "1d 1h (90061 seconds)"],
        ["Server not running for", "0 seconds"],
        ["Allowed silence", "1 second"],
      ]
    );
    assert.match(
      eventFieldsHtml(JSON.stringify({ detected_wall_ts: TS }), LONDON),
      /<dt>Device clock showed<\/dt><dd><time datetime="2026-12-23T18:02:38Z"[^>]*>23 Dec 2026, 18:02:38<\/time>/
    );
  });

  test(`${name}: every key is shown, known or not`, () => {
    const odd = JSON.parse(
      '{"new_field":1,"Odd Key":"x","":"y","__proto__":"p","constructor":"c","none":"","list":["a",{"b":[]}],"reported_metadata":{"reason":"z","deep":{"er":true}}}'
    );
    assert.deepEqual(pairs(odd), [
      ["New field", "1"],
      ["Odd Key", "x"],
      ["(no name)", "y"],
      ["__proto__", "p"],
      ["Constructor", "c"],
      ["None", "empty"],
      ["List 1", "a"],
      ["List 2: B", "empty"],
      ["Reported details: Reason", "z"],
      ["Reported details: Deep: Er", "yes"],
    ]);
  });

  test(`${name}: details that are not an object, or cannot be read exactly, are shown as received`, () => {
    assert.deepEqual(pairs("not json"), [["As received", "not json"]]);
    assert.deepEqual(pairs(""), [["As received", ""]]);
    assert.deepEqual(pairs("null"), [["Details", "no value"]]);
    assert.deepEqual(pairs('"text"'), [["Details", "text"]]);
    assert.deepEqual(pairs('["a","b"]'), [
      ["Details 1", "a"],
      ["Details 2", "b"],
    ]);
    const large = '{"count":18446744073709551615}';
    assert.deepEqual(pairs(large).at(-1), ["As received", large]);
    const repeated = '{"reason":"first","reason":"second"}';
    assert.deepEqual(pairs(repeated).at(-1), ["As received", repeated]);
    assert.equal(eventFieldsHtml("{}"), '<span class="muted">No details</span>');
  });

  test(`${name}: nothing a device wrote becomes HTML`, () => {
    const attack = '<img src=x onerror="alert(1)">&';
    for (const json of [
      JSON.stringify({ [attack]: attack, reported_metadata: { [attack]: [attack] } }),
      JSON.stringify(attack),
      attack,
    ]) {
      const html = eventFieldsHtml(json);
      assert.ok(!html.includes("<img"));
      assert.ok(!html.includes('onerror="'));
      assert.ok(html.includes("&lt;img src=x onerror="));
    }
  });

  test(`${name}: roles, tiers, states, severities, moods and scopes read in plain words`, () => {
    assert.equal(canModeratorAct("primary"), true);
    assert.equal(canModeratorAct("backup"), true);
    assert.equal(canModeratorAct("quorum_cosigner"), true);
    assert.equal(canModeratorAct("viewer"), false);
    assert.equal(canModeratorAct("unknown_role"), false);
    assert.equal(canModeratorAct(undefined), false);

    assert.equal(roleLabel("viewer"), "Read-only viewer");
    assert.equal(
      roleBadgeHtml("viewer"),
      '<span class="badge badge-warn" title="viewer">Read-only viewer</span>'
    );

    assert.equal(
      tierBadgeHtml("TIER_2_HARDENED"),
      '<span class="badge badge-ok" title="TIER_2_HARDENED">Hardened</span>'
    );
    assert.equal(
      tierBadgeHtml("TIER_FUTURE"),
      '<span class="badge badge-bad">TIER_FUTURE</span>'
    );

    assert.equal(
      stateBadgeHtml("tamper_suspected"),
      '<span class="badge badge-bad" title="tamper_suspected">Tamper suspected</span>'
    );
    assert.equal(
      stateBadgeHtml("unenrolled"),
      '<span class="badge badge-info" title="unenrolled">Released</span>'
    );
    assert.equal(
      stateBadgeHtml("future_state"),
      '<span class="badge badge-bad">future_state</span>'
    );

    const deviceState = (deadman_state, setup_unfinished) => 
      deviceStateHtml({ deadman_state, setup_unfinished, setup_closed: null });
    for (const state of ["unknown", "missing"]) {
      assert.equal(
        deviceState(state, true),
        `<span class="badge badge-bad" title="${state}">Setup did not finish</span>`
      );
      assert.equal(deviceState(state, false), stateBadgeHtml(state));
    }
    // A state that says more is never replaced.
    for (const state of ["tamper_suspected", "degraded", "unenrolled", "<b>"]) {
      assert.equal(deviceState(state, true), stateBadgeHtml(state));
    }

    assert.equal(
      severityBadgeHtml("WARN"),
      '<span class="badge badge-warn" title="WARN">Warning</span>'
    );
    // The triage list has the same colour for it.
    assert.equal(severityBadgeHtml("INFO"), '<span class="badge badge-info" title="INFO">Info</span>');
    assert.equal(
      moodBadgeHtml("strong"),
      '<span class="badge badge-ok">Strong</span>'
    );

    assert.equal(
      eventKindHtml("FIREWALL_RULE_TAMPER"),
      "<strong>Firewall rules changed</strong> <code>FIREWALL_RULE_TAMPER</code>"
    );
    assert.equal(eventKindHtml("NEW_KIND"), "<code>NEW_KIND</code>");

    assert.equal(
      scopeHtml("pause_filtering"),
      "<strong>Pause filtering</strong> <code>pause_filtering</code>"
    );
    assert.equal(
      scopeHtml("domain:example.org"),
      "<strong>Allow example.org (only this name)</strong> <code>domain:example.org</code>"
    );
    assert.ok(!tierBadgeHtml('<img src=x>').includes("<img"));
  });

  test(`${name}: a request says who asks, for what, how long and where`, () => {
    const strong = (name) => `<strong><bdi>${name}</bdi></strong>`;
    assert.equal(
      askedHtml("Sam", "domain:*.example.com", 3600, "Work laptop"),
      `${strong("Sam")} asks: <strong>allow example.com and everything under it</strong>, for 1h, on ${strong("Work laptop")}`
    );
    assert.equal(
      askedHtml("Sam", "pause_filtering", 900, "Phone"),
      `${strong("Sam")} asks: <strong>pause filtering</strong>, for 15m, on ${strong("Phone")}`
    );
    assert.match(askedHtml("Sam", "captive_portal_bypass", 900, "Phone"), /asks: <strong>Wi-Fi sign-in pause<\/strong>,/);
    assert.equal(
      askedHtml(undefined, "new_kind", 60, undefined),
      "Somebody unknown asks: <code>new_kind</code>, for 1m, on an unknown device"
    );
    const hostile = "<img src=x>";
    assert.doesNotMatch(askedHtml(hostile, hostile, 60, hostile), /<img/);
    assert.doesNotMatch(askedHtml("Sam", `domain:${hostile}`, 60, "Phone"), /<img/);
  });

  test(`${name}: a denied category is never shown as blocked unless the device said so`, () => {
    const html = (report, version = 2) =>
      categoryCoverageHtml({ device_id: "dev_1", reported_at: TS, report, list_uploaded_at: TS }, version, LONDON, TS);
    const report = (list, not_blocked = []) => ({ policy_version: 2, list, not_blocked });
    assert.match(categoryCoverageHtml(undefined, 2), /not reported by this device.*unknown/);
    assert.match(html(null), /unknown, because the report could not be read/);
    assert.match(html(report("in_use")), /all have sites in the list/);
    assert.match(html(report("in_use"), 3), /unknown for the policy in force.*version 2/);
    assert.match(html(report("unusable")), /unknown.*blocks every site that no other rule allows, except places to get help/);
    assert.match(html(report("not_named")), /denies none/);
    assert.match(html(report("a state of the future")), /Denied categories: unknown/);

    const unnamed = html(report("not_named", ["adult", "gambling"]));
    assert.match(unnamed, /Not blocked<.*adult<.*gambling<.*names no list/);
    const uncovered = html(report("in_use", ["<img src=x>"]));
    assert.match(uncovered, /Not blocked<.*&lt;img.*has none for them/);
    assert.doesNotMatch(uncovered, /<img/);

    assert.match(html(report("in_use")), /did not check whether the list has the well-known sites/);
    const complete = html({ ...report("in_use"), incomplete: [] });
    assert.doesNotMatch(complete, /did not check|incomplete/);
    const lacking = html({ ...report("in_use"), incomplete: ["<img src=x>"] });
    assert.match(lacking, /List incomplete<.*lacks well-known sites for .*&lt;img/);
    assert.doesNotMatch(lacking, /<img|did not check/);
    assert.match(html({ ...report("in_use", ["dating"]), incomplete: ["adult"] }), /Not blocked<.*dating<.*List incomplete<.*adult</);

    const aged = (list_uploaded_at, days) =>
      categoryCoverageHtml(
        { device_id: "dev_1", reported_at: TS, report: report("in_use"), list_uploaded_at },
        2,
        LONDON,
        TS + days * 86_400
      );
    assert.match(aged(TS, 59), /list was uploaded .*23 Dec 2026/);
    assert.doesNotMatch(aged(TS, 59), /Old list/);
    assert.match(aged(TS, 60), /Old list/);
    assert.match(aged(null, 0), /unknown how old the list is/);
    assert.doesNotMatch(html(report("not_named")), /uploaded/);
  });

  test(`${name}: connections without a site name are a number or unknown, and never none by default`, () => {
    const device = { deadman_state: "healthy" };
    const html = (report, changes) =>
      unnamedConnectionsHtml({ device_id: "dev_1", reported_at: TS, report }, { ...device, ...changes }, LONDON);
    const counted = { connections: 12, udp: 30, days: 1 };
    assert.match(html(counted), /badge-info">42<.*In a day: 12 over TCP and 30 over UDP\..*Calls, games.*23 Dec 2026/);
    const none = html({ connections: 0, udp: 0, days: 3 });
    assert.match(none, />0<.*In 3 days/);
    assert.doesNotMatch(none, /No lookup|nobody counted/);
    assert.match(html({ ...counted, not_counted_secs: 7_200 }), />At least 42<.*For 2h of that, nobody counted/);
    for (const [shown, why] of [
      [unnamedConnectionsHtml(undefined, device), /has not reported/],
      [html(null), /could not count/],
      [html(counted, { deadman_state: "missing" }), /silent/],
    ]) {
      assert.match(shown, /badge-warn">Unknown</);
      assert.match(shown, why);
      assert.doesNotMatch(shown, /\b(0|42)\b/);
    }
  });

  test(`${name}: app limits are enforced only if a current report says so`, () => {
    const device = { active_policy_version: 2, deadman_state: "healthy" };
    const html = (report, changes) =>
      limitEnforcementHtml({ device_id: "dev_1", reported_at: TS, report }, { ...device, ...changes }, LONDON);
    const enforced = { policy_version: 2 };
    assert.match(html(enforced), /badge-ok">Enforced<.*23 Dec 2026/);
    assert.match(html(enforced, { deadman_state: "degraded" }), />Enforced</);

    const beyond = { ...enforced, problem: "still_running", limit_id: "social" };
    assert.match(html(beyond), />Only measured<.*went on running.*social/);
    assert.match(html(beyond, { platform: "android" }), />Not fully enforced<.*cannot enforce all of a rule.*social/);
    const unmeasured = { ...enforced, problem: "foreground_unknown" };
    assert.match(html(unmeasured, { platform: "android" }), /does not measure time in apps/);
    assert.match(html({ ...enforced, problem: "helper_missing" }, { platform: "android" }), /not installed/);

    const unknown = [
      [limitEnforcementHtml(undefined, device), /has not reported/],
      [html(null), /could not be read/],
      [html(enforced, { active_policy_version: 3 }), /version 2 of the policy/],
      [html({ ...enforced, problem: "refused" }, { active_policy_version: 3 }), /version 2 of the policy/],
      [html(enforced, { deadman_state: "missing" }), /silent/],
    ];
    for (const [shown, why] of unknown) {
      assert.match(shown, />Unknown</);
      assert.match(shown, why);
      assert.doesNotMatch(shown, /badge-ok|>Enforced<|>Only measured</);
    }

    const measured = html({ ...enforced, problem: "helper_missing" });
    assert.match(measured, /badge-warn">Only measured<.*not installed/);
    assert.doesNotMatch(measured, /Limit:/);
    const unknownFront = html({ ...enforced, problem: "foreground_unknown" });
    assert.match(unknownFront, /badge-warn">Only measured<.*cannot tell which app is in front/);
    const named = html({ ...enforced, limit_id: "<img src=x>", problem: "<b>new" });
    assert.match(named, /Only measured<.*&lt;b&gt;new.*Limit: <strong>&lt;img/);
    assert.doesNotMatch(named, /<img|<b>/);
    const denied = html({ ...enforced, limit_id: "apps.deny", problem: "refused" });
    assert.match(denied, /Only measured<.*Rule: the list of denied apps\./);
    assert.doesNotMatch(denied, /Limit:|apps\.deny/);
  });

  test(`${name}: an event about a denied app says which one and what the device did`, () => {
    const report = { policy_version: 3, app: "steam", times_closed: 2, times_not_closed: 1, problem: "refused" };
    assert.deepEqual(pairs(report), [
      ["Policy version", "3"],
      ["App", "steam"],
      ["Times closed", "2"],
      ["Times not closed", "1"],
      ["Problem", "refused"],
    ]);
  });

  test(`${name}: unlisted sites are blocked only if the device named the latest rules`, () => {
    const rules = { policy_version: 2, mode: "known_sites", starts_at: null, in_use: true, list_uploaded_at: TS };
    const html = (changes, state = "healthy", more = {}) => {
      const latest = changes === null ? null : { ...rules, ...changes };
      const status = { device_id: "dev_1", enforces: true, rules: latest, rules_unreadable: false, ...more };
      return unlistedSitesHtml(status, { deadman_state: state }, LONDON, TS);
    };
    assert.match(html({}), /badge-ok">Blocked<.*Only known sites.*version 2.*list was uploaded/);
    assert.match(html({ mode: "approved_only", starts_at: TS }), /badge-ok">Blocked<.*Only sites that the ally approved/);
    assert.match(html({ starts_at: TS + 60 }), /badge-info">Learning<.*They open until .*23 Dec 2026/);
    assert.match(html({ in_use: false }), /badge-warn">Older rules<.*still uses other rules/);
    assert.match(html({ list_uploaded_at: null }), /unknown how old the list is/);
    assert.match(html({ mode: "<img src=x>" }), /&lt;img/);
    assert.match(html(null), /open, because the rules do not block them\. This device could/);
    assert.match(html(null, "healthy", { enforces: false }), /It is not known that this device could/);
    for (const [shown, why] of [
      [unlistedSitesHtml(undefined, { deadman_state: "healthy" }), /did not say/],
      [html({ in_use: null }), /has not said which rules/],
      [html({}, "missing"), /silent/],
      [html(null, "healthy", { rules_unreadable: true }), /could not read the rules/],
    ]) {
      assert.match(shown, />Unknown</);
      assert.match(shown, why);
      assert.doesNotMatch(shown, /badge-ok/);
    }
  });

  test(`${name}: pictures count as hidden only if every browser said so`, () => {
    const html = (pictures, { rules = {}, state = "healthy", not_covered = {} } = {}) => {
      const latest = { policy_version: 2, in_use: true, names_list: true, list_uploaded_at: TS, ...rules };
      const status = { device_id: "dev_1", enforces: false, rules: null, hidden_pictures: latest, rules_unreadable: false };
      const coverage = { device_id: "dev_1", reported_at: TS, not_covered, unknown_sites: pictures };
      return hiddenPicturesHtml(status, coverage, { deadman_state: state }, LONDON, TS);
    };
    const followed = { Brave: "followed" };
    assert.match(html(followed), /badge-ok">Hidden<.*Brave:<\/strong> said when it ran last.*Version 2.*list was uploaded/);
    assert.match(html(followed, { rules: { names_list: false } }), /name no list of known sites, so pictures stay only/);
    const older = html({ ...followed, Chrome: "not_followed" });
    assert.match(older, /badge-warn">Not in every browser<.*Chrome:<\/strong> does not hide them/);
    assert.match(html(followed, { rules: { in_use: false } }), /badge-warn">Older rules</);
    for (const shown of [
      html({ ...followed, Chrome: "unknown" }),
      html({ Brave: "<img src=x>" }),
      html(followed, { not_covered: { Falkon: "not_supported" } }),
      html({}),
      html(null),
      html(undefined),
      html(followed, { state: "missing" }),
      html(followed, { rules: { in_use: null } }),
    ]) {
      assert.match(shown, /badge-warn">Unknown</);
      assert.doesNotMatch(shown, /badge-ok|<img/);
    }
    for (const status of [undefined, { hidden_pictures: null }, {}]) {
      assert.equal(hiddenPicturesHtml(status, undefined, { deadman_state: "healthy" }), "");
    }
  });

  test(`${name}: apps are blocked only if a current report says so`, () => {
    const device = { active_policy_version: 2, deadman_state: "healthy" };
    const html = (report, changes) =>
      appBlocksHtml({ device_id: "dev_1", reported_at: TS, report }, { ...device, ...changes }, LONDON);
    const fine = { policy_version: 2, blocked: ["gambling", "named"], not_blocked: [] };
    assert.match(html(fine), /badge-ok">Blocked<.*Vigil's list and apps that the policy names.*not covered.*23 Dec 2026/);

    const unknown = [
      [appBlocksHtml(undefined, device), /has not reported.*websites does not block apps/],
      [html(null), /could not be read/],
      [html(fine, { active_policy_version: 3 }), /version 2 of the policy/],
      [html(fine, { deadman_state: "missing" }), /silent/],
      [html({ policy_version: 2 }), /could not find out, or did not know what time/],
      [html({ policy_version: 2, not_blocked: [] }), /could not find out/],
      [html({ policy_version: 2, blocked: ["named"] }), /could not find out/],
    ];
    for (const [shown, why] of unknown) {
      assert.match(shown, />Unknown</);
      assert.match(shown, why);
      assert.doesNotMatch(shown, /badge-ok|>Blocked<|>None now</);
    }

    const none = html({ ...fine, blocked: [] });
    assert.match(none, /badge-info">None now<.*outside its blocked hours.*no limit on its use is reached.*is not covered/);
    assert.doesNotMatch(none, /badge-ok/);

    const open = html({ ...fine, blocked: ["named"], not_blocked: ["<img src=x>"] });
    assert.match(open, /badge-bad">Not blocked<.*&lt;img.*Blocked: apps that the policy names/);
    assert.doesNotMatch(open, /<img|badge-ok/);
  });

  test(`${name}: a report about browsers never looks better than it is`, () => {
    const report = (not_covered) => ({ device_id: "dev_1", reported_at: TS, not_covered });
    const html = (not_covered, howToFix) => browserCoverageHtml(report(not_covered), howToFix, LONDON);
    assert.match(browserCoverageHtml(undefined), /not reported by this device/);
    assert.match(html(null), /unknown/);
    assert.match(html({}), /no problem found/);

    const missing = html({ Opera: "settings_missing" });
    assert.match(missing, /<strong>Opera:<\/strong> Vigil's settings are not installed for it\./);
    assert.doesNotMatch(missing, /hardening guide/);
    assert.match(html({ Opera: "settings_missing" }, true), /hardening guide/);

    const fixed = browserCoverageHtml({ ...report({}), resolved: { Opera: "removed" } });
    assert.match(fixed, /no problem found.*No longer a problem: Opera, no longer installed/);

    const extension = (states, resolved) => browserCoverageHtml({ ...report({}), extension: states, resolved });
    assert.match(fixed, /extension: this device does not look for it/);
    const known = extension({ Chromium: "connected", Edge: "missing", Firefox: "not_seen", "<b>": "<i>" });
    assert.match(known, /Chromium connected when it ran last; Edge not connected; Firefox unknown, because/);
    assert.ok(!known.includes("<b>") && !known.includes("<i>"));
    const unchecked = extension(null, { Chromium: "extension_not_checked" });
    assert.match(unchecked, /Unknown now: whether Chromium has Vigil's extension/);
    assert.doesNotMatch(unchecked, /No longer a problem/);
    assert.match(html({ Zen: "version_too_old" }, true), /too old to know all of Vigil's settings\. Update the browser, or install a newer version\./);
    assert.match(html({ Edge: "extension_missing" }, true), /ran without a connection from Vigil's extension\. Check that the extension/);

    const odd = html({ "<img src=x>": "<b>", toString: "constructor" }, true);
    assert.ok(!odd.includes("<img") && !odd.includes("<b>"));
    assert.match(odd, /<strong>toString:<\/strong> constructor\./);
  });
}
