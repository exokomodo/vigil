# Wire Protocol

Devices and moderators talk to `vigil-server` in JSON over HTTP. The server itself speaks plain
HTTP, so a deployment puts a TLS reverse proxy in front of it. Signatures do not depend on TLS.

All signatures are Ed25519 and are checked with `verify_strict`. Keys and signatures are encoded as
unpadded base64url.

## Canonical JSON

Signed payloads are canonicalized with RFC 8785 (JCS) so both sides hash the same bytes.
`crates/vigil-core/src/jcs.rs` sorts object keys by UTF-16 code units, uses the RFC's number and
string formats, and rejects non-finite numbers. Use `to_canonical_string` for a Rust value and
`canonicalize_json_str` for JSON text.

A receiver of a policy or grant envelope re-canonicalizes the payload and rejects it if the text
changes (`verify_envelope_signature` in `crates/vigil-core/src/crypto.rs`).

## Domain separation

Each kind of signed message starts with its own prefix, so a signature made for one purpose is not
valid for another. Every prefix ends with a newline byte.

| Message | Signer | Prefix | Signed bytes after the prefix | Source |
| --- | --- | --- | --- | --- |
| Policy | Moderator | `exokomodo-vigil:policy:v1\n` | SHA-256 of the canonical payload | `crypto.rs` |
| Policy with [`unlisted_sites`](#unlisted-sites) | Moderator | `exokomodo-vigil:policy:v2\n` | SHA-256 of the canonical payload | `crypto.rs` |
| Grant | Moderator | `exokomodo-vigil:grant:v1\n` | SHA-256 of the canonical payload | `crypto.rs` |
| Release | Several key holders | `exokomodo-vigil:release:v1\n` | SHA-256 of the canonical payload | `release.rs` |
| Change of the key holders | Several key holders | `exokomodo-vigil:key-holders:v1\n` | SHA-256 of the canonical payload | `release.rs` |
| Recovery challenge | Moderator | `exokomodo-vigil:recovery:v1\n` | SHA-256 of the canonical payload | `recovery.rs` |
| Heartbeat | Device | `exokomodo-vigil:heartbeat:v1\n` | SHA-256 of the canonical payload | `protocol.rs` |
| Device request | Device | `exokomodo-vigil:device-req:v1\n` | Method, path, timestamp, body hash | `protocol.rs` |
| Server time | Server | `exokomodo-vigil:server-time:v1\n` | Device ID, time, policy version | `protocol.rs` |
| Answer to a heartbeat | Server | `exokomodo-vigil:heartbeat-answer:v1\n` | Device ID, request hash, answer hash | `protocol.rs` |
| Log checkpoint | Server | `exokomodo-vigil:log-checkpoint:v1\n` | SHA-256 of the canonical payload | `log_chain.rs` |
| Key check-up | Moderator | `exokomodo-vigil:key-check:v1\n` | SHA-256 of the canonical payload | `key_check.rs` |
| Journal entry | Device | `exokomodo-vigil:journal:v1\n` | SHA-256 of the canonical entry without `entry_hash` and `signature_ed25519` | `journal.rs` |
| [Exit notice](#leaving-alone) | Device | `exokomodo-vigil:solo-exit:v1\n` | SHA-256 of the canonical payload | `solo_exit.rs` |
| [Exit receipt](#leaving-alone) | Server | `exokomodo-vigil:solo-exit-receipt:v1\n` | SHA-256 of the canonical payload | `solo_exit.rs` |

The [log chain](#log-chain) uses two more prefixes, for hashes and not for signatures:
`exokomodo-vigil:log-start:v1\n` and `exokomodo-vigil:log-entry:v1\n`.

Offline codes use an HMAC rather than a signature, with the label `exokomodo-vigil-v1-offline`
(`crates/vigil-core/src/offline.rs`). All source files are in `crates/vigil-core/src/`.

Changing a prefix breaks every client that has not been updated. Changing a field inside a signed
payload behaves differently by type:

- Policies and grants are verified over the `payload_jcs` text as received, then parsed. A device
  that does not know a new field accepts the signature and ignores the field, so a new restriction is
  silently not enforced on that device. A policy with [`unlisted_sites`](#unlisted-sites) has a prefix of its own for
  that reason.
- Releases and changes of the key holders are verified over the text as received too, but a device refuses one with a
  field that it does not know. The same holds for exit notices and receipts, on both sides.
- Heartbeats are verified over a re-serialization of the parsed payload. A field one side does not know
  changes the bytes that are checked, so verification fails until both sides are updated, unless the
  field is omitted when absent. A heartbeat with an [unknown event kind](#events) or with [usage](#usage) is the exception: it is verified
  over the JSON that was received.

- An answer to a heartbeat is signed and [verified](#answer-to-a-heartbeat) over the JSON as it was sent. A new field is
  covered, and a device that does not know it still accepts the answer.

## Signed envelopes

Policies and grants travel as a `SignedEnvelope` (`crates/vigil-core/src/crypto.rs`):

| Field | Content |
| --- | --- |
| `payload_jcs` | The canonical JSON payload, as a string |
| `moderator_key_id` | `modkey_` plus the base64url of the first 12 bytes of SHA-256 of the public key |
| `signature_ed25519` | The signature |

Verification checks, in order: the key ID matches the pinned key, the payload is canonical, and the
signature is valid. Only then is the payload parsed.

## Policy

The payload is a `PolicyBundle` (`crates/vigil-core/src/policy.rs`). It has a `policy_version`, a
`user_id`, an optional `device_id`, a validity window (`not_before`, `expires_at`) and sections for
enforcement, anti-bypass, SafeSearch, categories, domains, apps, keywords and local AI.

Not every section is enforced by every client. [platforms.md](./platforms.md) says which are.

Domain decisions are evaluated in this order by `PolicyEvaluator`:

1. An active grant allows. This step is skipped when the clock is tampered with and
   `fail_closed_on_clock_tamper` is set.
2. An explicit deny blocks.
3. An explicit allow permits.
4. A denied category blocks.
5. Everything else is allowed, unless the policy has [`unlisted_sites`](#order-with-unlisted-sites).

A caller that says so also blocks what steps 1 to 4 leave open while a category list that the policy relies on cannot be
used. Places to get help stay open then.

### Image and video search

`safesearch.block_image_search` and `safesearch.block_video_search` are optional and `false` by default. Each is left out
of the payload when it is off, so a policy without them keeps its bytes, hash and signature. A client older than the
fields ignores them. Only the browser extension applies them, and it checks the policy itself
([platforms.md](./platforms.md#browser-extension)). The `strict` starter profile turns both on.

### Hiding pictures on unknown sites

Two optional fields in `safesearch` hide pictures on sites that nobody listed or approved, until the ally approves the
site (#521). Text and links stay. Only [the browser
extension](./platforms.md#hidden-pictures-on-unknown-sites) follows them, in a browser that is connected to the Linux
daemon. `vigilctl sign-policy` and the console say so.

| Field | Meaning | Without it |
| --- | --- | --- |
| `hide_unknown_site_images` | `true` hides pictures on every site that is neither known nor approved | Pictures stay |
| `known_sites_sha256` | Digest of a [list of known sites](./platforms.md#the-list-of-known-sites), 64 hex digits in lowercase. It is the kind of list that `unlisted_sites` names, and travels the same way | Pictures are hidden on every site that is not approved |

Each is left out of the payload when it is off, so a policy without them keeps its bytes, hash and signature. They block
no site, so the policy stays under the `v1` prefix.

`PolicyEvaluator::pictures_at` in `crates/vigil-core/src/hidden_pictures.rs` holds the rule for every client. The first
line that fits counts:

| Site | Answer | Pictures |
| --- | --- | --- |
| In `domains.allow`, or with a grant | `approved` | Stay |
| Blocked by the other rules | `unknown` | Hidden |
| In the built-in starter set, which has places to get help | `known` | Stay, also without a list |
| Any other, if the list is not named, missing or not usable | `list_missing` | Hidden |
| On the list as a known site, or a host that opens as a step of another site, such as sign-in | `known` | Stay |
| Any other, and hosts that only deliver parts of other sites | `unknown` | Hidden |

The Linux daemon gives this answer to the browser extension, over [the socket that also answers for
pages](#what-a-page-may-do). The extension sends `{ "document": "docs.example" }` for a document, also for one in a
frame, and gets `{ "host": "docs.example", "pictures": "unknown" }`. `null` means that the policy hides no pictures. The
extension may ask only after a message with `"answers_pictures": true`. It then may also send
`{ "hides_pictures": true }`, which says that it follows the rule. The daemon neither keeps, logs nor sends the hosts.
Neither message is signed.

- **One policy names one list.** With [`unlisted_sites`](#unlisted-sites), its `list_sha256` counts for the pictures too.
- `check_hidden_pictures` refuses a `known_sites_sha256` that is not a digest, that comes with `unlisted_sites`, or that
  comes without the switch. The server refuses such a policy with 400, and `vigilctl sign-policy` will not sign it. A
  device does not refuse a signed policy for this.
- The server answers 409 if [nobody uploaded the list](./server.md#the-list-of-known-sites-comes-first).
- The comparison of two policies calls hiding pictures tighter, and naming a list where there was none looser.

A client older than the fields accepts the policy and ignores them, so pictures stay there. `strict` does not turn the
switch on yet.

**Upgrade order:** the server first, then the Linux daemon and the extension, then `vigilctl`. A `vigilctl` from
before the fields warns that it does not know them, and signs the policy without them. An older server stores the
policy without checking them, does not ask for the list, and may delete the list later as unused.

### Closing denied apps

`apps.close_denied` is optional and `false` by default. `true` says that a computer closes the apps in `apps.deny`, also
those that run already (#529). Without it, `apps.deny` alone closes nothing on a computer. Only [the Linux daemon](./platforms.md#denied-apps-on-linux)
follows it. `vigilctl sign-policy` and the console say so.

It is left out of the payload when it is off, so a policy without it keeps its bytes, hash and signature, and it stays
under the `v1` prefix. A policy signed before the field closes nothing for `apps.deny`, also after an update.

`check_close_denied` in `crates/vigil-core/src/close_denied.rs` says for which names an ally may turn it on. The server
refuses a policy with any of these with 400, and `vigilctl sign-policy` will not sign it. Both name the app and say what
to do:

| Name in `apps.deny` | Why |
| --- | --- |
| An interpreter, shell, runtime or sandbox, such as `python3`, `java`, `node` or `electron`, with or without a version | Many programs run under it, and all of them would close |
| A program that [Vigil never closes](./platforms.md#closing-apps-on-linux) | A person could lose their session or could not use the computer |

- Without the field, every name in `apps.deny` is accepted, as before. A device does not refuse a signed policy
  for this. It never closes such an app, closes the others, and reports the list as `refused`.
- For a browser or a launcher, `vigilctl sign-policy` warns that everything in it closes too. The console says that for
  every such policy.
- The comparison of two policies names the switch and the denied apps, and calls turning it on tighter.
- **New rules turn it on, and nothing changes in rules that were signed before.** The `strict` starter profile has it, and
  names [the browsers that Vigil has no settings for](./platforms.md#browsers-that-strict-rules-close). The other profiles do not have it.
- **`vigilctl block --app` and `vigilctl init-policy --block-app` turn it on** and say what it means, also that it covers apps
  which the rules denied before. `close_denied = false` under `[apps]` turns it off again before the rules are signed. If the list
  has a name from the table above, they leave the field off and say why, or refuse if the rules had it on.
- The [page for the first rules](./server.md#page-for-the-first-rules) says what it means when the chosen profile has it.

A client older than the field accepts the policy and ignores the field. It goes on doing with `apps.deny` what it did
before, so apps stay open there.

**Upgrade order:** the server first, then the clients that follow the field, then `vigilctl`. A `vigilctl` from
before the field warns that it does not know it, and signs the policy without it. An older server stores the policy
without checking the names.

### Sites that content analysis leaves out

`local_ai.excluded_sites` is an optional list of sites that content analysis never looks at. An ally can add sites with
it. What Vigil itself leaves out is not part of a policy, so no policy can take it away. The list is left out of the
payload when empty, so a policy without it keeps its bytes, hash and signature.

- An entry is the name of a public website in lowercase, such as `example.com`, and covers every name below it. It has no
  `www.`, `*`, port or path. A domain where anybody can have a site, such as `github.io`, is refused.
- A policy holds at most 500 of them. `check_excluded_sites` in `crates/vigil-core/src/excluded_sites.rs` holds these
  bounds. The server refuses a policy outside them with 400, and `vigilctl sign-policy` will not sign one. A device does
  not refuse a signed policy for them, because the bounds depend on lists that grow.
- The comparison of two policies calls a new entry looser and says which site it is, also while content analysis is off.
- The console checks sites for an ally, says how to add them, and shows the list to the user and their allies.
  [Nothing there changes the policy](./server.md#sites-left-out-of-content-analysis).

**No client analyses content yet.** The browser extension checks the policy and keeps the list. It uses the list only to [leave out search engines while somebody types](./platforms.md#browser-extension).
A client older than the field accepts the policy and ignores the list. That is safe only because no such client reads
page text, so the first one that does has to know the field.

**Upgrade order:** the server, then the daemon and the extension, then `vigilctl`. A `vigilctl` from before the field
warns that it does not know the setting, and signs the policy without it. An older server stores the policy
without checking the bounds, and its comparison only says that it does not know the setting.

### Prompts on a blocked page

`interrupts` is an optional section that says how a blocked page gets firmer when somebody comes back to it within a
short while (#56), with which words, and whether a page that labels itself as adult goes through the prompts. **Only the
browser extension follows it**, where it is [connected to Vigil on Linux](./platforms.md#browser-extension), and only on the
block page for searches on the explicit, gambling and alcohol lists, and for pages that label themselves as adult where
`adult_pages` says so. Every other client and block page ignores it. `vigilctl sign-policy` and the comparison of two
policies say so too. A prompt adds to blocking and never replaces it, so nothing in the section opens a page.

| Field | Content | Without it |
| --- | --- | --- |
| `steps` | 1 to 4 prompts for the first, second, third and fourth time, each at least as firm as the one before. The last one stays for every later time | `["pause", "delay", "ally_prompt", "block"]` |
| `window_minutes` | 5 to 1440. After this many quiet minutes the first prompt is next again | 30 |
| `delay_seconds` | 10 to 300. How long `delay` waits. Waiting opens nothing | 60 |
| `words` | `kind` or `direct`: the gentle words of `browser-ext/src/kind-words.ts`, or those of every other block page. Both block and report the same | `kind` |
| `adult_pages` | `true` or `false`. Whether a page that labels itself as adult goes through the prompts, so that it counts towards firmer ones and offers to [ask the ally to get in touch](./platforms.md#asking-the-ally-from-the-block-page). Without it such a page always has the first words and no such offer | `false` |

The prompts, from gentle to firm, are `pause`, `delay`, `ally_prompt` and `block`. A policy without the section means the
values on the right. The section is left out of the payload when it is not set, so a policy without it keeps its bytes,
hash and signature. `null` counts as not set. `words` and `adult_pages` came later, and are left out of the section in the
same way, so a section from before them keeps its bytes too. `null` counts as not set in those two, but not in the first
three. `crates/vigil-core/src/interrupts.rs` holds all of this, and
`browser-ext/src/interrupts.ts` reads it in the same way.

- **Bounds.** `check_interrupts` holds them. They are part of verifying the policy, so a device and the browser
  extension refuse a policy outside them. They must never get stricter, so that a signed policy stays valid. A
  later version that widens them needs another way to keep older devices from refusing the policy.
- **A prompt from a later version.** A device counts a name that it does not know as `block`, and does not refuse the
  policy for it, wherever the name stands. Every prompt after it is `block` too, so that the page never gets gentler. The
  signature covers the name as it was signed. `Interrupts::prompts` does this. `vigilctl` and the server refuse such a
  name (`check_policy_limits`), because it may be a typing mistake. Words that a device does not know count as `kind`, and
  are refused in the same way.
- **Comparison.** The comparison of two policies says whether the prompts get gentler or firmer. No section and the
  defaults are the same. If any time gets gentler, the change counts as looser. If a prompt is not known, it says that it
  cannot tell. `direct` words and `adult_pages` count as firmer, and the way back as looser, as for the prompts. Words
  that are not known are unclear.
- **Older devices.** An extension from before `words` and `adult_pages` ignores them: it shows the kind words, and a page
  that labels itself as adult never counts. What is blocked and what is reported stay the same. The moderator sees the
  fields in the comparison and in the rules, but no device reports which version of the extension it has.

A client older than the section accepts the policy under the same prefix and ignores the section. Nothing opens because of
that: it shows the block page that it has. So the section needs no prefix of its own.

**Upgrade order:** the server, then the daemon and the extension, then `vigilctl`. A `vigilctl` from before the section
warns that it does not know the setting, and signs the policy without it. An older server stores the policy without
checking the bounds, and its comparison only says that it does not know the setting. A device that knows the section
refuses a policy outside the bounds, which only a tool other than `vigilctl` can sign, and keeps the rules that it has.

### Wait before leaving alone

Three optional fields at the top of the policy configure [leaving alone](#leaving-alone). **They have no effect yet**,
because no client lets anybody leave alone. `vigilctl sign-policy`, the comparison of two policies and the console say
so too. The server already [checks declarations](./server.md#which-wait-is-long-enough) against them.

| Field | Meaning | Without it (or `null`) | Bounds |
| --- | --- | --- | --- |
| `exit_wait_days` | Whole days a person waits before they can leave alone | 14 days | 14 to 365. `check_policy_limits` refuses values outside this range; a device clamps to the nearest limit |
| `solo_exit_enabled` | Whether leaving alone is allowed. `false` disables leaving alone so only a co-signed release can end protection | Allowed (`true`) | Boolean. Any non-boolean value prevents reading the policy |
| `solo_exit_without_server` | Whether a device may finish an exit without server receipts after 30 days of running time (`ExitWay::WithoutServer`) | Disabled (`false`) | Boolean. Opt-in. Refused by `check_policy_limits` if `solo_exit_enabled` is `false`; a device ignores it whenever `solo_exit_enabled` is `false` |

| `exit_wait_days` | Signing and storing | What a device counts (when enabled) |
| --- | --- | --- |
| Not there, or `null` | Accepted | 14 days |
| 14 to 365 | Accepted | That many days |
| 0 to 13 | Refused | 14 days |
| 366 or more | Refused | 365 days |
| Anything else, such as `-1`, `14.5` or `"never"` | Refused | Nothing: the policy cannot be read, so the device keeps the rules that it has |

- **No wait gives less than 14 days.** `SoloExitPolicy::from_policy` and `exit_wait_secs` in
  `crates/vigil-core/src/solo_exit.rs` are the single source of truth for reading these fields. A device does not refuse
  a signed policy for a number outside the limits or a contradictory `solo_exit_without_server`, because its other rules
  would be lost with it: it clamps `exit_wait_days` and treats `solo_exit_enabled: false` as disabling offline exit too.
- **Bounds.** `check_policy_limits` refuses `exit_wait_days` outside 14 to 365, and refuses `solo_exit_without_server:
  true` when `solo_exit_enabled` is `false`. The server answers 400, `vigilctl sign-policy` will not sign it, and the
  console neither edits nor renews rules that have it.
- **Comparison.** Turning `solo_exit_enabled` off tightens; turning it on loosens. When enabled in both policies, a
  longer wait counts as tighter and a shorter one as looser (no value and 14 are the same). Turning
  `solo_exit_without_server` on loosens; turning it off tightens.

Each field is left out of the payload when it is not set, so a policy without them keeps its bytes, hash and signature.
A client older than the fields accepts the policy under the same prefix and ignores them. That is safe because such a
client cannot let anybody leave alone. The first client that does has to know all three fields.

**Upgrade order:** the server, then `vigilctl`. A `vigilctl` from before the fields warns that it does not know them,
and signs the policy without them. An older server stores the policy without checking them, and its comparison only says
that it does not know the settings.

### App limits

`apps.limits` is an optional list of `AppLimit`s. It is left out of the payload when empty, so a policy
without limits is written, hashed and signed exactly as before the field existed. A client older than the
field ignores it. The Linux daemon measures and reports limits, and [closes the apps](./platforms.md#closing-apps-on-linux) of
strict ones if the helper for that is set up. The Android app enforces
strict limits for named apps and the category `gambling`
([hours](./platforms.md#blocked-hours-on-android), [budgets](./platforms.md#daily-budgets-on-android), [opens and cool-downs](./platforms.md#opens-and-cool-downs-on-android)).

| Field | Content |
| --- | --- |
| `id` | Unique within the policy: 1 to 64 letters, digits, `-` or `_` |
| `apps` | 1 to 64 app IDs (the format of [usage](#usage) reports) or `category:<name>` with a known app category. Their usage counts together |
| `daily_budget_minutes` | Optional, 1 to 1440 foreground minutes per local day |
| `blocked_schedules` | Optional, up to 16 windows of `days`, `block_start_local` and `block_end_local` (`HH:MM`, may wrap past midnight) |
| `max_opens_per_day` | Optional, 1 to 1000 sessions per local day |
| `cool_down_minutes` | Optional, 1 to 1440 minutes after a session ends before the apps open again |
| `include_websites` | Optional, `false` by default. Time on websites of the listed categories counts toward `daily_budget_minutes` too. The other rules stay about apps |
| `mode` | `strict` (default) blocks once a rule is reached; `soft` only warns |

`include_websites` needs a daily budget and a `category:` entry. A limit that covers the browser itself does not count
websites on top, because all of its time counts already, once. That holds with and without `include_websites`. Where the device
cannot tell which app is in front and only the browser extension says that a browser is, a limit on `category:browsers`
counts that time. A limit that names one browser does not, because the extension does not say which one it is. A client older than the field counts apps only, and
so does every limit that was signed without it.

A limit sets at least one rule, and a policy holds at most 64 limits. `check_policy_limits` in
`crates/vigil-core/src/app_limits.rs` holds these bounds. The server refuses a policy outside them with 400,
and `vigilctl sign-policy` will not sign one.

`PolicyEvaluator::evaluate_app_with_usage` checks limits after grants, `apps.deny` and curfews, with the
usage the device counted today for each limit. A strict limit that is reached denies with
`LimitReached`, and a soft one allows with that reason so the device can warn. When the device cannot
count usage or does not know the local time, a rule that needs it is reported as reached with the kind
`unknown`, never as unmet. A curfew that covers the app counts as in force then, unless it blocks no minute of the week, and the reason is
`CurfewTimeUnknown` and not `ScheduleCurfew`. When the clock is tampered with and `fail_closed_on_clock_tamper` is set,
every limit covering the app denies.

`PolicyEvaluator::app_time_left` (`crates/vigil-core/src/app_time.rs`) says how long the app in front may go on: until a
strict budget is used up, a curfew or blocked hours begin, or a grant ends, whichever counts first. It looks 24 hours
ahead. `is_never_closed` (`crates/vigil-core/src/never_closed.rs`) lists the desktops, session managers, sign-in and
lock screens, assistive programs, input methods, password prompts and terminals that no limit may close. The Linux daemon and
[its helper that ends programs](./platforms.md#the-helper-that-ends-programs) use the list. The daemon uses the time left
for [the warning before an app closes](./platforms.md#before-and-after).

`evaluate_websites_with_usage` decides about websites. It looks only at the budgets that include them, and of the
grants only one that pauses filtering lifts them, because the device does not know which website it is.

The starter profiles each limit social and video apps and websites: `standard` to 120 minutes a day in soft mode,
`strict` to 60 minutes, 20 opens and a 15-minute cool-down, and `focus` to 90 minutes with a 10-minute
cool-down. The apps are those that the client [recognises](./platforms.md#apps-the-daemon-recognises).

The Linux daemon applies limits to app sessions (`crates/vigil-daemon/src/app_limits.rs`). Opens and the cool-down
are checked when an app opens. The daily budget, blocked hours and grants are checked again while it runs. A
session that is denied goes on, and counts, until the app leaves the foreground or [is closed](./platforms.md#closing-apps-on-linux). A day starts at local midnight, and a day earlier than the one counted,
as after a change of time zone, keeps the counts. Only time that the server confirmed since the daemon started
[begins a new day](./platforms.md#app-limits-before-the-server-confirms-the-time). [Platforms](./platforms.md#policy-sections-by-client) says
what feeds it.

### Unlisted sites

`unlisted_sites` is an optional section that blocks every site that is neither known nor approved (#281). **Only the
Linux daemon enforces it, with the browser extension for pages.** `vigilctl sign-policy` signs it, and the server
[stores it only if every device that would get it is known to enforce it](./server.md#rules-that-block-unlisted-sites).
The C ABI refuses it and keeps the rules it has. [Platforms](./platforms.md#unlisted-sites) says what the daemon does with it, and what [the extension does](./platforms.md#unlisted-sites-in-the-browser).

| Field | Meaning | Bounds |
| --- | --- | --- |
| `mode` | `known_sites`: sites on the list of known sites and those in `domains.allow` open. `approved_only`: only those in `domains.allow` | Required. A policy with another value cannot be read |
| `list_sha256` | Digest of the list of known sites and helper hosts | Required, exactly 64 hex digits in lowercase |
| `starts_at` | When blocking starts, in Unix seconds. Without it, at once | Optional, at most 14 days after `not_before` |
| `part_hosts` | Hosts that only deliver parts of other sites, and never open as a page | Optional, up to 500 |
| `step_hosts` | Hosts that open as a step of another site, such as sign-in | Optional, up to 500 |

A helper host is a full name in lowercase, without a wildcard, and is named only once in both lists together. A policy
with the section takes at most 400,000 bytes. `check_unlisted_sites` in `crates/vigil-core/src/unlisted_sites.rs` holds
these bounds. Unlike those of app limits, they are part of verifying the policy, so a device checks them too. They
depend on nothing that a release changes, and must never get stricter, so that a signed policy stays valid. Whoever signs
or publishes has to keep to one more rule, in `check_policy_limits`: a helper host is a name that a public website can
have, and not one such as `printer.lan` or `co.uk`.

#### Order with unlisted sites

With the section, `PolicyEvaluator` goes on after step 4 like this:

1. If the policy relies on a category list that cannot be used, everything is blocked except places to get help.
2. A name that SafeSearch answers with, such as `forcesafesearch.google.com`, is allowed (`HelperHost`) if the policy
   makes SafeSearch give that answer for a domain that is itself open, by a grant, an approval or the list of known
   sites. Otherwise it goes on to 4 or 7, whatever the list says about it.
3. A name in the built-in starter set is allowed (`crates/vigil-core/src/starter_sites.rs`): time, certificate checks,
   system updates and places to get help.
4. If the list that `list_sha256` names cannot be used, the rest is blocked (`KnownSitesMissing`).
5. A host that the list has as `page-part`, `page-step` or `system`, or that `part_hosts` or `step_hosts` names, is
   allowed (`HelperHost`). It is not meant to open as a page. That holds also if the list has the name as a site too.
6. With `known_sites`, a name that the list has as `known-site` is allowed (`KnownSite`).
7. Everything else is blocked (`NotListed`).

Until `starts_at`, what 7 would block is allowed as `LearningWeek`, and what 4 would block is allowed with the same
reason, `KnownSitesMissing`, so that the missing list is still reported. A clock that is not trusted, or a time before
`not_before`, counts as after `starts_at`. An alias (CNAME) that an allowed name leads to is checked by the grants, the
denials, the denied categories and 1, but never blocked by 4 or 7. A caller hands over the list of known sites with
`PolicyEvaluator::set_known_sites`, which refuses one with another digest. A caller that hands over none gets "blocked".

#### What a page may do

The DNS filter cannot tell whether somebody opened a host or a page loaded it, so it answers for every helper host.
`PolicyEvaluator::page_host` decides whether a host may be the address of a page, for a browser that can ask:

| Answer | When | As a page |
| --- | --- | --- |
| `site` | Allowed as anything but a helper host, or before `starts_at` | Opens |
| `step` | A helper host in `step_hosts`, or `page-step` on the list and nothing else that helps | Opens only as a step of a site that is open |
| `part` | Every other helper host | Never opens |
| `denied` | Blocked by its name or a denied category | Never opens |
| `not_listed` | Step 7 above | Never opens |
| `list_missing` | Step 1 or 4 above | Never opens |

`part_hosts` and `step_hosts` count before the list here, because the ally signed them for this person. An address made
of numbers is on no list. Without the section there is no answer.

The Linux daemon answers this for the browser extension over [their local socket](./platforms.md#unlisted-sites). The
extension sends `{ "host": "img.example" }` and gets `{ "host": "img.example", "page": "part" }`, with `null` for no
answer. It may ask only after a message with `"answers_hosts": true`, because an older daemon ends the connection over a
message that it does not know, or over a name of more than 253 bytes. The answer is not signed. It may be a reason to block a page, and never one to open a page
that something else blocks.

#### Signing it

A client from before the section would accept a signature under `v1` and ignore the section, and so allow every site.
Therefore:

- A policy with the section is signed under `exokomodo-vigil:policy:v2\n`, which such a client refuses. One without it
  is signed under `v1` and keeps its bytes, hash and signature.
- A `v1` policy with the section and a `v2` policy without it are refused. So is a section that is `null`.
- `verify_policy` refuses both kinds of policy with the section. Only a caller that enforces it may use
  `verify_policy_with_unlisted_sites`. On a device, only the Linux daemon does. The server and `vigilctl verify-policy` use
  it too, because they enforce nothing. The extension has the same check in `browser-ext/src/grants.ts`.
- A device that enforces the section sends `"enforces_unlisted_sites": true` when it enrolls. Without it, the server
  refuses to enroll a device whose first policy would have the section, because the device would refuse the policy and
  filter almost nothing. Only the Linux daemon sends it.
- A field inside the section that a client does not know is ignored. A later field that has to be enforced needs
  another way to keep older clients out.

**Upgrade order:** the server, then the daemon and the extension, then whatever signs. Upgrade `vigilctl` before anybody
writes the section into a policy file. One from before the section ignores it, and signs a plain `v1` policy that allows
every unlisted site and that every client accepts.

### Anti-rollback

`PolicyVersionGuard::verify_and_apply` in `crates/vigil-core/src/crypto.rs` rejects:

- a version lower than the last applied one,
- the same version with a different payload hash,
- a policy outside its validity window,
- a policy that names another user, or another device.

A device passes its own IDs as the `PolicyTarget`. The user ID comes from the enrollment response. A state file from
before the daemon saved it has none, and then the first policy that is applied sets it. If the saved policy itself
names another device, the daemon reports it and enforces it only until a policy for this device arrives.

The daemon reports a rollback as a `POLICY_ROLLBACK_ATTEMPT` event. Every other policy that it refuses is reported
once as the same kind, with the reason `policy_for_another_device` or `policy_not_applied`, except one outside its
validity window. It saves
the policy in force, so the version floor survives a restart. The other clients hold the guard in memory.

The server also refuses to store a version that is not higher than the latest with the same signing key for the same
user and device (`insert_policy` in `crates/vigil-server/src/db.rs`).

A version may be a counter, a date or a time. As hardening, the server and `vigilctl sign-policy` refuse one that is
far above the last: it may be at most 1,000,000 above the highest version so far, or above 100,000,000,000,000 if that is
higher (`check_policy_version_step` in `crates/vigil-core/src/policy_version.rs`). The server takes the highest version
that the same key signed for the user or any of their devices. `vigilctl` takes the one named with `--replaces`. A device
does not check this.

## Grants

The payload is an `UnlockGrant` (`crates/vigil-core/src/policy.rs`): a grant ID, the device ID, the
issuing moderator, a scope, a reason, `not_before`, `expires_at` and `single_use`.

| Scope | Effect in code |
| --- | --- |
| `allow_domain` | Allows one domain pattern |
| `allow_app` | Lifts the deny list, the curfews and the limits for one app, named by its exact ID. On Linux a [long name is cut](./platforms.md#names-of-apps-on-linux). A limit on time on websites stays. Only the Linux daemon [reads it](./platforms.md#closing-apps-on-linux) |
| `captive_portal_bypass` | Allows all domains while active |
| `pause_filtering` | Allows all domains while active |
| `travel_window` | Raises the grace of the [dead-man's switch](./server.md#dead-mans-switch) on the server to 24 hours |
| `unenroll` | None any more. The server and the daemon refuse it. [A release](#releases) needs several signatures |

In the daemon, known DNS-over-HTTPS and iCloud Private Relay names, and those of the VPN in Opera, are
checked before grants, so they stay blocked during a pause. The firewall rules also stay in place, and the
device goes on sending heartbeats and events. The server [records how long](./server.md#pauses-and-travel-windows) pauses and travel windows lasted.

A device fetches active grants from `GET /api/v1/grants/active` when a heartbeat response lists
pending grant IDs. It verifies each one against the pinned moderator key and skips those for another
device. A grant that it cannot verify or read, such as one with a scope from a newer version, does not affect
the others. The daemon reports it once, as a `POLICY_ROLLBACK_ATTEMPT` with the reason `grant_not_applied`,
because no event kind says exactly that. The metadata tells whether the moderator signed it, and has the SHA-256 of the
payload as received (`grant_payload_sha256`), so that the server can tell
[which grant was refused](./server.md#whether-the-device-has-the-grant). A policy that cannot
be applied does not hold back the grants either.

The server has a `revoked_at` column, but no route sets it.

The message format has no maximum lifetime, and a device does not apply one. The server
[refuses grants that last too long](./server.md#lifetimes-a-moderator-can-choose).

### Single-use grants

What one use is depends on the scope. `crates/vigil-core/src/grant_use.rs` defines it.

| Scope | One use | What `single_use` changes |
| --- | --- | --- |
| `allow_domain` | Begins with the first lookup, or page in the browser extension, that would be blocked without the grant. Lasts one hour, or until `expires_at` if that is sooner | Without it, the domain is open until `expires_at` |
| `allow_app` | The same, from the first launch that would be blocked | Nothing today, because no client checks app launches |
| `pause_filtering`, `captive_portal_bypass` | One stretch, from when the device has the grant until `expires_at` | Nothing. The signer sets the length |
| `travel_window` | The validity window, which the server reads. The device does nothing with it | Nothing |
| `unenroll` | None. No device applies a grant with this scope | Nothing |

Lookups during a use are not counted, because one page causes many. A lookup that the policy or another grant
allows does not begin a use.

The Linux daemon enforces this without the server. It saves the end of a use, by grant ID, in its state file
before it answers the lookup. If it cannot save, the domain stays blocked. The end is fixed: neither a grant that
the server relays again nor a restart moves it, and a grant ID whose use is over never works again on that device.
Only a [clock that was ahead](#server-time-anchor) can bring it forward.
The daemon reads trusted time at each heartbeat attempt, so the hour can be off by the time between two of them. The
same is true of `expires_at`. The server relays a grant until it expires, whether it was used or not.

The browser extension keeps the end of a use as well, and saves it before it opens the page. When it begins one, it
tells the daemon the end, which then holds for the whole device, also if the daemon hears of it late. A page of
search results whose pictures are hidden is not blocked, so it begins no use. The daemon tells the extension the ends that it has
saved, and the extension takes the earlier one. Neither can make the other's hour longer.

In the C ABI, the functions that decide on traffic take the saved uses. If something is blocked that an unused grant would
open, they name that grant. `vigil_ffi_begin_grant_use` begins its use and returns the record to save. The Android app does
that. The Apple shims pass no grants.

## Key check-up

A moderator [proves that they have their key](./trust-and-keys.md#key-check-ups) by signing a challenge from the server.
`KeyCheckChallenge` in `crates/vigil-core/src/key_check.rs` is the payload:

| Field | Meaning |
| --- | --- |
| `challenge_id` | Random identifier |
| `moderator_id` | Account of the moderator |
| `moderator_key_id` | The key to prove. `vigilctl prove-key` signs with no other |
| `server_pk_b64` | Public key of the server that asks |
| `issued_at`, `expires_at` | Unix seconds. The server no longer accepts the answer at `expires_at` |

The text form is `vigil_key_check_v1_` followed by the canonical payload in unpadded base64url. The signature is
detached, in the same encoding. Its prefix is used for nothing else, so it cannot stand for a policy, a grant or a
release. The server builds the payload again from its own record, so an answer counts only for the holder, server and
time that it asked for. Devices never see this message.

## Device request signing

Every device request after enrollment carries three headers:

| Header | Content |
| --- | --- |
| `X-Device-Id` | The enrolled device ID |
| `X-Device-Timestamp` | Unix seconds |
| `X-Device-Signature` | Signature over the message below |

After the prefix, the message is the uppercase method, the path, the timestamp and the lowercase hex
SHA-256 of the body, separated by newlines. See `sign_device_request` in
`crates/vigil-core/src/protocol.rs`.

The server looks up the device's public key, verifies the signature and rejects timestamps more than
15 minutes from its own clock (`authenticate_device_request` in `crates/vigil-server/src/api.rs`).

Enrollment is the exception: it is authorized by a single-use token instead.

### Asking an ally to get in touch

A device can send a check-in for its user that asks the ally to get in touch (`crates/vigil-core/src/ally_request.rs`).
It is a signed device request to `POST /api/v1/user/{user_id}/check-ins`:

```json
{
  "mood": "tempted",
  "note": "Please get in touch with me. (A fixed message, sent with a button on my device.)",
  "asked": { "id": "0123456789abcdef0123456789abcdef", "at": 1797600000 }
}
```

The mood and the sentence are fixed, and the server refuses any other with a `400`. So the message cannot say which page,
search or site there was. `id` is 32 random hexadecimal digits in lowercase. `at` is when the person pressed the button, by
the trusted time of the device. A time after the server's own counts as the server's.

A device that got no answer sends the same message again, with a new signature and the same `id` and `at`. The server then
answers `200` in place of `201`, with the first record, and there is no second check-in, audit entry or alert. An `id` counts
for one device only.

The Linux daemon is the only sender. It keeps a request in its state before it says that it did, sends it at once if it can,
and otherwise after the next heartbeat that the server acknowledges, which then comes within a minute. An account of the
computer can ask once in 30 minutes, and at most five of its requests wait. Nothing that waits is dropped. A request that the
server refused counts as `refused`, not as sent, and is tried again once a day, because each attempt counts towards the check-ins
that the person can write in an hour.

The browser extension can ask for it over [the local socket](./platforms.md#linux), once a message of the daemon had
`"asks_ally": true`:

| The extension sends | Meaning |
| --- | --- |
| `{ "ally": "ask" }` | The person pressed the button |
| `{ "ally": "status" }` | What became of the last request of this account |

The answer to both is `{ "ally": { "state": "waiting", "asked_at": 1797600000, "is_new": true } }`. Only the connection that
asked gets it. `is_new` is `false` if this question made no new request, because there was one a short while ago.

| `state` | Meaning |
| --- | --- |
| `none` | This account has asked for nothing in the last day |
| `waiting` | The server does not have it yet. It is sent later |
| `sent` | The server has it. That does not say that the ally read it. They get an [alert](./server.md#alerts) at `WARN`, but may have no channel, or one with a higher level |
| `refused` | The server does not take it, so no ally sees it |
| `unavailable` | This device cannot send it now, and keeps nothing |

`vigil-daemon show-notices` asks over [the socket for notices](./platforms.md#asking-the-ally-after-an-app-was-closed). It writes
`{ "ally": "ask" }` or `{ "ally": "status" }`, ends its side of the connection, and gets the value of `ally` above as the
answer. Whoever writes nothing gets the notices, as before. A notice of the kind `closed` has `"asks_ally": true` if a press
would make a new request. An older `show-notices` ignores that, and an older daemon never says it.

**Old and new versions.** An older server would ignore `asked` and store each repetition as a new check-in. The daemon
therefore sends nothing until a heartbeat response had `"reads_ally_requests": true`, and says `"asks_ally": false` until then.
An older daemon ends the connection over the question, so an extension asks only after `"asks_ally": true`. An extension that
does not know that field ignores it, and never gets the answer. Upgrade the server first, then the daemon and the extension in
any order.

The answers do not say which question they are for, so an extension sends the next question only after the answer to the last
one. [The block page](./platforms.md#asking-the-ally-from-the-block-page) has the button.

### Asking an ally for a site from the browser

The Linux daemon can also send an [access request](./server.md#asking-for-access) for a site that is blocked because it
is `not_listed`. To the server it is the same signed `POST /access-requests` as from any device. Only the messages on
[the local socket](./platforms.md#linux) are its own. A message of the daemon has `"asks_sites": true` if the account at
the other end may ask, and the extension may then send:

| The extension sends | Meaning |
| --- | --- |
| `{ "ask_site": { "host": "www.shop.example", "reason": "For work" } }` | The person pressed the button |
| `{ "site_status": "www.shop.example" }` | What became of the last request of this account for that site |

The answer to both is `{ "asked_site": { "state": "sent", "site": "*.shop.example", "asked_at": 1797600000, "is_new":
true } }`, and only the connection that asked gets it. `site` is what is asked for: the host without a leading `www.`
and everything under it, or the exact host if anybody can have a site under it. `is_new` is `false` if this question
made no request.

| `state` | Meaning |
| --- | --- |
| `none` | Nobody asked for this site in the last day |
| `waiting` | The server does not have it yet. It is sent later |
| `sent` | The server has it. `decision` says what the ally answered, as far as the daemon can tell |
| `refused` | The server does not take it, so no ally sees it. It is not tried again by itself |
| `too_many` | There were 10 in the last hour, 10 wait, or the server has no room for another. Nothing is kept |
| `bad_reason` | The reason is empty, longer than 500 characters or holds a signing key. Nothing is kept |
| `not_askable` | The host is not blocked for being unlisted, is not the name of a website, or belongs to a site that is denied. Nothing is kept |
| `unavailable` | This device cannot send it now, or not for this account. Nothing is kept |

The daemon decides all of this itself, whatever the extension says. It asks for 30 days, the longest that a grant may
last, and the ally can give less. A request that is `waiting` or `sent` is not made again for a day. The request opens
nothing: only a grant or a policy that the ally signed does.

A request without an answer from the server may have arrived. Before the daemon sends it again, after the next heartbeat
that the server acknowledged, it reads the requests that the server has for the device, so that the ally does not get
one twice.

The answer also has `decision`, `opens_at` and `open_until`, which are `null` except in the answer to `site_status` for a
request that is `sent`. For that the daemon reads the same list of the server, `GET /access-requests` as the device, at most
every 15 seconds, and finds the newest request there for the same scope and time, asked for at most 2 minutes before the
first try. How it stands comes from `show_requests` in `vigil-core` (`src/access_request.rs`), with the grants that the
daemon has verified:

| `decision` | Meaning |
| --- | --- |
| `waiting` | Nobody has answered it |
| `approved` | The daemon has verified the grant that the ally signed for it, and that has not ended. `open_until` is when it ends, and `opens_at` when it begins, if it has not begun |
| `approval_missing` | The server says that the ally approved it, and the daemon does not have a grant with that ID that it could verify. Nothing is open. The next heartbeat comes within a minute, because it fetches the grant |
| `refused` | The server says that the ally refused it. The server keeps no reason of the ally, so there is none to say |
| `expired` | The server says that nobody answered it in time |
| `over` | The approval is over |
| `unknown` | The server was not reached, does not list it among the 20 latest requests of the device, or the clock cannot be trusted |

Once the ally approved a site, it is not unlisted any more. The daemon still answers `site_status` for it, if this account
asked for it in the last day. An extension opens the site only with a grant that it [verified itself](#what-a-page-may-do).

**Old and new versions.** An older daemon ends the connection over the question, so an extension asks only after
`"asks_sites": true`. An older extension ignores that field, and the fields that it does not know in the answer. An older
daemon leaves out `decision`, and the extension then says that it cannot tell what the ally answered. The server needs
nothing new.

## Heartbeats

`POST /api/v1/heartbeat` carries a `SignedHeartbeat` (`crates/vigil-core/src/protocol.rs`). It is
signed twice: once as a heartbeat payload and once as a device request.

| Field | Meaning |
| --- | --- |
| `device_id` | Must match the authenticated device |
| `seq` | Must be greater than the last accepted value |
| `device_unix_ts` | Device wall clock |
| `monotonic_uptime_sec` | In the daemon, seconds since the daemon process started |
| `active_policy_version`, `active_policy_sha256` | The policy being enforced |
| `platform`, `os_version`, `client_version` | Client description |
| `protection_tier` | `TIER_0_NETWORK_ONLY`, `TIER_1_STANDARD` or `TIER_2_HARDENED` |
| `health_flags` | DNS proxy, network filter, owner/MDM, clock, and local AI state |
| `counters_since_last` | `dns_queries_total`, `dns_blocked`, `sni_blocked`, `bypass_attempts_blocked` |
| `events` | Tamper and audit events since the last heartbeat |
| `usage` | Optional: [time spent in apps](#usage), and limit events. The daemon on Linux and macOS and the Android app send it |
| `one_use_grants` | Optional: [whether grants for one use were used](#uses-of-grants). The Linux daemon and the Android app send it |
| `solo_exit` | Optional: [how far the latest exit of a person who leaves alone is](#what-a-heartbeat-says-about-an-exit). The Linux daemon would send it, but nobody can start an exit yet |

### Events

Each event has an ID, a timestamp, a severity, a kind and free-form JSON metadata. Kinds and
severities are defined in `crates/vigil-core/src/antibypass.rs`. A device chooses all five, so the server
applies `TamperEventKind::report_rule` to what it receives:

| Lowest severity | Kinds |
| --- | --- |
| `INFO` | `BYPASS_QUIC_ATTEMPT`, `BROWSERS_COVERED`, `CATEGORIES_CHECKED`, `APP_LIMITS_ENFORCED`, `DENIED_APP_OPENED`, `APPS_BLOCKED`, `UNNAMED_CONNECTIONS`, `CLEAN_UNENROLL` |
| `WARN` | `BYPASS_DOH_ATTEMPT`, `UNAUTHORIZED_BROWSER_LAUNCHED`, `BROWSER_NOT_COVERED`, `CATEGORY_NOT_BLOCKED`, `APP_LIMIT_NOT_ENFORCED`, `APP_NOT_BLOCKED`, `USAGE_NOT_MEASURED`, `OFFLINE_UNLOCK_USED`, `LOCAL_AI_FLAGGED` |
| `HIGH_TAMPER` | `UNINSTALL_ATTEMPT`, `MDM_PROFILE_REMOVED`, `VPN_LOCKDOWN_REVOKED`, `OTHER_PROFILE_FOUND`, `ACCESSIBILITY_REVOKED`, `FIREWALL_RULE_TAMPER`, `DAEMON_KILLED_RESTARTED`, `SAFE_MODE_BOOT`, `CLOCK_TAMPER`, `POLICY_ROLLBACK_ATTEMPT`, `DENIED_APP_NOT_CLOSED`, `BYPASS_VPN_ATTEMPT`, `BYPASS_DNS_ATTEMPT` |
| Not accepted from a device | `CRITICAL_DEADMAN`, `GATEWAY_WITNESS_MISSING`, `JOURNAL_CHAIN_BROKEN`, `CLOSED_SETUP_REPORTED`, `PROTECTION_TIER_LOWERED`, `EXIT_NOTICE_MISMATCH` |

A lower severity is raised to the one in the table, and a higher one is kept. An event ID has to be unique
for the device. Sending the same event again under its ID is safe, and is how a client should retry. Metadata must
not contain [image data](../no-image-data.md), which the server removes. What the server records for anything
else is in [server.md](./server.md#reported-events).

**Upgrade the server before the clients.** A newer client can report kinds that an older server does not know. The
server then keeps the heartbeat and the other events, stores the unknown one under the kind it received at
`HIGH_TAMPER` or above, and alerts. It accepts names of up to 64 uppercase letters, digits and underscores. What
the event means is lost until the server is upgraded, and every one of them alerts. Three things still refuse
the whole heartbeat, so that the device ends up as `missing`:

- a server from before this rule, for any unknown kind,
- an unknown severity,
- an unknown field in a heartbeat whose event kinds are all known and that has no `usage`.

### Browsers

The Linux daemon reports [the browsers without Vigil's settings](./platforms.md#browsers-that-are-not-covered)
with `BROWSER_NOT_COVERED` when there is a new or different problem, and with `BROWSERS_COVERED` when there are only
fewer or none. The metadata of both is a `BrowserReport` (`crates/vigil-core/src/browsers.rs`):

| Field | Values |
| --- | --- |
| `not_covered` | Every browser that is not covered now, with `settings_missing`, `settings_changed`, `not_supported`, `unverified_package`, `version_too_old`, `extension_missing` or `unknown` |
| `resolved` | Those that the last report had and this one does not, with `settings_in_place`, `removed`, `extension_connected` or `extension_not_checked`. Left out if there are none. A browser that was `unknown` and is not there now is not listed |
| `extension` | [The Vigil extension](./platforms.md#browsers-without-the-extension) in each installed browser that it can be set up in: `connected`, `missing`, `not_seen` or `unknown`. Left out if the device does not look for it |
| `unknown_sites` | The same browsers, and whether they [hide pictures on unknown sites](#hiding-pictures-on-unknown-sites). `followed`: every connection of its extension said so when it ran last. `not_followed`: the extension was connected for a minute without saying so. `unknown`: neither was seen. Left out if the policy in force hides none, or if `extension` is left out. A server from before the field ignores it |

The server says that it reads these reports with `reads_browser_reports` in every heartbeat response, and the daemon
sends none before that. `reads_extension_reports` says the same about the extension, and until then the daemon says
nothing about that. `reads_browser_versions` says it about `version_too_old`, which an older server gets as `unknown`. After a
start, the daemon repeats what it reported last about versions until the first answer. An older server would take a journal with an event kind it does not know for a broken one.

### Denied categories

The Linux daemon and the Android app report [whether the categories that the policy denies are blocked](./platforms.md#category-lists):
`CATEGORY_NOT_BLOCKED` if at least one is not, or if its list lacks well-known sites, and `CATEGORIES_CHECKED` otherwise. The metadata of both is a
`CategoryReport` (`crates/vigil-core/src/categories.rs`):

| Field | Values |
| --- | --- |
| `policy_version` | The version of the policy that was checked |
| `list` | `not_named` if the policy names no list, or denies nothing. `in_use` if the device uses the list that the policy names. `unusable` if it cannot |
| `not_blocked` | The denied categories that nothing blocks, in lowercase. Empty with `unusable`, when nobody knows |
| `incomplete` | The other denied categories for which the list lacks at least one [well-known site](./platforms.md#category-lists). Left out if no list is in use, and by a daemon from before the field. A server from before the field ignores it |

A device sends none before a heartbeat response had `reads_category_reports`, for the reason given under
[Browsers](#browsers).

### Whether app limits are enforced

A device can say whether it enforces the strict [app limits](#app-limits) and curfews of its policy:
`APP_LIMIT_NOT_ENFORCED` if it could not, and `APP_LIMITS_ENFORCED` once it can. The [Linux daemon](platforms.md#linux) and
the [Android app](platforms.md#daily-budgets-on-android) send them. The metadata of both is an `AppLimitReport` (`crates/vigil-core/src/limit_reports.rs`):

| Field | Values |
| --- | --- |
| `policy_version` | The version of the policy that the report is about |
| `limit_id` | The ID of the limit or curfew, or `apps.deny` for [the denied apps](#closing-denied-apps), an ID that no limit can have. Left out if the problem was found before one applied. No field names an app |
| `problem` | `helper_missing`, `no_answer`, `refused`, `still_running` or `foreground_unknown`. Always there in `APP_LIMIT_NOT_ENFORCED`, and never in the other |

A report that does not fit its kind counts as unreadable. The server says that it reads these reports with
`reads_limit_reports` in every heartbeat response. A client must send none before that, for the reason given under
[Browsers](#browsers).

### What became of a denied app

A device that [closes denied apps](#closing-denied-apps) says which one was open and what it did about it. Only [the Linux
daemon](./platforms.md#denied-apps-on-linux) does. The metadata is a `DeniedAppReport` (`crates/vigil-core/src/limit_reports.rs`):

| Field | Values |
| --- | --- |
| `policy_version` | The version of the policy that denies the app |
| `app` | The app, as the ally named it in `apps.deny`. No other app is ever named |
| `times_closed`, `times_not_closed` | How often the device closed it on this local day so far, and how often it could not |
| `first_ts`, `last_ts` | When the first and the last of these were |
| `problem` | Why it could not be closed, as in [the report about limits](#whether-app-limits-are-enforced). Always there in `DENIED_APP_NOT_CLOSED`, and never in the other |

| Kind | Severity | When |
| --- | --- | --- |
| `DENIED_APP_OPENED` | `WARN` | The device closed the app for the first time on this day |
| `DENIED_APP_OPENED` | `INFO` | New counts for the same app and day. They reach only channels set to that level |
| `DENIED_APP_NOT_CLOSED` | `HIGH_TAMPER` | The device could not close the app, for the first time on this day |

In spite of its name, `DENIED_APP_OPENED` does not say that somebody opened the app after the rules arrived. It may have run
already, and the metadata does not say which it was.

The counts are totals, so the latest report for an app and a day has all of them. The alert names no app. The console does.

The server says that it knows these kinds with `reads_denied_app_reports` in every heartbeat response. A client must send
none before that, for the reason given under [Browsers](#browsers).

### Blocked apps

The Android app reports whether it blocks [the apps that the policy blocks now](./platforms.md#blocked-apps-on-android):
`APP_NOT_BLOCKED` if at least one that is installed can be opened, or if it could not find out, and `APPS_BLOCKED` otherwise. The
metadata of both is an `AppBlockReport` (`crates/vigil-core/src/app_blocks.rs`). It has no field for an app:

| Field | Values |
| --- | --- |
| `policy_version` | The version of the policy that the report is about |
| `blocked` | The kinds of rule for which an installed app is blocked: `gambling` for Vigil's list of gambling apps, `named` for apps that the policy names |
| `not_blocked` | The same for installed apps that can be opened, although the policy blocks them and no grant opens them |

- **Both lists are left out if the phone could not find out**, which is not the same as empty. That is also so if it did not know
  [what hour it is](./platforms.md#blocked-hours-on-android), and an app with blocked hours is installed, or could not read the time in
  apps for [a limit on use](./platforms.md#daily-budgets-on-android).
- `APPS_BLOCKED` with two empty lists says that no such app is installed, that a grant opens it, that it is outside its blocked hours, or
  that no limit on its use is reached.
- The app sends a report when the policy has a new version or the answer changes, and not with each heartbeat. So
  there is one when blocked hours begin and one when they end, if such an app is installed, and the same for a used up budget, for the opens of a day, for each cool-down and for the new day. If somebody
  else opened an app that Vigil had blocked, it sends one report about that and one after it blocked the app again. It sends
  none while the policy blocks no app at any hour.
- A report that does not fit its kind counts as unreadable.

Upgrade the server before the app. The app does not ask whether the server knows these kinds. An older one stores both as an
[unknown kind](#events) and alerts, also about `APPS_BLOCKED`, and keeps the heartbeat and the other events. The release 0.2.0
is older than that rule and refuses the whole heartbeat.

### Usage that is not measured

The Android app reports `USAGE_NOT_MEASURED` when it cannot measure [time in apps](./platforms.md#android), once for each
reason. The metadata has the reason as `problem` (`UsageProblemReport` in `crates/vigil-core/src/android_usage.rs`) and names no app:

| `problem` | Meaning | Severity |
| --- | --- | --- |
| `access_missing` | The user has not given usage access | `WARN` |
| `access_removed` | There was access, and it was taken away | `HIGH_TAMPER` |
| `not_readable` | Android gave no answer, or the app failed | `WARN` |
| `record_lost` | What was measured and not sent yet cannot be read any more | `HIGH_TAMPER` |

No event says that it works again. The hours in [`usage`](#usage) do. The app does not ask whether the server knows this kind. An
older one stores it as an [unknown kind](#events) and alerts.

### Uses of grants

`one_use_grants` names the [grants for one use](#single-use-grants) that the device holds, by ID. Each has the time at which
its use ends, or `null` if the use has not begun:

```json
"one_use_grants": { "grt_a": 1797536400, "grt_b": null }
```

It says nothing else, such as what was opened, how often, or by which program. A device has to name a grant for it to count
as not used. A grant that is left out is unknown. The server reads at most 100, and only for grants that are for this
device and for which `records_use` holds. An end outside the grant's times counts as the nearest time inside.

An older server refuses a heartbeat with this field. A device therefore sends it only if the server's last answer had
`"reads_grant_uses": true`, and not after a heartbeat that failed.

The Linux daemon and the [Android app](./platforms.md#android) name a grant from the heartbeat after the one with which they
fetched it, until the server has acknowledged a report made after the grant expired. They keep that list across restarts. The
rules are in `crates/vigil-core/src/use_reports.rs`, and the app gets them through `vigil_ffi_report_grant_uses`. On Linux,
uses that the browser extension began count too, once the extension has told the daemon.

A grant that may have been used without a record is left out until its use is known. That is so if the use could not be saved,
for a grant from before an upgrade from a version that did not keep this, and on Android also if the app could not read its list.
[The server page](./server.md#approvals-for-one-use) says who sees what.

### Other users and profiles

The Android app reports `OTHER_PROFILE_FOUND` when a phone with Device Owner locks has [a user or profile that Vigil does not
cover](./platforms.md#android), or when it could not find out. The rule is in `crates/vigil-core/src/other_profiles.rs`. The metadata
has one field, and no names, types or IDs:

| Field | Values |
| --- | --- |
| `other_profiles` | How many there are. **Left out if the device could not find out**, which does not mean none |

It is sent for those at the first check, for each rise, and once when two checks in a row fail. A lower number is not
reported, but a rise after it is. No event says that a check works again.

Upgrade the server before the app. The app does not ask whether the server knows this kind. An older one stores it as an
[unknown kind](#events) and alerts, and keeps the heartbeat and the other events. The release 0.2.0 is older than that rule and
refuses the whole heartbeat.

### Connections to addresses without a name

The Android app and the Linux daemon report `UNNAMED_CONNECTIONS` once a day, with the number of allowed connections and UDP flows to
public addresses that no DNS answer named, on [Android](./platforms.md#connections-without-a-site-name) and on
[Linux](./platforms.md#connections-that-no-lookup-explains). Some apps do this on their own, so it is `INFO`. The rule is in
`crates/vigil-core/src/unnamed_connections.rs`. The metadata has numbers only, no addresses, ports or apps:

| Field | Values |
| --- | --- |
| `connections` | How many TCP connections there were |
| `udp` | How many UDP flows there were. Calls between two phones are among them, so a high number can be harmless |
| `unreadable` | How many TCP connections to public addresses the phone ended, because nobody could read which site they were for. The Linux daemon ends none and leaves this out, and so does an app from before this number |
| `days` | The whole days that the number is for. More than 1 if the device was off when the day ended |
| `not_counted_secs` | For how many seconds of that time the device was on and could not count, if it was 300 or more. There may have been more connections then. Android does not measure it and leaves it out |

A day without any is reported with 0. **All are left out if the device could not count**, which does not mean none.

Upgrade the server before the app, for the reason given under [Other users and profiles](#other-users-and-profiles). The Linux
daemon waits for a server that says `reads_unnamed_connections` in its heartbeat response. Until then it goes on counting, and
the first report is for all those days.

### Content findings

On-device content analysis reports with the kind `LOCAL_AI_FLAGGED`. Its metadata is a `ContentFinding`
(`crates/vigil-core/src/content.rs`) and may hold nothing else:

| Field | Values |
| --- | --- |
| `category` | `adult` or `proxy-bypass`, as described in [`data/content-categories.toml`](../../data/content-categories.toml) |
| `confidence_percent` | A whole number from 0 to 100 |
| `surface` | `search`, `page`, `image` or `in_app_text` |
| `platform` | `linux`, `macos`, `windows`, `ios`, `android` or `other` |
| `domain` | The registrable domain, or left out |
| `found_at` | Unix seconds, the same as the time of the event |
| `action` | What the device did: `none`, `pause`, `delay`, `ally_prompt` or `block` |

The one client that sends them is the Linux daemon, for [what the browser extension
recognises](./platforms.md#findings-of-the-browser-extension), and only while `local_ai.enabled` of the policy in force is true. It
leaves out `domain`, and sends `search` or `page` as the surface and `block` or `none` as the action.

It has no field for text, an address, an app or an image. The event ID has to be `evt_` and 32 lowercase hex digits,
so that it cannot carry text either. The kind has one more form, which the daemon uses for
[findings its queue could not keep](#unacknowledged-events).

There is no public suffix list, so the domain is always the last two labels of the host. That never says more than
the registrable domain, and sometimes less:

- `sam.github.io` is reported as `github.io`.
- A site under a shared suffix such as `co.uk` or `com.au` is reported without a domain.
- IP addresses, names on a local network and names that are not ASCII are left out.

**What the types cannot rule out:** a client that is built to leak can still encode something in a made-up domain or
event ID. The contract guards against mistakes, not against a hostile client.

The server refuses a finding in any other form, but [records that one came](./server.md#reported-events). A finding
with a category or another value that is newer than the server counts as malformed too, so the server has to be
upgraded first. Servers up to 0.2.0 store the metadata without checking it.

### Sequence numbers

If `seq` does not increase, the server stores a `CLOCK_TAMPER` event, sets the device to
`tamper_suspected`, alerts and returns 409. Skipped numbers are accepted and recorded in the
[gap ledger](./server.md#gap-ledger).

The daemon saves the number before it sends it, so a restart never uses one twice. What happens after a
failure depends on whether the server can have stored the heartbeat:

| Failure | Next number |
| --- | --- |
| No connection, or a 4xx answer other than 408 and 409 | The same one |
| Connection lost, timeout, 5xx, 409, or an answer with a wrong signature | One higher |

The server does not recognize an exact repeat of a heartbeat, only of an event. Repeating the number after an
answer was lost would therefore be recorded as a replay.

### Unacknowledged events

The daemon forgets events, counters, usage and limit events only when a heartbeat that carried them is answered with a valid
server time signature, and its clock [accepts that time](#server-time-anchor). Until then they are sent again, with the same
event IDs, so the server stores each event once. Counters have no ID. Each time the server takes a heartbeat and its
answer is lost, they are therefore counted once more.

An answer with a time that the clock refuses acknowledges nothing. The time of the last acknowledged heartbeat stays, the
journal is not sent, and neither the capabilities in the answer nor its time for the browser extension or its wish for a
sooner heartbeat are used. That lasts, for example, while the server's clock is behind the device's trusted time, until it has caught
up or the daemon starts again. Each heartbeat meanwhile reports `clock_verified` as false and brings a `CLOCK_TAMPER` event.
Reports go out all the same:

- **Events and limit events** that never went out come first, and follow at once if they need more than one heartbeat. The
  room that is left is for the others in turn. An accepted answer makes the daemon forget those of its own heartbeat only.
- **Counters** are those since the last heartbeat. The ones that went out before stay on the device and go out once more after
  an accepted answer or a restart. So none is lost, and a refused time makes the server count each one twice at most.

A policy, grants and a release are still fetched, because each carries
signatures of its own, and are checked against trusted time.

After a failure the daemon waits 5 seconds before the next heartbeat, then twice as long each time, up to 5
minutes or the normal interval if that is shorter. One heartbeat carries up to 250 queued events, and the rest
follows a second later.

The queue holds 2,000 events of up to 4 KiB. When it is full, the oldest event of the most frequent kind at the
lowest severity makes room. `CLEAN_UNENROLL` and `OFFLINE_UNLOCK_USED` rank with `HIGH_TAMPER` for this. For
each kind that lost events, the next heartbeat carries one more event of that kind, with the number in
`dropped_events` and the reason `events_dropped_from_full_queue`.

### Health flags

The server decides from `dns_proxy_active`, `network_filter_active` and `clock_verified`
(`HealthFlags::state`):

| Reported | State |
| --- | --- |
| All three true | `healthy` |
| At least one false | `degraded` |
| None false, at least one left out | `unknown`, which counts as `degraded` in the score |

A client may leave a flag out. The heartbeat is accepted, and the flag is stored as left out and never filled in.
Servers up to 0.2.0 refuse such a heartbeat because of its signature, so upgrade the server first.

The daemon measures each flag just before it sends the heartbeat:

| Flag | True when |
| --- | --- |
| `dns_proxy_active` | The proxy answered a query that the daemon sent to its address. On a Mac also only if [the system asks nobody else](./platforms.md#blocking-on-macos) |
| `network_filter_active` | The live `nftables` table [equals the expected one](./platforms.md#linux), after any repair. On a Mac, [the same for `pf`](./platforms.md#blocking-on-macos) |
| `device_owner_or_mdm_active` | No account of a person is in a group that leads to root, and no `sudo` rule names one. Left out if nobody was found and something could not be read. The [tier](./platforms.md#protection-tiers) follows from it |
| `clock_verified` | The server confirmed the time since the daemon started, and `ClockGuard` found no tampering |

`local_ai_state` is the state of content analysis: `running`, `paused_battery`, `paused_thermal`, `disabled` or
`failed`. A dark screen, or an app that is not monitored, counts as `running`. The daemon reports it for what the
[browser extension recognises](./platforms.md#findings-of-the-browser-extension):

| State | When |
| --- | --- |
| `disabled` | The policy in force does not have `local_ai.enabled`, or there is none |
| `running` | Every browser that runs has the extension, and each connection of it says that it reports findings. Also if no browser runs |
| `failed` | A browser has run for about two minutes without that, browsers cannot connect to the daemon, or nobody can see which of them run. The daemon looks for them on Linux only |
| Left out | The policy asks for it, and nobody can tell yet, such as right after a start |

A [pause](./server.md#pauses-and-travel-windows) changes nothing about it. The state does not affect whether a device is `healthy`. The field has always been text, so old and new versions verify each other's heartbeats. A server that does
not know a state accepts the heartbeat and stores `unrecognized`. Every state but `running`, and a heartbeat without
the field, goes into the [gap ledger](./server.md#content-analysis).

**The daemon reports any other flag that it could not measure as false** instead of leaving it out, because a
device that wrongly looks healthy hides a problem, and one that wrongly looks degraded only prompts a question.
This has effects that are not faults:

- A device without a policy has no firewall rules and is `degraded`.
- After a restart the first heartbeat says `clock_verified: false`. The next one follows a second later.
- `/etc/sudoers` is readable by root only. Where `sudo` is installed, the daemon therefore leaves
  `device_owner_or_mdm_active` out if it gets no answer from
  [its helper](./platforms.md#the-helper-that-checks-administrator-rights), unless it finds somebody with administrator
  rights in another file. The flag does not affect the state.

### Usage

`usage` reports how long apps were in use: identifiers and durations, never a window title, a URL or any content.
`crates/vigil-core/src/usage.rs` defines and checks it, and `usage_collect.rs` builds it. The
Linux daemon sends it, with time in apps only from X11, Hyprland, sway, KDE Plasma 6 and GNOME sessions ([platforms](./platforms.md#linux)). In other
sessions it sends the time that a connected browser extension knows of, by category, with the app ID `web-browser`. The
[Android app](./platforms.md#android) sends time in apps too, and so does the daemon [on a Mac](./platforms.md#time-in-apps-on-a-mac) while the menu bar app
runs. iOS and Windows do not send any (#32, #33), no client sends a website (#38). The Linux daemon also sends
two events about [app limits](#app-limits) and curfews. Both name the app and its category, not the limit. For use of websites they name the category only. For
a browser that only its extension reported the app is `web-browser`:

- `vigil.limit.reached`: a rule of a limit was reached, or the app was in use during blocked hours or a curfew. Sent
  once a day for each rule. The event has no field for which rule it was, or for whether the device knew the local time.
- `vigil.limit.overridden`: the app, or websites of the category, stayed in use after that, whether the limit is `soft` or `strict`. Sent once for
  each session and limit.

A password manager, banking or health app is reported as `vigil.sensitive`, with its category and no domain. The
server sums usage up in the [weekly time-use digest](./server.md#weekly-time-use-digest).

```json
{
  "records": [
    {
      "start_unix_ts": 1797750000,
      "utc_offset_min": 60,
      "foreground_seconds": 1200,
      "attributes": {
        "vigil.app.id": "org.mozilla.firefox",
        "vigil.app.category": "browsers",
        "url.registered_domain": "example.com"
      }
    }
  ],
  "events": [
    {
      "event_id": "evt_0123456789abcdef0123456789abcdef",
      "ts": 1797753595,
      "utc_offset_min": 60,
      "name": "vigil.limit.reached",
      "attributes": { "vigil.app.category": "social" }
    }
  ],
  "hours": [
    {
      "start_unix_ts": 1797750000,
      "utc_offset_min": 60,
      "unread_seconds": 300
    }
  ]
}
```

| Attribute | Value | In a record |
| --- | --- | --- |
| `vigil.app.id` | The operating system's ID for the app: up to 128 letters, digits and `.-_+!` | Required |
| `vigil.app.category` | A name from `data/app-categories.toml`. For a browser it can be that of the website, by `data/site-categories.toml` | Optional, stored as `uncategorized` |
| `url.registered_domain` | The website shown, reduced to two labels as `RegistrableDomain::from_host` does | Optional |

An event names at least one of them. The events are `vigil.limit.reached`, `vigil.limit.overridden` and
`vigil.session.started_after_block`. They are not tamper events and do not alert.

There is no public suffix list, so a host below a suffix like `co.uk` has no domain, and `sam.github.io` becomes
`github.io`.

#### Counting

- **A record is the total for its hour so far**, not the change since the last report. The server keeps the highest
  total for a device, hour, app, category and domain. A report that arrives twice or late therefore changes nothing. A
  device that forgets its total within an hour reports too little, never too much.
- **Only the app with the input focus counts**, so everything in one hour adds up to at most 3,600 seconds. Round
  down. Time on a known website goes in a record with that domain and in no other record.
- **`hours` says what could not be measured**: for how much of an hour the device ran and could not tell which app was
  in front, as in a Wayland session that does not report it. Zero says that it could tell all the time. An hour that is left out says nothing,
  and time in which the device was off or silent is not in it. The total grows like that of a record. Added in version 2.
- **An event is recognized by its ID**, which is random and stays the same when it is sent again.
- **An empty report** says that the device measures usage and has nothing new. A client that could read nothing sends
  `hours`, or to a server of version 1 no report. No report says nothing at all.

#### The user's day

A day is the one on the user's calendar where they were at the time. A bucket starts on a full hour of local time and
carries the UTC offset in force at its start, so it never spans two days, also where the offset is not a whole hour.
A day with a change of clocks or a flight can have more or fewer than 24 hours. If the offset
changes within an hour, the bucket keeps its start and offset until it ends.

#### What is refused

An invalid record or event is left out and counted, and the rest of the report is stored. The heartbeat and its
tamper events are accepted whatever `usage` contains, as long as the signature is valid. Refused are:

- a field, attribute, category or event name that the server does not know,
- a time more than 15 minutes ahead of the server, or more than 31 days old, or older than the server keeps usage,
- more seconds than have passed since the bucket started, and for a record also zero, or more than its hour has left,
- everything after the first 500 records, 500 hours and 100 events of one heartbeat, or after 1,000 events of one device in a day.

#### Old and new versions

An older server refuses the whole heartbeat if it has `usage`. A server that reads usage says so with
`usage_schema_version` in every heartbeat response, currently 2. Version 2 added `hours`, and a server of
version 1 refuses that field. A client must therefore:

1. send `usage` only if the server's last answer had that field, and only what that version knows,
2. forget what it reported only when the answer to that heartbeat has the field, because the server leaves it out
   when it could not store the usage,
3. after a 400 or 401, send the next heartbeat without `usage`, because the server may have been replaced by an
   older one.

Without `usage` a heartbeat has the same bytes as before, and older clients ignore the new response field.

#### OpenTelemetry

The shape follows OpenTelemetry, so that an export stays possible. There is no collector and no OTLP.

| Here | In OpenTelemetry |
| --- | --- |
| The device, `platform` and `os_version` of the heartbeat, and the user | Resource attributes [`device.id`][otel-device], [`os.type`, `os.version`][otel-os] and [`user.id`][otel-user]. `macos` is `darwin` there |
| A record | A data point of a [cumulative, monotonic sum][otel-metrics] in seconds, for example `vigil.app.foreground.time` with unit `s`. `start_unix_ts` is its start time |
| An event | A log record with an event name |
| `url.registered_domain` | [The same attribute][otel-url]. OpenTelemetry recommends the public suffix list for it, which is not used here |
| `vigil.app.id`, `vigil.app.category` | Nothing. The [`app` namespace][otel-app] has no ID or category for an app, and the [naming rules][otel-naming] ask for a prefix of one's own instead of adding to an existing namespace |

The names were checked against version 1.45.0 of the semantic conventions, where all of these attributes have the
status "development" and may change.

[otel-app]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/app.md
[otel-device]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/device.md
[otel-metrics]: https://github.com/open-telemetry/opentelemetry-specification/blob/main/specification/metrics/data-model.md#sums
[otel-naming]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/general/naming.md
[otel-os]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/os.md
[otel-url]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/url.md
[otel-user]: https://github.com/open-telemetry/semantic-conventions/blob/v1.45.0/docs/registry/attributes/user.md

## Releases

`crates/vigil-core/src/release.rs` defines two messages that need several signatures. Both travel as a
`CosignedEnvelope`, which has `payload_jcs` and a list of `signatures`, each with a `moderator_key_id` and a
`signature_ed25519` over the same payload.

| Message | Payload |
| --- | --- |
| Release (`ReleaseGrant`) | `release_id`, `device_id`, `holders_version`, `threshold`, `reason`, `not_before`, `expires_at` |
| Change of the key holders (`KeyHolderChange`) | `device_id`, `version`, `threshold`, `holders` (public keys), `reason`, `not_before`, `expires_at` |

`verify_release` refuses the whole message if any of these is true, whatever the other signatures are worth:

- a key signed twice, or a key that is not a pinned holder signed,
- a signature is not valid for this payload and this kind of message,
- there are fewer signatures than the pinned threshold, or than the higher threshold that the payload may ask for,
- the payload is not canonical or has an unknown field,
- it names another device, another version of the key holders, or a threshold below the pinned one,
- it is not valid now, or its validity is longer than 14 days,
- the device has one key holder, or is still in the 14 days after it had one.

`verify_key_holder_change` checks a change in the same way.
[trust-and-keys.md](./trust-and-keys.md#changing-the-key-holders) says who has to sign it.
A signed example is in `release_kat.json`, next to the source in `crates/vigil-core`.

### Fetching a release

After each accepted heartbeat the Linux daemon and the Android app post the key holders that they pinned to `/api/v1/release/sync`: `version`,
`threshold`, `holders` and `release_not_before`. The answer has a `key_holder_change` and a `release`, each a
`CosignedEnvelope` or null. The device verifies both itself. If it takes over a change, it asks again. It reports what it
refuses once, as a `POLICY_ROLLBACK_ATTEMPT` with the reason `release_not_applied` or
`key_holder_change_not_applied` and the SHA-256 of the payload as received (`payload_sha256`), except a message that is only
early or late.

### Reporting a release

A device that ended Vigil sends `CLEAN_UNENROLL` with the `release_id` to `/api/v1/events`. If a request has such an
event, the answer has `release_counted`: whether the server
[counts the device as released](./trust-and-keys.md#what-the-server-records). An earlier server leaves the field out, and
the device then takes the answer for a confirmation. After `false` the device keeps its key and does not send the report
again, because each one would alert the ally once more. Vigil stays ended, because the device checked the release itself.

## Recovery challenge

A moderator who [forgot their password](./server.md#a-forgotten-password) signs a challenge from the server with their
signing key. `RecoveryChallenge` in `crates/vigil-core/src/recovery.rs` is the payload:

| Field | Meaning |
| --- | --- |
| `challenge_id` | Random, with a code by which the server recognizes its own challenges |
| `email` | The account to recover. `vigilctl sign-recovery` shows it before it signs |
| `issued_at`, `expires_at` | Unix seconds |

The text form is `vigil_recovery_v1_` followed by the canonical payload in unpadded base64url. The signature is
detached, in the same encoding. Its prefix is used for nothing else, so it cannot stand for a policy, a grant or a
release. Devices never see it. The server and `vigilctl` both need a version that knows this message.

## Leaving alone

**A person cannot leave alone today.** No client can start an exit. What is here is the part in `vigil-core`, what
[the server does with the notices](./server.md#leaving-alone), and [the count in the Linux daemon](./platforms.md#leaving-alone-on-linux),
which nothing can start. Later steps of [#29](https://github.com/exokomodo/vigil/issues/29) build on it.

A person starts the wait on the device and confirms at the end on the device. The device counts. The server cannot start,
confirm or cancel an exit. It only confirms that it has a notice and has put it out to the allies.

Both messages travel as a `SignedExitMessage` with `payload_jcs` and `signature_ed25519`
(`crates/vigil-core/src/solo_exit.rs`). An unknown field is refused.

| Message | Field | Content |
| --- | --- | --- |
| Notice (`ExitNotice`) | `exit_id` | `exit_` and 32 random lowercase hexadecimal digits |
| | `device_id` | The device that is to leave |
| | `step` | `declared`, `last_day`, `finished`, `cancelled` or `lapsed` |
| | `wait_secs` | The wait, 14 to 365 whole days, fixed by the declaration |
| | `device_unix_ts` | Wall-clock time of the device. Information only |
| | `previous_sha256` | SHA-256 of the canonical notice before it in this exit, in lowercase hex. `declared` leaves it out, and every other step must have it |
| Receipt (`ExitReceipt`) | `exit_id`, `device_id`, `step` | As in the notice |
| | `notice_sha256` | SHA-256 of the canonical notice, in lowercase hex |
| | `received_at` | Time by the server at which the notice arrived |
| | `allies_told` | Number of allies that the notice was put out to. The wait runs even if it is 0 |

There is no field for a reason, because an ally would read it. Signed examples of every step are in `solo_exit_kat.json`,
next to the source in `crates/vigil-core`.

### Sending the notices

A device sends each notice to `POST /api/v1/solo-exit` (or `/api/v1/device/solo-exit`) as a
[signed request](#device-request-signing) with the `SignedExitMessage` as its body. The answer has the signed `receipt`
and `server_unix_ts`. [server.md](./server.md#leaving-alone) says what the server accepts.

- **A device sends the notices in their order,** each one until it has the receipt for it. The server refuses a notice that
  names one that it does not have.
- **The same notice sent again gets the same receipt,** with the first `received_at`, as long as the server has no later one.
- **A refusal is a 409 and is not signed.** A device must not take it as a cancelled exit, because then a server could hold a
  person.
- **After `finished` has its receipt,** the device sends a `CLEAN_UNENROLL` event with the `mechanism` `solo_exit` and the
  `exit_id`. That event releases the device on the server.

### What a heartbeat says about an exit

`solo_exit` (`ExitReport`) has the `exit_id`, the `last_step` in the latest notice, sent or not, and `receipt_missing`. A
device sends it for its latest exit, also after that ended, if the server says `reads_solo_exits`. It sends a new notice
before the next heartbeat. The server [compares](./server.md#comparison-with-the-heartbeats) both.

### How the wait is counted

`SoloExit` in `crates/vigil-core/src/solo_exit_count.rs` decides when a person may leave. Protection may end only after
all of this:

1. The signed policy in force at the declaration did not disable leaving alone (`solo_exit_enabled` is not `false`), and
   the person declared on the device and did not cancel.
2. A receipt covers exactly the `declared` notice of this exit. The wait starts at its `received_at`.
3. The wait has passed. It is what [the policy](#wait-before-leaving-alone) said at the declaration, 14 to 365 days.
4. A receipt covers the `last_day` notice, which the device makes 24 hours before the end, and 24 hours have passed since.
5. The person confirmed within 7 days after that was possible. Otherwise the exit lapses, and protection goes on.

- **Time is the time in the server's signed answers.** The wall clock is never used. While the device runs, no more counts
  than passed on its running clock, which goes on during sleep. Across a restart, the server's time counts in full.
- **After a restart of the device, a confirmation needs an answer from the server first.** Otherwise nobody could tell whether the 7 days
  are over.
- **A second declaration is refused for 24 hours,** however the first one ended, and it starts from zero.

**Without the server** is opt-in via signed policy (`solo_exit_without_server: true`, while `solo_exit_enabled` is not
`false`). When omitted or `false`, a device cannot leave without the server regardless of how long it runs offline. When
opted in at declaration time, a person can leave after 30 days on the running clock. Time while the device is off does
not count. It still takes the confirmation within 7 days. The device then knows that this was no ordinary release
(`ExitWay::WithoutServer`).

| The device waits for | The 30 days count from |
| --- | --- |
| The receipt for `declared` or `last_day` | The notice. Other answers of the server do not interrupt them |
| The end of the wait, or of the last day | The server's last answer |

In the second case, a server that answers and never lets its time go on would hold a person for ever. The way therefore
also opens 30 days after that part of the wait should have ended by the running clock.

## Device journal

A device that cannot reach the server keeps a journal, and sends it once it can. The format is in
`crates/vigil-core/src/journal.rs`. The [Linux daemon](./platforms.md#linux) and the [Android app](./platforms.md#android) write one.

| Field | Content |
| --- | --- |
| `device_id` | The enrolled device |
| `seq` | Position in the device's journal, from 1, with no number skipped |
| `ts` | Device wall-clock time, in seconds |
| `prev_hash` | `entry_hash` of the entry before, or 64 zeros for entry 1 |
| `record` | An object with `type` and its fields: `heartbeat_tick` with `monotonic_uptime_sec`, `usage_sample` with `usage` (a [usage report](#usage) without `hours`, which an older server would refuse), or `tamper_event` with `event` (an [event](#events)) |
| `entry_hash` | Lowercase hex SHA-256 of the canonical JSON of every other field |
| `signature_ed25519` | The device's signature over the prefix and that hash |

`verify_journal_entry` recomputes the hash over the entry as received, minus `entry_hash` and `signature_ed25519`,
then checks the signature, and only then parses the fields. `JournalChain` then requires each entry to have the next
`seq` and to name the hash of the entry before it.

A device sends entries to `POST /api/v1/journal` (or `/api/v1/device/journal`) as `{"entries": [...]}`, oldest first,
in a [signed request](#device-request-signing), at most 5,000 at a time. The first entry either repeats one the server
already has, with the same hash, or follows the last one it has. Repeated entries are skipped, so sending a journal
again is safe. The answer has `accepted`, `already_stored`, `last_seq`, `intact_gap_ids` and `server_unix_ts`. A
journal that does not verify is refused with 409 and nothing in it is stored. What the server does with either is in
[server.md](./server.md#journal-backfill).

## Server time anchor

The heartbeat response (`HeartbeatResponse`) contains `server_unix_ts`, `latest_policy_version`,
`pending_grant_ids`, `usage_schema_version`, `reads_browser_reports`, `reads_extension_reports`, `reads_browser_versions`, `reads_category_reports`, `reads_limit_reports`, `reads_grant_uses`, `reads_ally_requests`, `reads_denied_app_reports`, `reads_unnamed_connections`, `reads_solo_exits`, sometimes `next_heartbeat_sec`, and a server signature over the device ID, time and policy
version. The enrollment response carries the same kind of signature.

`next_heartbeat_sec` is the server's wish for [a sooner heartbeat](./server.md#dead-mans-switch). The signature of the
time does not cover it. `next_heartbeat_wait` in `vigil-core` therefore lets it only shorten the usual wait, and never below 60 seconds.
Rules that ask for more frequent heartbeats than that still count. A server that has no wish leaves the field out, as older
ones do, and an older daemon ignores it.

The device verifies it with the server key it received at enrollment, then re-anchors its
`ClockGuard` (`crates/vigil-core/src/clock.rs`), through `DeviceClock` in `device_clock.rs`. The guard works out
trusted time from the last anchor plus the monotonic clock. It reports tampering when:

- the wall clock moves backwards,
- the wall clock drifts more than 300 seconds from trusted time,
- the monotonic clock goes backwards,
- trusted time falls below the highest value seen.

Once tampered, the guard stays that way until a valid server anchor arrives. The daemon saves
the highest value seen. After a restart it takes the wall clock as its anchor until the first answer from the
server, and reports tampering if that clock is behind the saved value.

A wall clock that is ahead after a restart must not make the server's time look old. The device therefore also saves
the highest trusted time that goes back to an answer of the server, and compares the first answer with only that. An
older time is still refused. If the first answer sets trusted time back, running single-use grants, pauses from
offline codes and app sessions move back by as much, so that none of them lasts longer. The app limits then
[count for the day that it is](./platforms.md#app-limits-before-the-server-confirms-the-time).

Times are whole seconds. The daemon places the anchor just after the answer arrived, so that rounding, the
time the request took and the work before it never put trusted time ahead of the server's.

### Answer to a heartbeat

The heartbeat response also has `answer_sig_ed25519`, a server signature that ties all of the answer to the request it
answers. After the prefix, the signed text has three lines, without a newline at the end:

1. the device ID,
2. the SHA-256 of the request body, exactly as it was sent, in lowercase hex,
3. the SHA-256 of the canonical answer without `answer_sig_ed25519`, in lowercase hex. The signature of the time is in it.

`verify_heartbeat_answer` in `vigil-core` checks both signatures. A signature of the answer that is there and does not
match refuses the whole answer. An answer without it comes from an older server and is marked as such.

The signature of the time stays as it was, because the browser extension and older clients check only that one. They
ignore the other, so the server can be upgraded first, as [usual](../upgrades.md#upgrade-order).

What a device does with the answer is decided by `DeviceClock::take_answer` in `vigil-core`. The Linux daemon and the
Android app use it. `AnswerRecord` is what it remembers, and is saved with the clock.

| Signature of the answer | What the device does |
| --- | --- |
| Valid | The heartbeat is acknowledged, whatever time the answer has |
| There and not valid | It refuses the whole answer and keeps everything for the next heartbeat |
| Missing | It goes by the signature of the time alone, as above. The time has to be from after the request, or nothing is acknowledged |
| Missing, and the last answer had one | The same, and it reports `CLOCK_TAMPER` once. The server may have gone back to an earlier version |

**If the server's clock was set back**, a device follows it by 300 seconds at most (`MAX_FOLLOWED_BACK_SECS`). That is
the total since its enrollment. It is saved, and it does not fill up again. Each time is reported as `CLOCK_TAMPER`. A
larger step is refused as a whole, and the clock counts as tampered with until the server's time has caught up. This needs
a valid signature of the answer.

Trusted time itself does not go back by this. It waits until the server's clock has caught up. A grant that has ended
therefore stays ended, and no day of the app limits begins again. What the device timed itself, such as the use of a
single-use grant or a pause from an offline code, ends sooner by as much, so that waiting does not lengthen it. The
browser extension gets no new time while the device waits.

## Offline codes

Offline codes let a moderator approve something when the device cannot reach the server. The code is in
`crates/vigil-core/src/offline.rs`.

1. The device issues a challenge: 4 bytes of device short ID, a 4-byte counter and a 4-byte nonce, in
   Crockford Base32 (20 characters). The short ID is the first 4 bytes of SHA-256 of the device ID
   (`device_short_id`). The server refuses a challenge with another one.
2. The moderator gets a response from the server (`POST /api/v1/mod/devices/{id}/offline-code`) or
   from `vigilctl offline-code` with the device's offline secret.
3. The response is the action digit plus the first 40 bits of
   HMAC-SHA256(secret, label, device ID, challenge, action), as `<action>-XXXX-XXXX`.
4. The device compares the tag in constant time, then moves its replay floor past that counter.
5. The device opens for itself what the action says (`OfflineAction::opening`). No moderator signed that.

| Code | Action | Effect in the daemon |
| --- | --- | --- |
| 1 | `captive_15m` | Allows all domains for 15 minutes |
| 2 | `pause_1h` | Allows all domains for 1 hour |
| 3 | `pause_24h` | Allows all domains for 24 hours |
| 4 | `allow_temp_network` | Same effect as `pause_1h` |

The console offers all four.

Five failed attempts in an hour block further attempts until the oldest one expires. The hour is measured with a clock
that nobody can set. The device saves each attempt before it checks the code, and after a restart counts the saved ones
as made at that moment. Each accepted
code queues an `OFFLINE_UNLOCK_USED` event.

No code releases a device. Code 9 did in earlier versions. It is refused now, and the number is not used again.

### Offline codes on a phone

`vigil-ffi` offers all of this to the apps: `Challenge::next` for the next challenge, the try that is saved first, the check
and what the code opens. The [Android app](platforms.md#offline-codes-on-android) uses it, and no Apple app does.

What a code opens there is an `OfflineOpening` and not a grant. A phone that is offline may have no confirmed time, so an
opening does not go by trusted time and counts also when the clock was tampered with.

- It lasts as long as the code says from the moment the code was accepted, by the clock since the phone started. Nobody can
  set that clock, and it runs during sleep.
- It ends when the phone restarts, because that clock then begins again. It is also over if the phone cannot tell whether it
  was restarted. Such a phone accepts no code.
- A second code never shortens the first. The one that lasts longer stays.
- It opens what a pause opens, for domains, URLs and apps. Rules against ways around the filter stay in force, as in any
  pause.

`DaemonAgent` implements both sides of the device flow (`issue_offline_challenge`,
`current_offline_challenge`, `redeem_offline_code`, and `take_offline_call` in
`crates/vigil-daemon/src/agent.rs` and `crates/vigil-daemon/src/agent/offline.rs`), and
`vigil-daemon offline-code` exposes them on Linux and macOS over a local Unix socket
([platforms.md](platforms.md#offline-codes-on-linux-and-macos)).

## Log chain

The server links the rows of `audit_log` and `tamper_events` into one chain, in the order it wrote them.
`crates/vigil-core/src/log_chain.rs` holds the format, and the server and `vigilctl verify-log` both use it.
What the chain proves is in [trust-and-keys.md](./trust-and-keys.md#what-the-log-chain-proves).

| Value | SHA-256 of the prefix, then the canonical JSON of |
| --- | --- |
| Start | `chain_id` (random), `older_audit_rows` and `older_event_rows` |
| Entry | `number` (from 1), `prev_hash`, and `row`: the table name and every column of the row as stored |

`prev_hash` is the hash of the entry before it, or of the start for entry 1. Hashes are lowercase hex.

### Lists of removed entries

[Deleting a record](./server.md#deleting-a-record) removes entries. This is its format, and
`vigilctl verify-log` accepts no other. `crates/vigil-core/src/log_removals.rs` holds it.

- **The place of a removed entry stays**: its number, `prev_hash` and `entry_hash`, in the table
  `removed_log_entries`. The format of the entries and of the checkpoints is the same as before.
- **The deletion writes an audit entry** into the same chain, after the entries that it removed. `actor_type` is
  `system`, `target_id` is a random ID of the deletion (`del_` and 32 hex digits), and nothing in it names a person. The
  action is `RECORD_DELETED` for the record of one person, or `LOG_ENTRIES_EXPIRED` for entries whose time was up.

Its details are the list:

| Field | Content |
| --- | --- |
| `entries` | How many entries of the chain were removed |
| `removed` | Their numbers, as ascending runs of a first and a last number: `[[3,5],[9,9]]`. Runs that touch are one run |
| `older_audit_rows`, `older_event_rows` | How many rows from before the chain were removed. They have no numbers |
| `started_by` | `person`, `operator` or `schedule` |

The list has the numbers and no kinds, so it says no more about a removed entry than the gap in the chain does.

A verifier refuses the log if:

- an entry was removed and no list has it, or two lists have it
- a list has an entry that is still there, or one that does not come before the list
- a count differs from the numbers, or from the rows outside the chain that are gone
- a list has a field or a form that is not in this section
- no checkpoint covers the entry with the list. That is either the checkpoint that somebody kept, or the latest one in the
  database, signed with the same server key and matching the chain

**Whoever writes a list has to sign a checkpoint directly afterwards**, without waiting for the next hour. Until then,
`verify-log` refuses the log. After the [server's keys were replaced](./trust-and-keys.md#lost-keys), a checkpoint of the
old key cannot vouch for a later deletion, so use a newer one with the new key.

An older `vigilctl` reports a removed entry as missing, so moderators need the new one
[before the first deletion](../upgrades.md#upgrade-order).

### Checkpoints

A checkpoint is a `SignedLogCheckpoint`:

| Field | Content |
| --- | --- |
| `payload_jcs` | Canonical JSON of `chain_id`, `entries` (how many the chain has), `head_hash` (of the last one) and `signed_at` |
| `server_pk_b64` | The key that signed it. A verifier compares it with the key it was given and does not trust it |
| `signature_ed25519` | The signature |
