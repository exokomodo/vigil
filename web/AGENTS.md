# `web/AGENTS.md`

Rules for the two frontends: the console in `web/` and the homepage in `site/`. The root
[`AGENTS.md`](../AGENTS.md) applies here too.

This guide covers `site/` from here because everything in `site/` is published. The deploy copies the whole
directory to the web server, and the macOS and Linux release archives include it. Do not add a file there that is
not part of the homepage.

| | Console | Homepage |
| --- | --- | --- |
| Source | `web/src/*.ts`, `web/dist/index.html`, `web/dist/request.html`, `web/dist/key-setup.html`, `web/dist/rules-setup.html`, `web/dist/rules-renew.html`, `web/dist/pause-sign.html`, `web/dist/release-sign.html`, `web/dist/holders-sign.html`, `web/dist/operator.html`, `web/dist/invitation.html`, `web/dist/styles.css`, `web/dist/favicon.svg` | `site/index.html`, with its CSS inside |
| Build step | `make build/web`, then rebuild the server | None |
| Served by | `vigil-server`, which embeds the files in `web/dist/` | nginx, after a merge to `main` ([how](../docs/site-deployment.md)) |
| Look at it with | `make demo` | `make serve/site` |

## `web/dist` is half generated

- `web/dist/*.js` is compiled from `web/src/*.ts`. Never edit it. Run `make build/web` and commit the result
  with the source.
- `web/dist/*.html`, `web/dist/styles.css` and `web/dist/favicon.svg` are written by hand, in place.
- A new asset file needs an `include_str!` in `crates/vigil-server/src/web.rs` and a route in `build_router`. A
  file that is only added to `web/dist/` is never served.

## No third-party requests

Neither page may load anything from another host: no font service, analytics, script or image from a CDN. Opening
either page would tell that host that someone uses accountability software, and a script in the console could act
as the moderator. The homepage's font is served from `site/fonts/` with its licence. The console uses fonts already
on the device. Ordinary links to other sites are fine.

## Shared visual system

Both pages use one system: a paper background, ink rules, square corners and a few flat primary colours. There is
no shared stylesheet. Read the `:root` block and the components in `web/dist/styles.css` and in `site/index.html`
before you add anything, and reuse what is there.

- **Colours are named in two layers.** Raw values have palette names, such as `--ink-900` and `--yellow-500`. Roles
  point to them, such as `--color-text`, `--color-rule` and `--color-status-bad-bg`. New components use the role,
  although a few older rules use a palette name. Write a hex value only in the palette, and add a role when no
  existing one fits.
- **A name shared by both files has the same value in both**, except `--font-sans`, because only the homepage ships
  a font. Change a value in both.
- **The console has a dark mode.** One media query in `styles.css` gives the roles other palette values, so a
  component that uses roles needs nothing more. It applies to screens only, because the recovery sheet is printed.
  Check new colours in both modes. The homepage has no dark mode.
- **Colour has a meaning in the console.** The four `--color-status-*` pairs are ok, info, warn and bad. Use them
  through the `badge-*` and `banner-*` classes, and always with a word, because colour alone does not reach
  everyone.
- **Lines come from `--rule` and `--rule-thin`.** Grids of cells are drawn as a gap over a rule-coloured
  background.
- **Keep it accessible:** a visible `:focus-visible` outline, a label on every input, readable contrast, and no
  motion for people who ask for reduced motion.
- Check both at a phone width. Wide tables and long IDs are what usually break the layout. Put a
  console table in `.table-box` and `.table-scroll`, as the two in `index.html` are, so that
  `web/src/table-scroll.ts` can show that there are more columns and let the keyboard scroll them.

## Console code

- **Escape everything that goes into `innerHTML`** with `escapeHtml`, or set `textContent`. Device names, notes,
  reasons and event metadata are written by the person being monitored, and the page holds the moderator's session
  token. An unescaped value would let one act as the other.
- **Look elements up with `byId`**, which throws when an ID is missing. The IDs in `index.html` and `app.ts` have
  to match.
- **The interfaces at the top of `app.ts` are hand-written copies of the server's responses.** Change them with the
  Rust types. Only `StarterProfileMeta` is checked, by `crates/vigil-server/tests/console_types.rs`.
- **Unknown is not healthy and not zero.** When a value is missing or a request fails, say so on the page.
- **A state the server adds needs a badge.** Unrecognized device states and tiers fall through to the "bad" badge.
  Keep that default.
- **A held passcode stays in the page.** `web/src/held-passcodes.ts` shows it as text and drops it when the flow ends.
  Never put it in a request, a URL, storage, a log or an input. An input could be saved by a password manager and
  offered at sign-in. [`held-passcodes.md`](../docs/held-passcodes.md) lists the vendor pages behind its instructions,
  so change both together.
- **Rules to be signed come from the moderator's own file**, never from the server. `web/src/rules-file.ts` reads
  them for the forms that change a part, keeps every setting that it does not know, and refuses rules that it cannot write back exactly.
  [`server.md`](../docs/architecture/server.md#editing-time-limits-and-prompts) says why.
- **Announce what happened.** Status messages go through `web/src/status.ts`, which has one live region for news and one
  for errors. Each view has its own banner: a message belongs to the view that caused it, whichever one is open, and
  nothing from a moderator's session goes into the user's. `keepResultsInView` there keeps the result of an action at the top
  of the window, or goes to it where it is too tall to stay. Pass `isResult` as `false` for news that answers no action.
  `showProblem` there puts why a form was refused beside the field or the button, and announces it once. In the console,
  `setViewStatus` in `app.ts` does that for every error that answers a form. Pass the `name` of the field at fault as the last
  argument of `setStatus`. What no form is to blame for, such as a section that did not load, goes to the banner with `showInBanner`. The tabs follow the ARIA tab pattern, so keep the roles and the arrow keys.
- **A closed part hides no warning.** What somebody looks for every day is always open. The rest is in `<details class="part">`,
  and `web/src/parts.ts` repeats in the line of a part what its sections show as a warning, as unknown or as not loaded. It reads
  the `badge-warn`, `badge-bad` and `banner-error` classes and the words "unknown", "not known", "not loaded" and "could not load",
  so use those, and draw only into elements with an ID. A warning opens its part, unless the card is a list of the past, with `data-past`.
- **Without a session, a view shows only its messages and its sign-in card.** `showSections` in `app.ts` switches that. Nothing but the
  end of a session hides the sections again: a failed load leaves them in place and says "unknown". So what somebody without a session has to read
  goes into the sign-in card or the banner.
- **Times, durations, IDs and event details go through `web/src/readable.ts`.** It shows a time in the reader's time
  zone with the UTC timestamp in the title, and a name before the ID. Event details become labelled fields. A key
  without a label of its own is still shown, and so is the original text when the fields cannot repeat it exactly.
- **Say plainly what happened.** The reader may be a pastor or a parent, not an engineer. Word every failed request
  with `reportFailure` from `web/src/failure-messages.ts`, and never put an error or the server's text on the page. It
  sends the technical part to the browser console, without the server's text where a password or a code is involved.

## Page for one request

`web/src/request-page.ts` is the page that an alert links to, at `/request/{id}`. It is made for a phone and loads only
what it needs, so do not import `app.ts` or a module of a console section. Everything on it is set as plain text with
`textEl` from `web/src/elements.ts`, and a test refuses `innerHTML` in its scripts. It has no **Refresh Dashboard**
button, so its failures have wordings of their own in `failure-messages.ts`.

## Operator page

`web/src/operator.ts` is the page at `/operator` for [whoever runs the server](../docs/architecture/server.md#operator-accounts).
It must not show or fetch a record, or touch the console's session. It loads no module of a console section.

## Invitation page

`web/src/invitation-page.ts` is the page at `/invitation`, for somebody who has no account yet. The secret is after the `#` of the link.
The page takes it out of the address before anything else, and must not store it, show it, or send it in anything but the body of the one
request. [`server.md`](../docs/architecture/server.md#inviting-a-moderator) has the format of the link and the room in it for a second secret,
which must never be sent. It loads no module of a console section.

## Key setup page

`web/src/key-setup.ts` handles a private signing key. The script and `copy-text.ts`, which copies what a page shows, must not send, store or log anything, and the page
keeps the content security policy that `key_setup` in `crates/vigil-server/src/web.rs` sets.
`web/src/key-text.ts` and `crates/vigil-core/src/key_text.rs` implement one format, so change them together with their
shared vectors, and run `make test/unit/web`.

## Pages for signing

`web/src/rules-setup.ts`, `rules-renew.ts`, `pause-sign.ts`, `release-sign.ts` and `holders-sign.ts` take a signing key too, so the rules above hold for them and for
every module they import. They share `signing-page.ts` and `signing.ts`, and the last two `cosign-page.ts`. Only IDs, numbers and public keys may be in the address of such a page.
`crates/vigil-server/tests/rules_setup_page.rs` lists those modules. `web/src/starter-rules.ts` signs like `vigil-core`, and
the same test checks the shared vectors. `web/src/sign-pause.ts` has vectors of its own in `pause_kat.json`,
`web/src/sign-release.ts` in `release_sign_kat.json`, and `web/src/sign-holders.ts` in `holders_sign_kat.json`,
which `holders_sign_known_answers.rs` checks.
If a starter profile changes, update `starter_rules_kat.json` with it.

## Homepage claims

The homepage and the console must not promise what the software does not do. Check
[`features.md`](../docs/architecture/features.md) before writing a claim, and mark planned features as planned.
When a status there changes, update the lists under "Where it stands" and the platform cards in `site/index.html` in
the same change.
