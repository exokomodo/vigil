# Vigil Optional On-Device Local AI — Privacy & Architecture Specification (`CC0-1.0`)

`vigil-ai` provides **optional, opt-in, 100% on-device** visual and text classification (Design 0001 Section 3.3). It is **disabled by default** (`LocalAiConfig::default().enabled == false`) and designed from the ground up with structural Rust type-level and runtime safeguards that eliminate the privacy and legal risks of cloud screenshot-monitoring tools.

---

## 1. Permanent Non-Negotiable Privacy Guarantees

### 1.1 Zero Raw Media Persistence or Upload (`VolatileFrame`)

- Captured screen buffers live **exclusively in volatile RAM** inside `vigil_ai::VolatileFrame` for the duration of local inference (`< 150 ms`).
- `VolatileFrame` is compiled under `#![forbid(unsafe_code)]`, implements `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop`, and deterministically wipes every pixel byte in RAM on `Drop` immediately after scoring.
- `VolatileFrame` **intentionally does not implement `serde::Serialize` or `Clone`**, redacts pixel bytes in `fmt::Debug` (`<REDACTED_VOLATILE_RAM>`), and exposes **zero** file, disk, base64, thumbnail, or network export methods.

### 1.2 Label-Only Findings (`ContentFinding`)

A finding holds these fields and nothing else:

```json
{
  "category": "adult",
  "confidence_percent": 94,
  "surface": "image",
  "platform": "android",
  "domain": "example.com",
  "found_at": 1798100000,
  "action": "none"
}
```

The type is in `vigil-core`, so every client shares it. It has no field for text, an address beyond the registrable domain, or an app. The server empties anything else that is sent as a finding. The values and the limits of the domain rule are in [protocol.md](./architecture/protocol.md#content-findings).

Both raw screenshots and blurred/redacted image thumbnails are **permanently excluded** (zero image bytes ever written to disk or transmitted to `vigil-server`, even opt-in). This eliminates sensitive personal data leaks and legal/CSAM custody liabilities on self-hosted servers.

---

## 2. Mandatory Non-Overridable Sensitive-App Exclusions (`SensitiveAppGuard`)

Before any screen frame is captured or passed to a `VisionClassifier`, `SensitiveAppGuard` evaluates `AppSurfaceContext`. If excluded, capture and inference are skipped completely (`0` classifier invocations):

1. **Any OS Secure Window Surface (`is_secure_surface == true`):**
   - Android `FLAG_SECURE`
   - macOS `NSWindowSharingNone` / secure text input
   - iOS secure text entry / protected surfaces
   - Windows `WDA_EXCLUDEFROMCAPTURE`
2. **Password Managers (hardcoded baseline):** 1Password, Bitwarden, KeePassXC / KeePassDX, Apple Passwords / Keychain Access, Proton Pass, Dashlane, Enpass, Strongbox.
3. **Banking & Finance Apps (hardcoded baseline):** Major banking/brokerage/wallet apps and any app categorized as `banking`, `finance`, `wallet`, or `brokerage`.
4. **Healthcare & Medical Apps (hardcoded baseline):** MyChart, Apple Health, telehealth/pharmacy apps, and any app categorized as `healthcare`, `medical`, or `health`.
5. **OS Lock Screens & Authentication Prompts (hardcoded baseline):** `loginwindow`, `LocalAuthentication`, `keyguard`, `swaylock`, `hyprlock`, `gnome-screensaver`, `winlogon`, `logonui`, `credentialui`.
6. **Policy-Extensible Exclusions (`local_ai.extra_excluded_apps`):** Merged **additively** on top of the hardcoded baseline. No Moderator policy can disable or remove baseline exclusions.
7. **Sites that an ally adds (`local_ai.excluded_sites`):** The signed policy can hold them, and [their format and bounds](./architecture/protocol.md#sites-that-content-analysis-leaves-out) are fixed. No client reads the text or the pictures of pages yet. The browser extension uses them to [leave out search engines while somebody types](./architecture/platforms.md#browser-extension); explicit blocked-search and adult-label findings still report labels only, while sensitive and help sites stay private ([findings of the browser extension](./architecture/platforms.md#findings-of-the-browser-extension)).

### 2.1 Web pages that are never looked at

One rule says whether a page may be analysed at all, before anything of it is read. **No client reads the text or the pictures of pages yet.** The browser extension asks the rule about addresses only: of a search engine, before it judges [what somebody types there](./architecture/platforms.md#browser-extension), and of a page, before it [reports a blocked search or an adult label](./architecture/platforms.md#findings-of-the-browser-extension) (keeping help, health, finance, password-manager, home-network and internal browser pages private). It is `check_may_analyse` in `crates/vigil-core/src/page_exclusions.rs` and `judgePage` in `browser-ext/src/page-exclusions.ts`, and both are tested with the same examples. When the rule cannot decide, the answer is no.

| Left out | How it is recognised |
| --- | --- |
| Banking, payment and insurance, health, password managers, private messages and web mail, places to get help | The names in [`data/page-exclusions.toml`](../data/page-exclusions.toml), which says where each list comes from, and the places to get help in `data/list-sources.toml`. Also the first part of a host such as `mail.example.com` or `mychart.example.org`. Public/group UGC platforms such as Discord servers, Telegram channels, Snapchat Web and Slack are not blanket-excluded; Discord is scoped to direct messages (`discord.com/channels/@me`) and allies can exclude any site through `local_ai.excluded_sites` |
| The home network | IP addresses, names without a dot, names such as `.local` and `.lan`, and the names that common routers use |
| The browser's own pages | Every address that does not begin with `http://` or `https://` |
| Dedicated sign-in, authentication and checkout pages that show a field for a password, a payment or a one-time code | A sign-in, authentication or checkout host label or path segment in `data/page-exclusions.toml` together with the `type`, `autocomplete` and name of the fields, or a visible frame of a payment service. On ordinary content pages that merely embed a login form or payment widget, `readPageText` skips all `<input>`, `<textarea>`, `<select>`, `[contenteditable]` and embedded frame elements instead of skipping the whole page |
| Sites that an ally adds | The caller passes the list from the signed policy. It only adds |

- **The lists cannot be complete.** A small bank or clinic that nobody listed is left out whole-page on its dedicated sign-in or checkout pages when they show a private field, and form fields, editable regions and embedded frames are always skipped by `readPageText`.
- A field counts unless it is known to be hidden. An address, a list of fields or a list of sites that is not known makes the answer no.
- The reason for leaving out a page says something about the person, so it must not leave the device.
- Whoever calls the rule has to ask again when the page changes its address or its fields.
- **The extension has one way to the text of a page**, `readIfAllowed` and `readPageText` in `browser-ext/src/page-reader.ts`. It describes the fields and frames without the text and without what is typed in them, and asks `mayRead` in `page-gate.ts`, which is for the background script. Only a yes lets it read, and only if the page is still the same. When reading, `readPageText` skips `<input>`, `<textarea>`, `<select>`, `[contenteditable]`, embedded frames (`<iframe>`, `<frame>`, `<object>`, `<embed>`), scripts, styles and hidden elements. The gate judges the address in the page, the one that the browser knows and the one of the tab, and says no without rules that an ally signed. Tests run each shared example through both and fail if a page that is left out is read.
- **What a frame of another site holds is not seen**, only its address. A login field in such a frame does not count for the page around it.
- **The [judge for page text](./text-judge.md) is called by nothing yet.** It returns a kind and a number, and nothing of the text.
- [Reports about time](./architecture/protocol.md#usage) keep a short list of their own. This one does not change them.

---

## 3. Resource Budgeting & False-Positive Resistance

### 3.1 `ResourceBudgetGuard`

To keep mobile battery overhead below 3%/day and prevent silent failures. The reported state goes into [`local_ai_state`](./architecture/protocol.md#health-flags) once a client runs the pipeline; none does yet. Until then the Linux daemon uses that field for [what the browser extension recognises](./architecture/platforms.md#findings-of-the-browser-extension).

- **`local_ai.enabled == false`:** Reported as `disabled` (off by default).
- **`battery_percent < 15`:** Pauses inference. Reported as `paused_battery`.
- **`thermal_throttled == true`:** Pauses inference. Reported as `paused_thermal`.
- **`screen_awake == false`:** Pauses inference. Reported as `running`, because nothing is wrong.
- **Unmonitored Foreground Category:** Skips inference cleanly whenever the active app is outside `local_ai.monitored_app_categories` (default: `["browsers", "social"]`). Also reported as `running`.

### 3.2 `SustainedConfidenceTracker` & Pluggable Quantized Classifiers

- Single-frame glitches never trigger alerts. `SustainedConfidenceTracker` requires `confidence >= confidence_threshold` (default `0.88`) across `consecutive_frames` (default `2`) consecutive matching samples before returning a `ContentFinding`.
- Any safe frame, pause, or switch to a sensitive app immediately resets the streak.
- `vigil-ai` defines pluggable `VisionClassifier` and `TextClassifier` traits alongside deterministic pure-Rust quantized INT8 reference scorers (`QuantizedInt8VisionClassifier`, `QuantizedInt8TextClassifier`) so deployments can plug in quantized ONNX / Tract / CoreML / NNAPI delegates without coupling to third-party model weights in the repository.

---

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
