# Vigil Optional On-Device Local AI — Privacy & Architecture Specification (`CC0-1.0`)

`vigil-ai` provides **optional, opt-in, 100% on-device** visual and text classification (Design 0001 Section 3.3). It is **disabled by default** (`LocalAiConfig::default().enabled == false`) and designed from the ground up with structural Rust type-level and runtime safeguards that eliminate the privacy and legal risks of cloud screenshot-monitoring tools.

---

## 1. Permanent Non-Negotiable Privacy Guarantees

### 1.1 Zero Raw Media Persistence or Upload (`VolatileFrame`)

- Captured screen buffers live **exclusively in volatile RAM** inside `vigil_ai::VolatileFrame` for the duration of local inference (`< 150 ms`).
- `VolatileFrame` is compiled under `#![forbid(unsafe_code)]`, implements `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop`, and deterministically wipes every pixel byte in RAM on `Drop` immediately after scoring.
- `VolatileFrame` **intentionally does not implement `serde::Serialize` or `Clone`**, redacts pixel bytes in `fmt::Debug` (`<REDACTED_VOLATILE_RAM>`), and exposes **zero** file, disk, base64, thumbnail, or network export methods.

### 1.2 Strictly Metadata-Only Alerts (`LocalAiAlert`)

Accountability alerts emitted by `vigil-ai` contain **strictly 7 structured metadata fields** and nothing else:

```json
{
  "timestamp": 1798100000,
  "app_id": "org.mozilla.firefox",
  "domain_if_known": "example-adult.test",
  "classification_label": "nsfw_explicit",
  "confidence_score": 0.94,
  "sustained_frames": 2,
  "action_taken": "friction_shield"
}
```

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

---

## 3. Resource Budgeting & False-Positive Resistance

### 3.1 `ResourceBudgetGuard`

To keep mobile battery overhead below 3%/day and prevent silent failures:

- **`local_ai.enabled == false`:** Returns `AI_DISABLED` (off by default).
- **`battery_percent < 15`:** Pauses inference cleanly and emits `AI_PAUSED_BATTERY` metadata status.
- **`thermal_throttled == true`:** Pauses inference cleanly and emits `AI_PAUSED_THERMAL` metadata status.
- **`screen_awake == false`:** Pauses cleanly (`AI_PAUSED_SCREEN_ASLEEP`).
- **Unmonitored Foreground Category:** Skips inference cleanly whenever the active app is outside `local_ai.monitored_app_categories` (default: `["browsers", "social"]`).

### 3.2 `SustainedConfidenceTracker` & Pluggable Quantized Classifiers

- Single-frame glitches never trigger alerts. `SustainedConfidenceTracker` requires `confidence >= confidence_threshold` (default `0.88`) across `consecutive_frames` (default `2`) consecutive matching samples before emitting a `LocalAiAlert`.
- Any safe frame, pause, or switch to a sensitive app immediately resets the streak.
- `vigil-ai` defines pluggable `VisionClassifier` and `TextClassifier` traits alongside deterministic pure-Rust quantized INT8 reference scorers (`QuantizedInt8VisionClassifier`, `QuantizedInt8TextClassifier`) so deployments can plug in quantized ONNX / Tract / CoreML / NNAPI delegates without coupling to third-party model weights in the repository.

---

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
