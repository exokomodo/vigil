//! The two files that connect the browser extension with the daemon: its managed settings, with the keys that it
//! checks grants with, and the file that tells the browser which helper program to start for it.

use serde_json::{Value, json};
use vigil_core::{ModeratorPublicKey, verify_policy_with_unlisted_sites};

use crate::state::DaemonState;

/// The name that the extension asks the browser for.
const HELPER_NAME: &str = "org.exokomodo.vigil";
/// `browser_specific_settings.gecko.id` in `browser-ext/manifest.json`.
pub(crate) const FIREFOX_EXTENSION_ID: &str = "vigil@exokomodo.org";

/// Every file that [`setup_files`] names. Each belongs to Vigil alone.
pub const EXTENSION_FILES: [&str; 14] = [
    "/etc/chromium/policies/managed/vigil-extension.json",
    "/etc/opt/chrome/policies/managed/vigil-extension.json",
    "/etc/brave/policies/managed/vigil-extension.json",
    "/etc/opt/edge/policies/managed/vigil-extension.json",
    "/etc/vivaldi/policies/managed/vigil-extension.json",
    "/etc/opt/opera/policies/managed/vigil-extension.json",
    "/etc/opt/whale/policies/managed/vigil-extension.json",
    "/usr/lib/mozilla/managed-storage/vigil@exokomodo.org.json",
    "/etc/chromium/native-messaging-hosts/org.exokomodo.vigil.json",
    "/etc/opt/chrome/native-messaging-hosts/org.exokomodo.vigil.json",
    "/etc/opt/edge/native-messaging-hosts/org.exokomodo.vigil.json",
    "/etc/opt/whale/native-messaging-hosts/org.exokomodo.vigil.json",
    "/etc/thorium/native-messaging-hosts/org.exokomodo.vigil.json",
    "/usr/lib/mozilla/native-messaging-hosts/org.exokomodo.vigil.json",
];

/// A browser for which it is known where it reads both files on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ExtensionBrowser {
    /// Chromium.
    Chromium,
    /// Google Chrome.
    Chrome,
    /// Brave.
    Brave,
    /// Microsoft Edge.
    Edge,
    /// Vivaldi.
    Vivaldi,
    /// Opera.
    Opera,
    /// Naver Whale.
    Whale,
    /// Helium.
    Helium,
    /// Ungoogled Chromium.
    UngoogledChromium,
    /// Thorium.
    Thorium,
    /// Firefox.
    Firefox,
    /// `LibreWolf`.
    #[value(name = "librewolf")]
    LibreWolf,
    /// Zen.
    Zen,
    /// Waterfox.
    Waterfox,
    /// Floorp.
    Floorp,
}

/// A file to write for a browser.
#[derive(Debug, PartialEq, Eq)]
pub struct SetupFile {
    /// Where the browser reads it.
    pub path: String,
    /// What goes in it.
    pub content: Value,
}

/// Chromium derives the ID of an extension from its key, or from its path if it was loaded unpacked.
fn is_chromium_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
}

/// The settings that say what the policy in `state` blocks or hides on sites that nobody listed. No policy has none.
fn unlisted_settings(state: &DaemonState) -> Result<Vec<&'static str>, String> {
    let Some(envelope) = &state.policy else {
        return Ok(Vec::new());
    };
    ModeratorPublicKey::from_base64url(&state.moderator_pk_b64)
        .and_then(|key| verify_policy_with_unlisted_sites(envelope, &key))
        .map(|verified| {
            let policy = verified.policy;
            let settings = [
                ("block_unlisted_sites", policy.unlisted_sites.is_some()),
                (
                    "hide_unknown_site_images",
                    policy.safesearch.hide_unknown_site_images,
                ),
            ];
            let on = settings.into_iter().filter(|(_, is_on)| *is_on);
            on.map(|(name, _)| name).collect()
        })
        .map_err(|e| format!("the saved policy of this device cannot be checked: {e}"))
}

/// The managed settings of the extension on the device in `state`, then the file for the helper at
/// `helper_path`. `extension_id` is needed for the browsers built on Chromium. In the others it is fixed.
///
/// Several browsers read the same file. For the same `extension_id` its content is the same for each of them, so
/// setting up one does not disconnect another.
///
/// # Errors
///
/// Returns what is wrong with `extension_id`, or with the policy in `state`.
pub fn setup_files(
    browser: ExtensionBrowser,
    extension_id: Option<&str>,
    state: &DaemonState,
    helper_path: &str,
) -> Result<[SetupFile; 2], String> {
    let mut keys = json!({
        "device_id": state.device_id,
        "ally_public_key": state.moderator_pk_b64,
        "server_public_key": state.server_pk_b64,
    });
    if let Some(user_id) = &state.user_id {
        keys["user_id"] = json!(user_id);
    }
    for setting in unlisted_settings(state)? {
        keys[setting] = json!(true);
    }
    let mut helper = json!({
        "name": HELPER_NAME,
        "description": "Vigil: carries signed exceptions from vigil-daemon to the extension",
        "path": helper_path,
        "type": "stdio",
    });
    let (settings_dir, helper_dir) = match browser {
        ExtensionBrowser::Chromium
        | ExtensionBrowser::Helium
        | ExtensionBrowser::UngoogledChromium => ("/etc/chromium", "/etc/chromium"),
        ExtensionBrowser::Thorium => ("/etc/chromium", "/etc/thorium"),
        ExtensionBrowser::Chrome => ("/etc/opt/chrome", "/etc/opt/chrome"),
        // These have a directory of their own for policies only.
        ExtensionBrowser::Brave => ("/etc/brave", "/etc/opt/chrome"),
        ExtensionBrowser::Vivaldi => ("/etc/vivaldi", "/etc/opt/chrome"),
        ExtensionBrowser::Opera => ("/etc/opt/opera", "/etc/opt/chrome"),
        ExtensionBrowser::Edge => ("/etc/opt/edge", "/etc/opt/edge"),
        ExtensionBrowser::Whale => ("/etc/opt/whale", "/etc/opt/whale"),
        ExtensionBrowser::Firefox
        | ExtensionBrowser::LibreWolf
        | ExtensionBrowser::Zen
        | ExtensionBrowser::Waterfox
        | ExtensionBrowser::Floorp => {
            helper["allowed_extensions"] = json!([FIREFOX_EXTENSION_ID]);
            return Ok([
                SetupFile {
                    path: format!("/usr/lib/mozilla/managed-storage/{FIREFOX_EXTENSION_ID}.json"),
                    content: json!({
                        "name": FIREFOX_EXTENSION_ID,
                        "description": "Settings of the Vigil extension",
                        "type": "storage",
                        "data": keys,
                    }),
                },
                SetupFile {
                    path: format!("/usr/lib/mozilla/native-messaging-hosts/{HELPER_NAME}.json"),
                    content: helper,
                },
            ]);
        }
    };
    let id = extension_id
        .ok_or("this browser needs --extension-id. Its page chrome://extensions shows the ID")?;
    if !is_chromium_extension_id(id) {
        return Err(format!(
            "'{id}' is not the ID of an extension, which is 32 letters from a to p"
        ));
    }
    helper["allowed_origins"] = json!([format!("chrome-extension://{id}/")]);
    Ok([
        SetupFile {
            path: format!("{settings_dir}/policies/managed/vigil-extension.json"),
            content: json!({
                "3rdparty": { "extensions": { id: keys } },
                // Otherwise a user could put a program of their own in the place of the helper.
                "NativeMessagingUserLevelHosts": false,
            }),
        },
        SetupFile {
            path: format!("{helper_dir}/native-messaging-hosts/{HELPER_NAME}.json"),
            content: helper,
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        ModeratorKeypair, ReleaseKeyHolders, StarterProfileKind, UnlistedSites, UnlistedSitesMode,
        build_starter_policy, sign_policy,
    };

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";
    const HELPER: &str = "/usr/libexec/vigil-browser-helper";

    fn state() -> DaemonState {
        let ally = ModeratorKeypair::from_secret_bytes(&[0x11; 32]);
        let holders = ReleaseKeyHolders::at_enrollment(vec![ally.public_key().clone()], 2);
        DaemonState::new(
            "dev_1".to_owned(),
            "device-secret".to_owned(),
            "offline-secret".to_owned(),
            "ally-key".to_owned(),
            "server-key".to_owned(),
            holders.expect("holders"),
        )
    }

    #[test]
    fn a_chromium_browser_gets_the_keys_and_the_helper_for_this_extension_only() {
        let [settings, helper] =
            setup_files(ExtensionBrowser::Brave, Some(ID), &state(), HELPER).expect("files");
        assert_eq!(
            settings.path,
            "/etc/brave/policies/managed/vigil-extension.json"
        );
        assert_eq!(
            settings.content["3rdparty"]["extensions"][ID],
            json!({ "device_id": "dev_1", "ally_public_key": "ally-key", "server_public_key": "server-key" })
        );
        assert_eq!(settings.content["NativeMessagingUserLevelHosts"], false);
        assert_eq!(
            helper.path,
            "/etc/opt/chrome/native-messaging-hosts/org.exokomodo.vigil.json"
        );
        assert_eq!(helper.content["path"], HELPER);
        assert_eq!(
            helper.content["allowed_origins"],
            json!([format!("chrome-extension://{ID}/")])
        );
    }

    #[test]
    fn firefox_needs_no_id_and_gets_the_one_in_the_manifest() {
        let manifest = include_str!("../../../browser-ext/manifest.json");
        let manifest: Value = serde_json::from_str(manifest).expect("json");
        assert_eq!(
            manifest["browser_specific_settings"]["gecko"]["id"],
            FIREFOX_EXTENSION_ID
        );
        let mut state = state();
        state.user_id = Some("usr_sam".to_owned());
        let [settings, helper] =
            setup_files(ExtensionBrowser::Firefox, None, &state, HELPER).expect("files");
        assert_eq!(settings.content["data"]["user_id"], "usr_sam");
        assert_eq!(settings.content["name"], FIREFOX_EXTENSION_ID);
        assert_eq!(settings.content["data"]["device_id"], "dev_1");
        assert_eq!(
            helper.content["allowed_extensions"],
            json!([FIREFOX_EXTENSION_ID])
        );
    }

    #[test]
    fn the_settings_say_that_unlisted_sites_are_blocked_if_the_policy_does() {
        let ally = ModeratorKeypair::from_secret_bytes(&[0x11; 32]);
        let mut state = state();
        state.moderator_pk_b64 = ally.public_key().to_base64url();
        let settings = |state: &DaemonState| {
            setup_files(ExtensionBrowser::Firefox, None, state, HELPER)
                .map(|[settings, _]| settings.content["data"]["block_unlisted_sites"].clone())
        };
        assert_eq!(settings(&state), Ok(Value::Null));

        let mut policy = build_starter_policy(
            StarterProfileKind::Standard,
            "pol_1",
            "usr_sam",
            None,
            100,
            30,
        );
        state.policy = Some(sign_policy(&policy, &ally).expect("sign"));
        assert_eq!(settings(&state), Ok(Value::Null));

        policy.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::ApprovedOnly,
            list_sha256: "0".repeat(64),
            starts_at: None,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        });
        state.policy = Some(sign_policy(&policy, &ally).expect("sign"));
        assert_eq!(settings(&state), Ok(json!(true)));

        let hides_pictures = |state: &DaemonState| {
            let files = setup_files(ExtensionBrowser::Firefox, None, state, HELPER);
            files.expect("files")[0].content["data"]["hide_unknown_site_images"].clone()
        };
        assert_eq!(hides_pictures(&state), Value::Null);
        policy.unlisted_sites = None;
        policy.safesearch.hide_unknown_site_images = true;
        state.policy = Some(sign_policy(&policy, &ally).expect("sign"));
        assert_eq!(hides_pictures(&state), json!(true));
        assert_eq!(settings(&state), Ok(Value::Null));

        let stranger = ModeratorKeypair::from_secret_bytes(&[0x22; 32]);
        state.policy = Some(sign_policy(&policy, &stranger).expect("sign"));
        settings(&state).expect_err("signed by somebody else");
    }

    #[test]
    fn every_file_for_every_browser_is_removed_after_a_release() {
        use std::collections::BTreeSet;
        let named: BTreeSet<_> = all_files().into_iter().map(|(_, file)| file.path).collect();
        assert_eq!(named, EXTENSION_FILES.map(str::to_owned).into());
    }

    fn all_files() -> Vec<(ExtensionBrowser, SetupFile)> {
        let browsers = <ExtensionBrowser as clap::ValueEnum>::value_variants();
        let files = |browser: &ExtensionBrowser| {
            setup_files(*browser, Some(ID), &state(), HELPER)
                .expect("files")
                .map(|file| (*browser, file))
        };
        browsers.iter().flat_map(files).collect()
    }

    #[test]
    fn browsers_that_share_a_file_agree_on_what_is_in_it() {
        let mut shared = 0;
        let files = all_files();
        for (browser, file) in &files {
            for (other, theirs) in &files {
                if browser != other && file.path == theirs.path {
                    assert_eq!(file.content, theirs.content, "{browser:?} and {other:?}");
                    shared += 1;
                }
            }
        }
        assert!(shared > 0, "nothing was compared");
    }

    #[test]
    fn the_settings_are_beside_the_policies_that_each_chromium_browser_reads() {
        use crate::templates::CHROMIUM_BROWSERS;
        let settings = all_files()
            .into_iter()
            .map(|(_, file)| file.path)
            .filter(|path| path.contains("/policies/"));
        let named: std::collections::BTreeSet<_> = settings.collect();
        let policies = CHROMIUM_BROWSERS
            .iter()
            .map(|browser| browser.path.replace("/vigil.json", "/vigil-extension.json"));
        assert_eq!(named, policies.collect());
    }

    #[test]
    fn a_missing_or_wrong_id_is_refused() {
        for id in [
            None,
            Some(""),
            Some("*"),
            Some(FIREFOX_EXTENSION_ID),
            Some(&ID[1..]),
        ] {
            setup_files(ExtensionBrowser::Chromium, id, &state(), HELPER).expect_err("no ID");
        }
    }

    #[test]
    fn no_secret_of_the_device_is_in_the_files() {
        for (browser, file) in all_files() {
            assert!(!file.content.to_string().contains("secret"), "{browser:?}");
        }
    }
}
