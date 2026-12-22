//! Apple `.mobileconfig` XML plist configuration profile generator (`unsafe_code = "forbid"`).
//!
//! Produces deterministic, properly XML-escaped macOS/iOS MDM configuration profiles locking:
//! - `com.apple.system-extension-policy` (`AllowUserOverrides = false`)
//! - `com.apple.webcontent-filter` (`NEFilterDataProvider`)
//! - `com.apple.dnsProxy.managed` (`NEDNSProxyProvider`)
//! - `com.apple.applicationaccess` (`allowCloudPrivateRelay = false`, `forceAutomaticDateAndTime = true`)
//! - Top-level `PayloadRemovalDisallowed = true`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default Apple app bundle identifier for the Vigil container app.
pub const DEFAULT_APP_BUNDLE_ID: &str = "com.exokomodo.vigil";
/// Default bundle identifier for the macOS `NEFilterDataProvider` System Extension.
pub const DEFAULT_FILTER_EXTENSION_BUNDLE_ID: &str = "com.exokomodo.vigil.netext";
/// Default bundle identifier for the `NEDNSProxyProvider` System Extension.
pub const DEFAULT_DNS_PROXY_BUNDLE_ID: &str = "com.exokomodo.vigil.dnsproxy";
/// Default Apple MDM `AccessRights` bitmask (full supervised management: 8191 = `0x1FFF`).
pub const DEFAULT_MDM_ACCESS_RIGHTS: u32 = 8191;

/// Configuration options for generating a locked Apple `.mobileconfig` profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct MobileConfigOptions {
    /// Enrolled Vigil device identifier (`dev_...`) used to derive deterministic UUIDs.
    pub device_id: String,
    /// Human-readable device name shown in profile descriptions.
    pub device_name: String,
    /// Organization name shown in macOS Profiles / System Settings.
    pub organization: String,
    /// Apple Developer Team Identifier (`10-char` uppercase alphanumeric, e.g., `ABCDE12345`).
    pub team_identifier: String,
    /// Container app bundle identifier (e.g., `com.exokomodo.vigil`).
    pub app_bundle_id: String,
    /// Content-filter System Extension bundle identifier.
    pub filter_extension_bundle_id: String,
    /// Optional designated code-signing requirement for the content-filter extension.
    pub filter_designated_requirement: Option<String>,
    /// Managed DNS proxy System Extension bundle identifier.
    pub dns_proxy_bundle_id: String,
    /// Optional designated code-signing requirement for the DNS proxy extension.
    pub dns_proxy_designated_requirement: Option<String>,
    /// Self-hosted `vigil-server` base URL embedded in extension `VendorConfig`/`ProviderConfiguration`.
    pub server_url: String,
    /// Top-level `PayloadRemovalDisallowed` lock (default: `true`).
    pub payload_removal_disallowed: bool,
    /// Include macOS `com.apple.system-extension-policy` payload (default: `true`; set `false` for iOS-only profiles).
    pub include_system_extension_policy: bool,
    /// `com.apple.system-extension-policy` `AllowUserOverrides` (default: `false`).
    pub allow_user_overrides: bool,
    /// `com.apple.applicationaccess` `allowAppRemoval` (default: `false` for Supervised Tier 2).
    pub allow_app_removal: bool,
    /// `com.apple.applicationaccess` `allowVPNCreation` (default: `false` for Supervised Tier 2).
    pub allow_vpn_creation: bool,
    /// `com.apple.applicationaccess` `allowCloudPrivateRelay = false` (default: `true`).
    pub disable_icloud_private_relay: bool,
    /// `com.apple.applicationaccess` `forceAutomaticDateAndTime = true` (default: `true`).
    pub force_automatic_date_and_time: bool,
    /// Include the `com.apple.webcontent-filter` payload (default: `true`).
    pub include_webcontent_filter: bool,
    /// Include the `com.apple.dnsProxy.managed` payload (default: `true`).
    pub include_dns_proxy: bool,
}

impl MobileConfigOptions {
    /// Construct hardened Tier 2 defaults for `device_id` (macOS + shared Apple locks).
    #[must_use]
    pub fn hardened_defaults(
        device_id: impl Into<String>,
        device_name: impl Into<String>,
        team_identifier: impl Into<String>,
        server_url: impl Into<String>,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            device_name: device_name.into(),
            organization: "ExoKomodo Vigil".to_owned(),
            team_identifier: team_identifier.into(),
            app_bundle_id: DEFAULT_APP_BUNDLE_ID.to_owned(),
            filter_extension_bundle_id: DEFAULT_FILTER_EXTENSION_BUNDLE_ID.to_owned(),
            filter_designated_requirement: None,
            dns_proxy_bundle_id: DEFAULT_DNS_PROXY_BUNDLE_ID.to_owned(),
            dns_proxy_designated_requirement: None,
            server_url: server_url.into(),
            payload_removal_disallowed: true,
            include_system_extension_policy: true,
            allow_user_overrides: false,
            allow_app_removal: false,
            allow_vpn_creation: false,
            disable_icloud_private_relay: true,
            force_automatic_date_and_time: true,
            include_webcontent_filter: true,
            include_dns_proxy: true,
        }
    }

    /// Construct hardened Supervised iOS/iPadOS Tier 2 defaults (`allowAppRemoval = false`,
    /// `allowVPNCreation = false`, `allowCloudPrivateRelay = false`,
    /// `forceAutomaticDateAndTime = true`, `PayloadRemovalDisallowed = true`,
    /// `NEFilterDataProvider` + `NEDNSProxyProvider`).
    #[must_use]
    pub fn ios_supervised_defaults(
        device_id: impl Into<String>,
        device_name: impl Into<String>,
        team_identifier: impl Into<String>,
        server_url: impl Into<String>,
    ) -> Self {
        let mut opts = Self::hardened_defaults(device_id, device_name, team_identifier, server_url);
        opts.include_system_extension_policy = false;
        opts
    }
}

/// Configuration options for generating a `com.apple.mdm` enrollment `.mobileconfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmEnrollmentProfileOptions {
    /// Enrolled Vigil device identifier (`dev_...`) used for deterministic UUIDs and check-in binding.
    pub device_id: String,
    /// Human-readable device name shown in Apple Settings.
    pub device_name: String,
    /// Organization name shown in Apple Profiles / MDM enrollment UI.
    pub organization: String,
    /// Apple MDM Check-In URL (e.g.,
    /// `https://vigil.example.test/api/v1/mdm/checkin?device_id=dev_1&secret=...`). Contains the enrollment secret.
    pub checkin_url: String,
    /// Apple MDM Server Command URL (e.g.,
    /// `https://vigil.example.test/api/v1/mdm/connect?device_id=dev_1&secret=...`). Contains the enrollment secret.
    pub server_url: String,
    /// APNs MDM Push Certificate topic (e.g., `com.apple.mgmt.External.<uuid>`).
    pub topic: String,
    /// Apple MDM `AccessRights` bitmask (default: `8191` for full supervised device management).
    pub access_rights: u32,
    /// Whether the device signs MDM HTTP requests (`SignMessage`, default: `true`).
    pub sign_message: bool,
    /// Optional explicit identity certificate payload UUID referenced by `IdentityCertificateUUID`.
    pub identity_certificate_uuid: Option<String>,
    /// Lock the MDM enrollment profile against user removal on supervised devices (default: `true`).
    pub payload_removal_disallowed: bool,
}

impl MdmEnrollmentProfileOptions {
    /// Construct hardened Supervised Tier 2 MDM enrollment profile defaults pointing at `base_server_url`.
    ///
    /// `enrollment_secret` must be URL-safe (base64url). It goes into both URLs, because a URL is the only
    /// thing in the profile that the device repeats on every request.
    #[must_use]
    pub fn supervised_defaults(
        device_id: impl Into<String>,
        device_name: impl Into<String>,
        base_server_url: &str,
        enrollment_secret: &str,
        topic: impl Into<String>,
    ) -> Self {
        let device_id = device_id.into();
        let base = base_server_url.trim_end_matches('/');
        let credentials = format!("device_id={device_id}&secret={enrollment_secret}");
        let checkin_url = format!("{base}/api/v1/mdm/checkin?{credentials}");
        let server_url = format!("{base}/api/v1/mdm/connect?{credentials}");
        Self {
            device_id,
            device_name: device_name.into(),
            organization: "ExoKomodo Vigil".to_owned(),
            checkin_url,
            server_url,
            topic: topic.into(),
            access_rights: DEFAULT_MDM_ACCESS_RIGHTS,
            sign_message: true,
            identity_certificate_uuid: None,
            payload_removal_disallowed: true,
        }
    }
}

/// Apple MDM command payloads rendered into XML plists for `PUT /api/v1/mdm/connect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request_type")]
pub enum MdmCommand {
    /// Install a `.mobileconfig` profile (standard base64-encoded XML plist bytes).
    InstallProfile {
        /// Base64-encoded `.mobileconfig` payload bytes.
        payload_b64: String,
    },
    /// Query active device restrictions.
    Restrictions {
        /// Whether to restrict results to profile-originated restrictions only.
        #[serde(default = "default_true")]
        profile_restrictions: bool,
    },
    /// Query installed applications on the managed device.
    InstalledApplicationList {
        /// Whether to list only MDM-managed apps (`false` lists all installed apps).
        #[serde(default)]
        managed_apps_only: bool,
    },
    /// Immediately lock the device screen (optional message, phone number, and 6-char macOS PIN).
    DeviceLock {
        /// Optional lock-screen message.
        #[serde(default)]
        message: Option<String>,
        /// Optional callback phone number displayed on lock screen.
        #[serde(default)]
        phone_number: Option<String>,
        /// Optional 6-character PIN (macOS Find My / `DeviceLock`).
        #[serde(default)]
        pin: Option<String>,
    },
    /// Remove a previously installed configuration profile by `PayloadIdentifier` (clean unenroll).
    RemoveProfile {
        /// Target profile `PayloadIdentifier` to remove.
        identifier: String,
    },
}

const fn default_true() -> bool {
    true
}

impl MdmCommand {
    /// Canonical Apple MDM `RequestType` string.
    #[must_use]
    pub const fn request_type(&self) -> &'static str {
        match self {
            Self::InstallProfile { .. } => "InstallProfile",
            Self::Restrictions { .. } => "Restrictions",
            Self::InstalledApplicationList { .. } => "InstalledApplicationList",
            Self::DeviceLock { .. } => "DeviceLock",
            Self::RemoveProfile { .. } => "RemoveProfile",
        }
    }
}

/// Typed value parsed from a flat Apple XML plist `<dict>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlistValue {
    /// `<string>...</string>`
    String(String),
    /// `<data>...</data>` (whitespace stripped base64 payload)
    Data(String),
    /// `<integer>...</integer>`
    Integer(i64),
    /// `<true/>` or `<false/>`
    Bool(bool),
    /// Nested `<dict>...</dict>` or `<array>...</array>` raw inner XML preserved verbatim.
    RawXml(String),
}

impl PlistValue {
    /// Borrow the underlying text for `String` or `Data` values.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) | Self::Data(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Errors returned while parsing an Apple XML plist dictionary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlistError {
    /// Missing root `<dict>` container.
    #[error("invalid XML plist: missing root <dict>")]
    MissingRootDict,

    /// Malformed XML tag or missing closing tag.
    #[error("malformed XML plist: {0}")]
    Malformed(String),
}

/// Deterministically derive an uppercase RFC 4122 v5-style UUID from `(device_id, role)`.
#[must_use]
pub fn deterministic_profile_uuid(device_id: &str, role: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"exokomodo-vigil:mobileconfig:v1:");
    hasher.update(device_id.as_bytes());
    hasher.update(b":");
    hasher.update(role.as_bytes());
    let digest = hasher.finalize();

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 and variant 10xx bits.
    bytes[6] = (bytes[6] & 0x0F) | 0x50;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;

    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Escape special XML characters (`&`, `<`, `>`, `"`, `'`) for safe XML plist interpolation.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Render a complete Apple `.mobileconfig` XML configuration profile for macOS/iOS MDM.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_mobileconfig(opts: &MobileConfigOptions) -> String {
    let profile_uuid = deterministic_profile_uuid(&opts.device_id, "profile");
    let sysext_uuid = deterministic_profile_uuid(&opts.device_id, "system-extension-policy");
    let filter_uuid = deterministic_profile_uuid(&opts.device_id, "webcontent-filter");
    let dns_uuid = deterministic_profile_uuid(&opts.device_id, "dns-proxy");
    let access_uuid = deterministic_profile_uuid(&opts.device_id, "applicationaccess");

    let device_slug = sanitize_identifier_segment(&opts.device_id);
    let root_identifier = format!("com.exokomodo.vigil.profile.{device_slug}");
    let org_xml = xml_escape(&opts.organization);
    let device_id_xml = xml_escape(&opts.device_id);
    let device_name_xml = xml_escape(&opts.device_name);
    let team_id_xml = xml_escape(&opts.team_identifier);
    let app_bundle_xml = xml_escape(&opts.app_bundle_id);
    let filter_bundle_xml = xml_escape(&opts.filter_extension_bundle_id);
    let dns_bundle_xml = xml_escape(&opts.dns_proxy_bundle_id);
    let server_url_xml = xml_escape(&opts.server_url);

    let filter_req = opts.filter_designated_requirement.clone().unwrap_or_else(|| {
        format!(
            "identifier \"{}\" and anchor apple generic and certificate leaf[subject.OU] = \"{}\"",
            opts.filter_extension_bundle_id, opts.team_identifier
        )
    });
    let dns_req = opts
        .dns_proxy_designated_requirement
        .clone()
        .unwrap_or_else(|| {
            format!(
                "identifier \"{}\" and anchor apple generic and certificate leaf[subject.OU] = \"{}\"",
                opts.dns_proxy_bundle_id, opts.team_identifier
            )
        });
    let filter_req_xml = xml_escape(&filter_req);
    let dns_req_xml = xml_escape(&dns_req);

    let mut out = String::with_capacity(4096);
    out.push_str(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
"#,
    );

    // 1. System Extension Policy (AllowUserOverrides = false, macOS)
    if opts.include_system_extension_policy {
        let _ = write!(
            out,
            "\t\t<dict>\n\
\t\t\t<key>AllowUserOverrides</key>\n\
\t\t\t{allow_overrides}\n\
\t\t\t<key>AllowedSystemExtensions</key>\n\
\t\t\t<dict>\n\
\t\t\t\t<key>{team_id_xml}</key>\n\
\t\t\t\t<array>\n\
\t\t\t\t\t<string>{filter_bundle_xml}</string>\n\
\t\t\t\t\t<string>{dns_bundle_xml}</string>\n\
\t\t\t\t</array>\n\
\t\t\t</dict>\n\
\t\t\t<key>AllowedTeamIdentifiers</key>\n\
\t\t\t<array>\n\
\t\t\t\t<string>{team_id_xml}</string>\n\
\t\t\t</array>\n\
\t\t\t<key>PayloadDescription</key>\n\
\t\t\t<string>Approves and locks Vigil Network System Extensions without user override.</string>\n\
\t\t\t<key>PayloadDisplayName</key>\n\
\t\t\t<string>Vigil System Extension Policy</string>\n\
\t\t\t<key>PayloadIdentifier</key>\n\
\t\t\t<string>{root_identifier}.sysext</string>\n\
\t\t\t<key>PayloadOrganization</key>\n\
\t\t\t<string>{org_xml}</string>\n\
\t\t\t<key>PayloadType</key>\n\
\t\t\t<string>com.apple.system-extension-policy</string>\n\
\t\t\t<key>PayloadUUID</key>\n\
\t\t\t<string>{sysext_uuid}</string>\n\
\t\t\t<key>PayloadVersion</key>\n\
\t\t\t<integer>1</integer>\n\
\t\t</dict>\n",
            allow_overrides = plist_bool(opts.allow_user_overrides),
        );
    }

    // 2. Web Content Filter (NEFilterDataProvider)
    if opts.include_webcontent_filter {
        let _ = write!(
            out,
            "\t\t<dict>\n\
\t\t\t<key>FilterDataProviderBundleIdentifier</key>\n\
\t\t\t<string>{filter_bundle_xml}</string>\n\
\t\t\t<key>FilterDataProviderDesignatedRequirement</key>\n\
\t\t\t<string>{filter_req_xml}</string>\n\
\t\t\t<key>FilterGrade</key>\n\
\t\t\t<string>inspector</string>\n\
\t\t\t<key>FilterPackets</key>\n\
\t\t\t<false/>\n\
\t\t\t<key>FilterSockets</key>\n\
\t\t\t<true/>\n\
\t\t\t<key>FilterType</key>\n\
\t\t\t<string>Plugin</string>\n\
\t\t\t<key>PayloadDescription</key>\n\
\t\t\t<string>Enforces Vigil Layer 2/4 TLS SNI, QUIC, and anti-bypass network filtering.</string>\n\
\t\t\t<key>PayloadDisplayName</key>\n\
\t\t\t<string>Vigil Content Filter</string>\n\
\t\t\t<key>PayloadIdentifier</key>\n\
\t\t\t<string>{root_identifier}.webcontent-filter</string>\n\
\t\t\t<key>PayloadOrganization</key>\n\
\t\t\t<string>{org_xml}</string>\n\
\t\t\t<key>PayloadType</key>\n\
\t\t\t<string>com.apple.webcontent-filter</string>\n\
\t\t\t<key>PayloadUUID</key>\n\
\t\t\t<string>{filter_uuid}</string>\n\
\t\t\t<key>PayloadVersion</key>\n\
\t\t\t<integer>1</integer>\n\
\t\t\t<key>PluginBundleID</key>\n\
\t\t\t<string>{app_bundle_xml}</string>\n\
\t\t\t<key>UserDefinedName</key>\n\
\t\t\t<string>Vigil Network Filter ({device_name_xml})</string>\n\
\t\t\t<key>VendorConfig</key>\n\
\t\t\t<dict>\n\
\t\t\t\t<key>DeviceID</key>\n\
\t\t\t\t<string>{device_id_xml}</string>\n\
\t\t\t\t<key>ServerURL</key>\n\
\t\t\t\t<string>{server_url_xml}</string>\n\
\t\t\t</dict>\n\
\t\t</dict>\n",
        );
    }

    // 3. Managed DNS Proxy (NEDNSProxyProvider)
    if opts.include_dns_proxy {
        let _ = write!(
            out,
            "\t\t<dict>\n\
\t\t\t<key>PayloadDescription</key>\n\
\t\t\t<string>Routes all device DNS queries through Vigil for SafeSearch, ECH stripping, and category enforcement.</string>\n\
\t\t\t<key>PayloadDisplayName</key>\n\
\t\t\t<string>Vigil Managed DNS Proxy</string>\n\
\t\t\t<key>PayloadIdentifier</key>\n\
\t\t\t<string>{root_identifier}.dns-proxy</string>\n\
\t\t\t<key>PayloadOrganization</key>\n\
\t\t\t<string>{org_xml}</string>\n\
\t\t\t<key>PayloadType</key>\n\
\t\t\t<string>com.apple.dnsProxy.managed</string>\n\
\t\t\t<key>PayloadUUID</key>\n\
\t\t\t<string>{dns_uuid}</string>\n\
\t\t\t<key>PayloadVersion</key>\n\
\t\t\t<integer>1</integer>\n\
\t\t\t<key>ProviderBundleIdentifier</key>\n\
\t\t\t<string>{dns_bundle_xml}</string>\n\
\t\t\t<key>ProviderConfiguration</key>\n\
\t\t\t<dict>\n\
\t\t\t\t<key>DeviceID</key>\n\
\t\t\t\t<string>{device_id_xml}</string>\n\
\t\t\t\t<key>ServerURL</key>\n\
\t\t\t\t<string>{server_url_xml}</string>\n\
\t\t\t</dict>\n\
\t\t\t<key>ProviderDesignatedRequirement</key>\n\
\t\t\t<string>{dns_req_xml}</string>\n\
\t\t</dict>\n",
        );
    }

    // 4. Restrictions (com.apple.applicationaccess: Supervised iOS/macOS anti-bypass locks)
    let _ = write!(
        out,
        "\t\t<dict>\n\
\t\t\t<key>PayloadDescription</key>\n\
\t\t\t<string>Disables app removal, VPN creation, and iCloud Private Relay, and locks automatic date and time.</string>\n\
\t\t\t<key>PayloadDisplayName</key>\n\
\t\t\t<string>Vigil Anti-Bypass Restrictions</string>\n\
\t\t\t<key>PayloadIdentifier</key>\n\
\t\t\t<string>{root_identifier}.restrictions</string>\n\
\t\t\t<key>PayloadOrganization</key>\n\
\t\t\t<string>{org_xml}</string>\n\
\t\t\t<key>PayloadType</key>\n\
\t\t\t<string>com.apple.applicationaccess</string>\n\
\t\t\t<key>PayloadUUID</key>\n\
\t\t\t<string>{access_uuid}</string>\n\
\t\t\t<key>PayloadVersion</key>\n\
\t\t\t<integer>1</integer>\n\
\t\t\t<key>allowAppRemoval</key>\n\
\t\t\t{allow_app_removal}\n\
\t\t\t<key>allowCloudPrivateRelay</key>\n\
\t\t\t{allow_private_relay}\n\
\t\t\t<key>allowVPNCreation</key>\n\
\t\t\t{allow_vpn_creation}\n\
\t\t\t<key>forceAutomaticDateAndTime</key>\n\
\t\t\t{force_auto_time}\n\
\t\t</dict>\n",
        allow_app_removal = plist_bool(opts.allow_app_removal),
        allow_private_relay = plist_bool(!opts.disable_icloud_private_relay),
        allow_vpn_creation = plist_bool(opts.allow_vpn_creation),
        force_auto_time = plist_bool(opts.force_automatic_date_and_time),
    );

    // Top-level profile metadata
    let _ = write!(
        out,
        "\t</array>\n\
\t<key>PayloadDescription</key>\n\
\t<string>Hardened Vigil Tier 2 supervision and network enforcement profile for {device_name_xml} ({device_id_xml}).</string>\n\
\t<key>PayloadDisplayName</key>\n\
\t<string>Vigil Protection Profile ({device_name_xml})</string>\n\
\t<key>PayloadIdentifier</key>\n\
\t<string>{root_identifier}</string>\n\
\t<key>PayloadOrganization</key>\n\
\t<string>{org_xml}</string>\n\
\t<key>PayloadRemovalDisallowed</key>\n\
\t{removal_disallowed}\n\
\t<key>PayloadScope</key>\n\
\t<string>System</string>\n\
\t<key>PayloadType</key>\n\
\t<string>Configuration</string>\n\
\t<key>PayloadUUID</key>\n\
\t<string>{profile_uuid}</string>\n\
\t<key>PayloadVersion</key>\n\
\t<integer>1</integer>\n\
</dict>\n\
</plist>\n",
        removal_disallowed = plist_bool(opts.payload_removal_disallowed),
    );

    out
}

/// Render a deterministic Apple `com.apple.mdm` enrollment `.mobileconfig` profile
/// targeting a self-hosted `vigil-server` MDM endpoint.
#[must_use]
pub fn render_mdm_enrollment_mobileconfig(opts: &MdmEnrollmentProfileOptions) -> String {
    let profile_uuid = deterministic_profile_uuid(&opts.device_id, "mdm-enroll-profile");
    let mdm_uuid = deterministic_profile_uuid(&opts.device_id, "mdm-payload");
    let cert_uuid = opts
        .identity_certificate_uuid
        .clone()
        .unwrap_or_else(|| deterministic_profile_uuid(&opts.device_id, "mdm-identity-cert"));

    let device_slug = sanitize_identifier_segment(&opts.device_id);
    let root_identifier = format!("com.exokomodo.vigil.mdm.{device_slug}");
    let org_xml = xml_escape(&opts.organization);
    let device_id_xml = xml_escape(&opts.device_id);
    let device_name_xml = xml_escape(&opts.device_name);
    let checkin_url_xml = xml_escape(&opts.checkin_url);
    let server_url_xml = xml_escape(&opts.server_url);
    let topic_xml = xml_escape(&opts.topic);
    let cert_uuid_xml = xml_escape(&cert_uuid);

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>AccessRights</key>
			<integer>{access_rights}</integer>
			<key>CheckInURL</key>
			<string>{checkin_url_xml}</string>
			<key>CheckOutWhenRemoved</key>
			<true/>
			<key>IdentityCertificateUUID</key>
			<string>{cert_uuid_xml}</string>
			<key>PayloadDescription</key>
			<string>Enrolls {device_name_xml} ({device_id_xml}) into self-hosted Vigil MDM.</string>
			<key>PayloadDisplayName</key>
			<string>Vigil Mobile Device Management</string>
			<key>PayloadIdentifier</key>
			<string>{root_identifier}.service</string>
			<key>PayloadOrganization</key>
			<string>{org_xml}</string>
			<key>PayloadType</key>
			<string>com.apple.mdm</string>
			<key>PayloadUUID</key>
			<string>{mdm_uuid}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>ServerCapabilities</key>
			<array>
				<string>com.apple.mdm.per-user-connections</string>
			</array>
			<key>ServerURL</key>
			<string>{server_url_xml}</string>
			<key>SignMessage</key>
			{sign_message}
			<key>Topic</key>
			<string>{topic_xml}</string>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Self-hosted Vigil Supervised MDM Enrollment Profile for {device_name_xml} ({device_id_xml}).</string>
	<key>PayloadDisplayName</key>
	<string>Vigil MDM Enrollment ({device_name_xml})</string>
	<key>PayloadIdentifier</key>
	<string>{root_identifier}</string>
	<key>PayloadOrganization</key>
	<string>{org_xml}</string>
	<key>PayloadRemovalDisallowed</key>
	{removal_disallowed}
	<key>PayloadScope</key>
	<string>System</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{profile_uuid}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
"#,
        access_rights = opts.access_rights,
        sign_message = plist_bool(opts.sign_message),
        removal_disallowed = plist_bool(opts.payload_removal_disallowed),
    )
}

/// Render an Apple MDM command XML plist envelope (`CommandUUID` + `Command` dictionary)
/// returned by `PUT /api/v1/mdm/connect`.
#[must_use]
pub fn render_mdm_command_plist(command_uuid: &str, command: &MdmCommand) -> String {
    let uuid_xml = xml_escape(command_uuid);
    let mut body = String::with_capacity(512);

    match command {
        MdmCommand::InstallProfile { payload_b64 } => {
            let cleaned_b64: String = payload_b64.chars().filter(|c| !c.is_whitespace()).collect();
            let _ = write!(
                body,
                "\t\t<key>Payload</key>\n\t\t<data>{cleaned_b64}</data>\n\
                 \t\t<key>RequestType</key>\n\t\t<string>InstallProfile</string>\n"
            );
        }
        MdmCommand::Restrictions {
            profile_restrictions,
        } => {
            let _ = write!(
                body,
                "\t\t<key>ProfileRestrictions</key>\n\t\t{flag}\n\
                 \t\t<key>RequestType</key>\n\t\t<string>Restrictions</string>\n",
                flag = plist_bool(*profile_restrictions),
            );
        }
        MdmCommand::InstalledApplicationList { managed_apps_only } => {
            let _ = write!(
                body,
                "\t\t<key>ManagedAppsOnly</key>\n\t\t{flag}\n\
                 \t\t<key>RequestType</key>\n\t\t<string>InstalledApplicationList</string>\n",
                flag = plist_bool(*managed_apps_only),
            );
        }
        MdmCommand::DeviceLock {
            message,
            phone_number,
            pin,
        } => {
            if let Some(msg) = message {
                let _ = write!(
                    body,
                    "\t\t<key>Message</key>\n\t\t<string>{}</string>\n",
                    xml_escape(msg)
                );
            }
            if let Some(phone) = phone_number {
                let _ = write!(
                    body,
                    "\t\t<key>PhoneNumber</key>\n\t\t<string>{}</string>\n",
                    xml_escape(phone)
                );
            }
            if let Some(pin_code) = pin {
                let _ = write!(
                    body,
                    "\t\t<key>PIN</key>\n\t\t<string>{}</string>\n",
                    xml_escape(pin_code)
                );
            }
            body.push_str("\t\t<key>RequestType</key>\n\t\t<string>DeviceLock</string>\n");
        }
        MdmCommand::RemoveProfile { identifier } => {
            let _ = write!(
                body,
                "\t\t<key>Identifier</key>\n\t\t<string>{}</string>\n\
                 \t\t<key>RequestType</key>\n\t\t<string>RemoveProfile</string>\n",
                xml_escape(identifier),
            );
        }
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Command</key>
	<dict>
{body}	</dict>
	<key>CommandUUID</key>
	<string>{uuid_xml}</string>
</dict>
</plist>
"#
    )
}

/// Unescape standard XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`).
#[must_use]
pub fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        if let Some(rem) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = rem;
        } else if let Some(rem) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = rem;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Parse the top-level `<dict>` of an Apple XML plist (e.g., MDM `CheckIn` or `Connect` payloads)
/// into a deterministic key-value map (`unsafe_code = "forbid"`, zero external XML crate required).
///
/// # Errors
///
/// Returns [`PlistError`] if the document lacks a root `<dict>` or contains malformed tags.
pub fn parse_plist_dict(xml: &str) -> Result<BTreeMap<String, PlistValue>, PlistError> {
    let start_idx = xml.find("<dict>").ok_or(PlistError::MissingRootDict)? + "<dict>".len();
    let end_idx = find_matching_close_tag(xml, start_idx, "dict")
        .ok_or_else(|| PlistError::Malformed("unclosed root <dict>".to_owned()))?;
    let mut slice = &xml[start_idx..end_idx];
    let mut map = BTreeMap::new();

    loop {
        slice = skip_ws_and_comments(slice);
        if slice.is_empty() {
            break;
        }
        let Some(after_key_open) = slice.strip_prefix("<key>") else {
            return Err(PlistError::Malformed(format!(
                "expected <key>, found {:?}",
                &slice[..slice.len().min(32)]
            )));
        };
        let Some(key_end) = after_key_open.find("</key>") else {
            return Err(PlistError::Malformed("unclosed <key>".to_owned()));
        };
        let key = xml_unescape(after_key_open[..key_end].trim());
        slice = skip_ws_and_comments(&after_key_open[key_end + "</key>".len()..]);

        let (val, remainder) = parse_next_plist_value(slice)?;
        map.insert(key, val);
        slice = remainder;
    }

    Ok(map)
}

fn skip_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_comment) = s.strip_prefix("<!--")
            && let Some(end) = after_comment.find("-->")
        {
            s = &after_comment[end + 3..];
            continue;
        }
        return s;
    }
}

fn parse_next_plist_value(slice: &str) -> Result<(PlistValue, &str), PlistError> {
    if let Some(rest) = slice.strip_prefix("<true/>") {
        return Ok((PlistValue::Bool(true), rest));
    }
    if let Some(rest) = slice.strip_prefix("<false/>") {
        return Ok((PlistValue::Bool(false), rest));
    }
    if let Some(rest) = slice.strip_prefix("<string/>") {
        return Ok((PlistValue::String(String::new()), rest));
    }
    if let Some(rest) = slice.strip_prefix("<data/>") {
        return Ok((PlistValue::Data(String::new()), rest));
    }
    if let Some(after) = slice.strip_prefix("<string>") {
        let end = after
            .find("</string>")
            .ok_or_else(|| PlistError::Malformed("unclosed <string>".to_owned()))?;
        let text = xml_unescape(&after[..end]);
        return Ok((PlistValue::String(text), &after[end + "</string>".len()..]));
    }
    if let Some(after) = slice.strip_prefix("<data>") {
        let end = after
            .find("</data>")
            .ok_or_else(|| PlistError::Malformed("unclosed <data>".to_owned()))?;
        let cleaned: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        return Ok((PlistValue::Data(cleaned), &after[end + "</data>".len()..]));
    }
    if let Some(after) = slice.strip_prefix("<integer>") {
        let end = after
            .find("</integer>")
            .ok_or_else(|| PlistError::Malformed("unclosed <integer>".to_owned()))?;
        let parsed: i64 = after[..end]
            .trim()
            .parse()
            .map_err(|_| PlistError::Malformed("invalid <integer>".to_owned()))?;
        return Ok((
            PlistValue::Integer(parsed),
            &after[end + "</integer>".len()..],
        ));
    }
    if let Some(after) = slice.strip_prefix("<date>") {
        let end = after
            .find("</date>")
            .ok_or_else(|| PlistError::Malformed("unclosed <date>".to_owned()))?;
        return Ok((
            PlistValue::String(after[..end].trim().to_owned()),
            &after[end + "</date>".len()..],
        ));
    }
    for container in ["dict", "array"] {
        let open = format!("<{container}>");
        let empty = format!("<{container}/>");
        if let Some(rest) = slice.strip_prefix(&empty) {
            return Ok((PlistValue::RawXml(String::new()), rest));
        }
        if let Some(after) = slice.strip_prefix(&open) {
            let close_start = find_matching_close_tag(after, 0, container)
                .ok_or_else(|| PlistError::Malformed(format!("unclosed <{container}>")))?;
            let close_len = container.len() + 3; // "</{container}>"
            let inner = after[..close_start].to_owned();
            return Ok((PlistValue::RawXml(inner), &after[close_start + close_len..]));
        }
    }

    Err(PlistError::Malformed(format!(
        "unsupported or unexpected plist value at {:?}",
        &slice[..slice.len().min(32)]
    )))
}

fn find_matching_close_tag(haystack: &str, start: usize, tag: &str) -> Option<usize> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut depth = 1usize;
    let mut pos = start;

    while pos < haystack.len() {
        let rem = &haystack[pos..];
        let next_open = rem.find(&open);
        let next_close = rem.find(&close)?;

        if let Some(o) = next_open
            && o < next_close
        {
            depth += 1;
            pos += o + open.len();
        } else {
            depth -= 1;
            if depth == 0 {
                return Some(pos + next_close);
            }
            pos += next_close + close.len();
        }
    }
    None
}

const fn plist_bool(value: bool) -> &'static str {
    if value { "<true/>" } else { "<false/>" }
}

fn sanitize_identifier_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "device".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_deterministic_locked_mobileconfig_with_xml_escaping() {
        let mut opts = MobileConfigOptions::hardened_defaults(
            "dev_01MACBOOK",
            "Alice's <MacBook> & Studio",
            "TEAM123456",
            "https://vigil.example.test:8443/?a=1&b=2",
        );
        opts.organization = "ExoKomodo <Friends & Family>".to_owned();

        let xml1 = render_mobileconfig(&opts);
        let xml2 = render_mobileconfig(&opts);
        assert_eq!(xml1, xml2, "profile output must be 100% deterministic");

        // Required Apple MDM payload types & anti-bypass locks
        assert!(xml1.contains("<string>com.apple.system-extension-policy</string>"));
        assert!(xml1.contains("<key>AllowUserOverrides</key>\n\t\t\t<false/>"));
        assert!(xml1.contains("<string>com.apple.webcontent-filter</string>"));
        assert!(xml1.contains("<string>com.apple.dnsProxy.managed</string>"));
        assert!(xml1.contains("<string>com.apple.applicationaccess</string>"));
        assert!(xml1.contains("<key>allowAppRemoval</key>\n\t\t\t<false/>"));
        assert!(xml1.contains("<key>allowVPNCreation</key>\n\t\t\t<false/>"));
        assert!(xml1.contains("<key>allowCloudPrivateRelay</key>\n\t\t\t<false/>"));
        assert!(xml1.contains("<key>forceAutomaticDateAndTime</key>\n\t\t\t<true/>"));
        assert!(xml1.contains("<key>PayloadRemovalDisallowed</key>\n\t<true/>"));

        // XML escaping checks
        assert!(xml1.contains("Alice&apos;s &lt;MacBook&gt; &amp; Studio"));
        assert!(xml1.contains("ExoKomodo &lt;Friends &amp; Family&gt;"));
        assert!(xml1.contains("https://vigil.example.test:8443/?a=1&amp;b=2"));
        assert!(!xml1.contains("<MacBook>"));
    }

    #[test]
    fn deterministic_uuid_is_role_and_device_scoped() {
        let u1 = deterministic_profile_uuid("dev_A", "profile");
        let u1_repeat = deterministic_profile_uuid("dev_A", "profile");
        let u2 = deterministic_profile_uuid("dev_A", "dns-proxy");
        let u3 = deterministic_profile_uuid("dev_B", "profile");

        assert_eq!(u1, u1_repeat);
        assert_ne!(u1, u2);
        assert_ne!(u1, u3);
        assert_eq!(u1.len(), 36);
        assert_eq!(&u1[14..15], "5");
    }

    #[test]
    fn generates_supervised_ios_mdm_enrollment_and_command_plists() {
        let ios_opts = MobileConfigOptions::ios_supervised_defaults(
            "dev_01IPHONE",
            "Alice iPhone",
            "TEAM123456",
            "https://vigil.example.test",
        );
        let ios_xml = render_mobileconfig(&ios_opts);
        assert!(!ios_xml.contains("<string>com.apple.system-extension-policy</string>"));
        assert!(ios_xml.contains("<key>allowAppRemoval</key>\n\t\t\t<false/>"));
        assert!(ios_xml.contains("<key>allowVPNCreation</key>\n\t\t\t<false/>"));
        assert!(ios_xml.contains("<key>allowCloudPrivateRelay</key>\n\t\t\t<false/>"));
        assert!(ios_xml.contains("<key>forceAutomaticDateAndTime</key>\n\t\t\t<true/>"));
        assert!(ios_xml.contains("<key>PayloadRemovalDisallowed</key>\n\t<true/>"));

        let enroll_opts = MdmEnrollmentProfileOptions::supervised_defaults(
            "dev_01IPHONE",
            "Alice iPhone",
            "https://vigil.example.test",
            "s3cret-value_1",
            "com.apple.mgmt.External.11111111-2222-3333-4444-555555555555",
        );
        let enroll_xml = render_mdm_enrollment_mobileconfig(&enroll_opts);
        assert!(enroll_xml.contains("<string>com.apple.mdm</string>"));
        assert!(enroll_xml.contains(
            "<key>CheckInURL</key>\n\t\t\t<string>https://vigil.example.test/api/v1/mdm/checkin?device_id=dev_01IPHONE&amp;secret=s3cret-value_1</string>"
        ));
        assert!(enroll_xml.contains(
            "<key>ServerURL</key>\n\t\t\t<string>https://vigil.example.test/api/v1/mdm/connect?device_id=dev_01IPHONE&amp;secret=s3cret-value_1</string>"
        ));
        assert!(enroll_xml.contains("<key>AccessRights</key>\n\t\t\t<integer>8191</integer>"));
        assert!(enroll_xml.contains("<key>SignMessage</key>\n\t\t\t<true/>"));
        assert!(enroll_xml.contains("<key>CheckOutWhenRemoved</key>\n\t\t\t<true/>"));

        let install_plist = render_mdm_command_plist(
            "CMD-0001",
            &MdmCommand::InstallProfile {
                payload_b64: "SGVsbG8=".to_owned(),
            },
        );
        assert!(install_plist.contains("<string>CMD-0001</string>"));
        assert!(install_plist.contains("<string>InstallProfile</string>"));
        assert!(install_plist.contains("<data>SGVsbG8=</data>"));

        let parsed = parse_plist_dict(&install_plist).expect("parse command plist");
        assert_eq!(
            parsed.get("CommandUUID"),
            Some(&PlistValue::String("CMD-0001".to_owned()))
        );
        assert!(matches!(parsed.get("Command"), Some(PlistValue::RawXml(_))));
    }

    // Installed profiles are replaced by UUID, so this value must never change.
    #[test]
    fn known_answer_profile_uuid() {
        assert_eq!(
            deterministic_profile_uuid("dev_01KAT", "dns-proxy"),
            "E989FD55-A188-5B68-8976-C91798ACF7C8"
        );
    }
}
