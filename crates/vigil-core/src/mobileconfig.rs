//! Apple `.mobileconfig` XML plist configuration profile generator (`unsafe_code = "forbid"`).
//!
//! Produces deterministic, properly XML-escaped macOS/iOS MDM configuration profiles locking:
//! - `com.apple.system-extension-policy` (`AllowUserOverrides = false`)
//! - `com.apple.webcontent-filter` (`NEFilterDataProvider`)
//! - `com.apple.dnsProxy.managed` (`NEDNSProxyProvider`)
//! - `com.apple.applicationaccess` (`allowCloudPrivateRelay = false`, `forceAutomaticDateAndTime = true`)
//! - Top-level `PayloadRemovalDisallowed = true`.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default Apple app bundle identifier for the Vigil container app.
pub const DEFAULT_APP_BUNDLE_ID: &str = "com.exokomodo.vigil";
/// Default bundle identifier for the macOS `NEFilterDataProvider` System Extension.
pub const DEFAULT_FILTER_EXTENSION_BUNDLE_ID: &str = "com.exokomodo.vigil.netext";
/// Default bundle identifier for the `NEDNSProxyProvider` System Extension.
pub const DEFAULT_DNS_PROXY_BUNDLE_ID: &str = "com.exokomodo.vigil.dnsproxy";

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
    /// `com.apple.system-extension-policy` `AllowUserOverrides` (default: `false`).
    pub allow_user_overrides: bool,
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
    /// Construct hardened Tier 2 defaults for `device_id`.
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
            allow_user_overrides: false,
            disable_icloud_private_relay: true,
            force_automatic_date_and_time: true,
            include_webcontent_filter: true,
            include_dns_proxy: true,
        }
    }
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

    // 1. System Extension Policy (AllowUserOverrides = false)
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

    // 4. Restrictions (com.apple.applicationaccess: disable iCloud Private Relay + force automatic date/time)
    let _ = write!(
        out,
        "\t\t<dict>\n\
\t\t\t<key>PayloadDescription</key>\n\
\t\t\t<string>Disables iCloud Private Relay bypass and locks automatic date and time.</string>\n\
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
\t\t\t<key>allowCloudPrivateRelay</key>\n\
\t\t\t{allow_private_relay}\n\
\t\t\t<key>forceAutomaticDateAndTime</key>\n\
\t\t\t{force_auto_time}\n\
\t\t</dict>\n",
        allow_private_relay = plist_bool(!opts.disable_icloud_private_relay),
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
}
