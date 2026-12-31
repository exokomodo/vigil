//! End-to-end CLI integration tests for `vigilctl`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use serde_json::Value;
use vigil_core::{
    AppCategory, BlocklistBuilder, BlocklistRef, Challenge, CosignedEnvelope, GrantScope,
    KeyCheckChallenge, ModeratorKeypair, ModeratorPublicKey, OfflineAction, OfflineSecret,
    OfflineVerifier, PolicyBundle, ReleaseKeyHolders, SignedEnvelope, blocks_app_category,
    verify_grant, verify_key_holder_change, verify_policy, verify_policy_with_unlisted_sites,
    verify_release,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn vigilctl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vigilctl")
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("vigil-cli-test-{label}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn cli_version_prints_semver() {
    let output = Command::new(vigilctl_bin())
        .arg("version")
        .output()
        .expect("run vigilctl version");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("vigilctl "));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_keygen_sign_and_verify_policy_round_trip() {
    let dir = unique_temp_dir("policy");
    let key_path = dir.join("moderator.json");
    let pub_path = dir.join("moderator.pub");
    let policy_path = dir.join("policy.toml");
    let envelope_path = dir.join("policy.signed.json");

    // 1. Generate moderator keypair.
    let keygen = Command::new(vigilctl_bin())
        .args([
            "keygen",
            "--out",
            key_path.to_str().expect("key path utf8"),
            "--pub-out",
            pub_path.to_str().expect("pub path utf8"),
        ])
        .output()
        .expect("run vigilctl keygen");
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    // 2. Write a sample TOML policy.
    let policy_toml = r#"
schema_version = 1
policy_id = "pol_01INTEGRATION"
policy_version = 7
user_id = "usr_01TEST"
device_id = "dev_01TEST"
issued_at = 1797532800
not_before = 1797532800
expires_at = 1800124800

[domains]
allow = ["docs.rs", "github.com"]
deny = ["blocked.example.test"]
"#;
    fs::write(&policy_path, policy_toml).expect("write policy.toml");

    // 3. Sign policy.
    let sign = Command::new(vigilctl_bin())
        .args([
            "sign-policy",
            "--policy",
            policy_path.to_str().expect("policy path utf8"),
            "--key",
            key_path.to_str().expect("key path utf8"),
            "--out",
            envelope_path.to_str().expect("envelope path utf8"),
        ])
        .output()
        .expect("run vigilctl sign-policy");
    assert!(
        sign.status.success(),
        "sign-policy failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    // 4. Verify policy with public key file.
    let verify = Command::new(vigilctl_bin())
        .args([
            "verify-policy",
            "--envelope",
            envelope_path.to_str().expect("envelope path utf8"),
            "--pubkey",
            pub_path.to_str().expect("pub path utf8"),
            "--min-version",
            "7",
            "--now",
            "1797533000",
        ])
        .output()
        .expect("run vigilctl verify-policy");
    assert!(
        verify.status.success(),
        "verify-policy failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let summary: Value =
        serde_json::from_slice(&verify.stdout).expect("parse verify-policy stdout JSON");
    assert_eq!(summary["valid"], true);
    assert_eq!(summary["policy_version"], 7);
    assert_eq!(summary["policy_id"], "pol_01INTEGRATION");

    // 5. Anti-rollback check: min-version 8 must reject policy version 7.
    let rollback = Command::new(vigilctl_bin())
        .args([
            "verify-policy",
            "--envelope",
            envelope_path.to_str().expect("envelope path utf8"),
            "--pubkey",
            pub_path.to_str().expect("pub path utf8"),
            "--min-version",
            "8",
        ])
        .output()
        .expect("run rollback verify-policy");
    assert!(!rollback.status.success());
    let stderr = String::from_utf8_lossy(&rollback.stderr);
    assert!(stderr.contains("rollback"));

    // 6. Tampered envelope must fail verification.
    let tampered = fs::read_to_string(&envelope_path)
        .expect("read envelope")
        .replace("blocked.example.test", "allowed.example.test");
    let tampered_path = dir.join("policy.tampered.json");
    fs::write(&tampered_path, tampered).expect("write tampered envelope");

    let verify_tampered = Command::new(vigilctl_bin())
        .args([
            "verify-policy",
            "--envelope",
            tampered_path.to_str().expect("tampered path utf8"),
            "--pubkey",
            pub_path.to_str().expect("pub path utf8"),
        ])
        .output()
        .expect("run tampered verify-policy");
    assert!(!verify_tampered.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_offline_code_matches_vigil_core_verifier() {
    let secret = OfflineSecret::from_bytes([0xAB; 32]);
    let device_id = "dev_01CLI";
    let short_id = [0xCA, 0xFE, 0xBA, 0xBE];
    let mut verifier = OfflineVerifier::new(device_id, short_id, secret.clone());
    let challenge = verifier.issue_challenge([0x10, 0x20, 0x30, 0x40]);
    let challenge_str = challenge.encode();

    let output = Command::new(vigilctl_bin())
        .args([
            "offline-code",
            "--secret",
            &secret.to_base64url(),
            "--device-id",
            device_id,
            "--challenge",
            &challenge_str,
            "--action",
            "pause_1h",
        ])
        .output()
        .expect("run vigilctl offline-code");
    assert!(
        output.status.success(),
        "offline-code failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let code = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let parsed_chal = Challenge::parse(&challenge_str).expect("parse challenge");
    let action = verifier
        .verify_response(&parsed_chal, &code, 1_797_532_800)
        .expect("verifier accepts CLI-generated response code");
    assert_eq!(action, OfflineAction::Pause1h);
}

#[test]
fn cli_mobileconfig_generates_locked_apple_profile() {
    let dir = unique_temp_dir("mobileconfig");
    let out_path = dir.join("vigil-mac.mobileconfig");

    let output = Command::new(vigilctl_bin())
        .args([
            "mobileconfig",
            "--device-id",
            "dev_01MAC",
            "--device-name",
            "Alice MacBook",
            "--team-id",
            "TEAM987654",
            "--server-url",
            "https://vigil.example.test",
            "--out",
            out_path.to_str().expect("utf8 out path"),
        ])
        .output()
        .expect("run vigilctl mobileconfig");
    assert!(
        output.status.success(),
        "mobileconfig failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let xml = fs::read_to_string(&out_path).expect("read generated mobileconfig");
    assert!(xml.contains("<string>com.apple.system-extension-policy</string>"));
    assert!(xml.contains("<key>AllowUserOverrides</key>\n\t\t\t<false/>"));
    assert!(xml.contains("<key>PayloadRemovalDisallowed</key>\n\t<true/>"));
    assert!(xml.contains("<key>allowCloudPrivateRelay</key>\n\t\t\t<false/>"));
    assert!(xml.contains("<key>forceAutomaticDateAndTime</key>\n\t\t\t<true/>"));
    assert!(xml.contains("TEAM987654"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_compile_lists_verify_lists_and_corrupt_rejection() {
    let dir = unique_temp_dir("lists");
    let adult_path = dir.join("adult.txt");
    let proxy_path = dir.join("proxy.txt");
    let out_blk = dir.join("lists.blk");

    fs::write(
        &adult_path,
        "# Sample adult list\nexample-adult.test\n*.explicit-mirror.test\n0.0.0.0 hosts-adult.test\n",
    )
    .expect("write adult list");
    fs::write(&proxy_path, "*.proxy-bypass.test\n").expect("write proxy list");

    let compile = Command::new(vigilctl_bin())
        .args([
            "compile-lists",
            "--input",
            &format!("adult={}", adult_path.display()),
            "--input",
            &format!("proxy-bypass={}", proxy_path.display()),
            "--out",
            out_blk.to_str().expect("out_blk utf8"),
        ])
        .output()
        .expect("run compile-lists");
    assert!(
        compile.status.success(),
        "compile-lists failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let comp_json: Value = serde_json::from_slice(&compile.stdout).expect("compile json");
    assert_eq!(comp_json["entry_count"], 4);
    let sha = comp_json["payload_sha256"]
        .as_str()
        .expect("payload_sha256")
        .to_owned();
    assert_eq!(sha.len(), 64);

    // Verify with matching SHA-256 and wildcard lookup
    let verify = Command::new(vigilctl_bin())
        .args([
            "verify-lists",
            "--file",
            out_blk.to_str().expect("out_blk utf8"),
            "--expected-sha256",
            &sha,
            "--lookup",
            "cdn.explicit-mirror.test",
        ])
        .output()
        .expect("run verify-lists");
    assert!(
        verify.status.success(),
        "verify-lists failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let ver_json: Value = serde_json::from_slice(&verify.stdout).expect("verify json");
    assert_eq!(ver_json["valid"], true);
    assert_eq!(ver_json["lookup_categories"], serde_json::json!(["adult"]));

    // Corrupt a byte in lists.blk -> verify-lists must reject!
    let mut raw = fs::read(&out_blk).expect("read blk");
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    fs::write(&out_blk, raw).expect("write corrupt blk");

    let verify_corrupt = Command::new(vigilctl_bin())
        .args([
            "verify-lists",
            "--file",
            out_blk.to_str().expect("out_blk utf8"),
        ])
        .output()
        .expect("run corrupt verify-lists");
    assert!(!verify_corrupt.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_android_qr_generates_device_owner_provisioning_json() {
    let dir = unique_temp_dir("android-qr");
    let out_path = dir.join("android-qr.json");
    // Fixed values that start with `-`, which a parser could take for an option.
    let public_key = "-OHhEnf3sxselJzGhI9hXRZdXLonvVv5eOW-c63ayWI";
    let checksum = format!("-{}", "A".repeat(42));
    let [second, third] =
        [(); 2].map(|()| ModeratorKeypair::generate().public_key().to_base64url());
    let holders = format!("{second}, {third}");

    let output = Command::new(vigilctl_bin())
        .args([
            "android-qr",
            "--apk-url",
            "https://vigil.example.test/downloads/vigil.apk",
            "--apk-checksum",
            &checksum,
            "--server-url",
            "https://vigil.example.test",
            "--enrollment-token",
            "-enr_testtoken123",
            "--moderator-pk",
            public_key,
            "--release-holders",
            &holders,
            "--moderator-name",
            " Sam O'Neil ",
            "--wifi-ssid",
            "HomeNet",
            "--wifi-password",
            "SecretPass",
            "--out",
            out_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run vigilctl android-qr");
    assert!(
        output.status.success(),
        "android-qr failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: Value =
        serde_json::from_str(&fs::read_to_string(&out_path).expect("read android qr"))
            .expect("parse android qr json");
    assert_eq!(
        parsed["android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"],
        "com.exokomodo.vigil/.VigilDeviceAdminReceiver"
    );
    assert_eq!(
        parsed["android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM"],
        checksum.as_str()
    );
    assert_eq!(
        parsed["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"]["vigil_moderator_pk_b64"],
        public_key
    );
    let extras = &parsed["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"];
    assert_eq!(extras["vigil_release_holders"], format!("{second},{third}"));
    assert_eq!(extras["vigil_release_threshold"], "2");
    assert_eq!(extras["vigil_moderator_name"], "Sam O'Neil");
    assert_eq!(output.stderr, b"");
    assert_eq!(
        parsed["android.app.extra.PROVISIONING_WIFI_SSID"],
        "HomeNet"
    );
    assert_eq!(
        parsed["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"]["vigil_enrollment_token"],
        "-enr_testtoken123"
    );
    assert_eq!(
        parsed["android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"]["vigil_expected_tier"],
        "TIER_2_HARDENED"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_init_policy_and_sign_grant_round_trips() {
    let dir = unique_temp_dir("init-policy-grant");
    let key_path = dir.join("moderator.json");
    let pub_path = dir.join("moderator.pub");
    let policy_path = dir.join("strict.toml");
    let envelope_path = dir.join("strict.signed.json");
    let grant_path = dir.join("grant.signed.json");

    let keygen = Command::new(vigilctl_bin())
        .args([
            "keygen",
            "--out",
            key_path.to_str().expect("key path utf8"),
            "--pub-out",
            pub_path.to_str().expect("pub path utf8"),
        ])
        .output()
        .expect("run vigilctl keygen");
    assert!(keygen.status.success());

    for profile in ["standard", "strict", "focus"] {
        let out_file = dir.join(format!("{profile}.toml"));
        let init = Command::new(vigilctl_bin())
            .args([
                "init-policy",
                "--profile",
                profile,
                "--user-id",
                "usr_01CLI",
                "--issued-at",
                "1797532800",
                "--ttl-days",
                "30",
                "--out",
                out_file.to_str().expect("out_file utf8"),
            ])
            .output()
            .expect("run vigilctl init-policy");
        assert!(
            init.status.success(),
            "init-policy {profile} failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );
    }

    let sign = Command::new(vigilctl_bin())
        .args([
            "sign-policy",
            "--policy",
            policy_path.to_str().expect("policy path utf8"),
            "--key",
            key_path.to_str().expect("key path utf8"),
            "--out",
            envelope_path.to_str().expect("envelope path utf8"),
        ])
        .output()
        .expect("run sign-policy on init-policy output");
    assert!(sign.status.success());

    let verify = Command::new(vigilctl_bin())
        .args([
            "verify-policy",
            "--envelope",
            envelope_path.to_str().expect("envelope path utf8"),
            "--pubkey",
            pub_path.to_str().expect("pub path utf8"),
            "--now",
            "1797533000",
        ])
        .output()
        .expect("run verify-policy on strict profile");
    assert!(verify.status.success());
    let summary: Value = serde_json::from_slice(&verify.stdout).expect("parse verify json");
    assert_eq!(summary["valid"], true);
    assert_eq!(summary["user_id"], "usr_01CLI");

    let sign_grant_out = Command::new(vigilctl_bin())
        .args([
            "sign-grant",
            "--device-id",
            "dev_01MAC",
            "--scope",
            "domain:docs.example.test",
            "--ttl-secs",
            "1800",
            "--reason",
            "Temporary documentation lookup",
            "--key",
            key_path.to_str().expect("key path utf8"),
            "--now",
            "1797532900",
            "--single-use",
            "--out",
            grant_path.to_str().expect("grant path utf8"),
        ])
        .output()
        .expect("run sign-grant");
    assert!(
        sign_grant_out.status.success(),
        "sign-grant failed: {}",
        String::from_utf8_lossy(&sign_grant_out.stderr)
    );

    let grant_env: SignedEnvelope =
        serde_json::from_str(&fs::read_to_string(&grant_path).expect("read signed grant"))
            .expect("parse signed grant envelope");
    let pub_raw = fs::read_to_string(&pub_path).expect("read pubkey");
    let mod_pk = ModeratorPublicKey::from_base64url(pub_raw.trim()).expect("parse pubkey");
    let verified_grant = verify_grant(&grant_env, &mod_pk).expect("verify signed grant");
    assert_eq!(verified_grant.grant.device_id, "dev_01MAC");
    assert_eq!(
        verified_grant.grant.scope,
        GrantScope::AllowDomain("docs.example.test".to_owned())
    );
    assert!(verified_grant.grant.single_use);

    let _ = fs::remove_dir_all(&dir);
}

/// Run `vigilctl` and require that it fails, prints nothing and names `expected` in the error.
fn assert_refused(args: &[&str], expected: &str) {
    let output = Command::new(vigilctl_bin())
        .args(args)
        .output()
        .expect("run vigilctl");
    assert!(!output.status.success(), "{expected} was accepted");
    assert_eq!(output.stdout.len(), 0);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "error does not mention {expected}"
    );
}

#[test]
fn cli_android_qr_checks_the_key_holders_and_warns_when_a_release_hangs_on_one_key() {
    let [moderator, second, third] =
        [(); 3].map(|()| ModeratorKeypair::generate().public_key().to_base64url());
    let checksum = "A".repeat(43);
    let args = |holders: &str, threshold: &str| {
        [
            "android-qr",
            "--apk-url",
            "https://vigil.example.test/vigil.apk",
            "--apk-checksum",
            &checksum,
            "--server-url",
            "https://vigil.example.test",
            "--enrollment-token",
            "enr_test",
            "--moderator-pk",
            &moderator,
            "--release-holders",
            holders,
            "--release-threshold",
            threshold,
        ]
        .map(str::to_owned)
    };
    for (holders, threshold) in [
        ("no key", "2"),
        (moderator.as_str(), "2"),
        (&second, "1"),
        (&second, "3"),
    ] {
        let args = args(holders, threshold);
        assert_refused(&args.each_ref().map(String::as_str), "--release-holders");
    }
    let both = format!("{second},{third}");
    for (holders, threshold, warning) in [
        ("", "2", "only key holder"),
        (&second, "2", "loses their key"),
        (&both, "3", "loses their key"),
    ] {
        let output = Command::new(vigilctl_bin())
            .args(args(holders, threshold))
            .output()
            .expect("run vigilctl android-qr");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(warning));
    }
}

#[test]
fn cli_android_qr_takes_a_name_only_if_a_screen_can_show_it() {
    let public_key = ModeratorKeypair::generate().public_key().to_base64url();
    let checksum = "A".repeat(43);
    let args = [
        "android-qr",
        "--apk-url",
        "https://vigil.example.test/vigil.apk",
        "--apk-checksum",
        &checksum,
        "--server-url",
        "https://vigil.example.test",
        "--enrollment-token",
        "enr_test",
        "--moderator-pk",
        &public_key,
    ];
    for name in ["", "  ", "Sam\nO'Neil", &"a".repeat(101)] {
        assert_refused(
            &[&args[..], &["--moderator-name", name]].concat(),
            "--moderator-name",
        );
    }
    let output = Command::new(vigilctl_bin())
        .args(args)
        .output()
        .expect("run vigilctl android-qr");
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("vigil_moderator_name"));
}

#[test]
fn cli_android_qr_refuses_values_that_would_fail_after_the_reset() {
    let public_key = ModeratorKeypair::generate().public_key().to_base64url();
    let enrollment = ModeratorKeypair::generate().key_id().to_owned();
    let checksum = "A".repeat(43);
    let truncated = &public_key[..public_key.len() - 2];
    let lengthened = format!("{public_key}AA");
    let mistyped = format!("!{}", &public_key[1..]);
    let apk = "https://vigil.example.test/vigil.apk";
    let server = "https://vigil.example.test";
    let hex = "0a".repeat(32);

    for (apk_url, apk_checksum, server_url, moderator_pk, expected) in [
        (apk, checksum.as_str(), server, truncated, "--moderator-pk"),
        (apk, &checksum, server, &lengthened, "--moderator-pk"),
        (apk, &checksum, server, &mistyped, "--moderator-pk"),
        (
            "http://vigil.example.test/vigil.apk",
            &checksum,
            server,
            &public_key,
            "--apk-url",
        ),
        (apk, &hex, server, &public_key, "--apk-checksum"),
        (
            apk,
            &checksum,
            "vigil.example.test",
            &public_key,
            "--server-url",
        ),
    ] {
        assert_refused(
            &[
                "android-qr",
                "--apk-url",
                apk_url,
                "--apk-checksum",
                apk_checksum,
                "--server-url",
                server_url,
                "--enrollment-token",
                &enrollment,
                "--moderator-pk",
                moderator_pk,
            ],
            expected,
        );
    }
}

#[test]
fn cli_refuses_malformed_device_ids_urls_and_digests() {
    let dir = unique_temp_dir("refusals");
    let key_path = dir.join("moderator.json");
    let key = key_path.to_str().expect("key path utf8");
    let keygen = Command::new(vigilctl_bin())
        .args(["keygen", "--out", key])
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());
    let offline = ModeratorKeypair::generate().secret_base64url();

    assert_refused(
        &["init-policy", "--user-id", "usr_01", "--device-id", "01MAC"],
        "device ID",
    );
    assert_refused(
        &[
            "sign-grant",
            "--device-id",
            "dev_01 MAC",
            "--scope",
            "pause_filtering",
            "--reason",
            "test",
            "--key",
            key,
        ],
        "device ID",
    );
    assert_refused(
        &[
            "offline-code",
            "--secret",
            &offline,
            "--device-id",
            "usr_01",
            "--challenge",
            "0000-0000-0000-0001-0100",
            "--action",
            "pause_1h",
        ],
        "device ID",
    );
    for (device_id, server_url, expected) in [
        ("dev_", "https://vigil.example.test", "device ID"),
        ("dev_01MAC", "vigil.example.test", "--server-url"),
    ] {
        assert_refused(
            &[
                "mobileconfig",
                "--device-id",
                device_id,
                "--device-name",
                "Mac",
                "--team-id",
                "TEAM987654",
                "--server-url",
                server_url,
            ],
            expected,
        );
    }

    let policy_path = dir.join("policy.json");
    let init = Command::new(vigilctl_bin())
        .args(["init-policy", "--user-id", "usr_01", "--format", "json"])
        .output()
        .expect("run init-policy");
    assert!(init.status.success());
    let policy: Value = serde_json::from_slice(&init.stdout).expect("policy json");
    for (pointer, value, expected) in [
        ("device_id", "01MAC", "device ID"),
        ("list_bundle_sha256", "abc123", "list_bundle_sha256"),
        ("heartbeat_grace_sec", "", "at most 86400 seconds"),
        ("heartbeat_interval_sec", "", "at most 3600 seconds"),
    ] {
        let mut broken = policy.clone();
        if pointer == "device_id" {
            broken[pointer] = value.into();
        } else if pointer.starts_with("heartbeat_") {
            broken["enforcement"][pointer] = 86_401.into();
        } else {
            broken["categories"][pointer] = value.into();
        }
        fs::write(&policy_path, broken.to_string()).expect("write policy");
        assert_refused(
            &[
                "sign-policy",
                "--policy",
                policy_path.to_str().expect("policy path utf8"),
                "--key",
                key,
            ],
            expected,
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sign_grant_refuses_what_the_server_will_not_relay() {
    let dir = unique_temp_dir("grant-limits");
    let key_path = dir.join("moderator.json");
    let key = key_path.to_str().expect("key path utf8");
    let keygen = Command::new(vigilctl_bin())
        .args(["keygen", "--out", key])
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());

    let day = 86_400_u64;
    let over = (day + 1).to_string();
    let at_limit = day.to_string();
    let base = [
        "sign-grant",
        "--device-id",
        "dev_01MAC",
        "--scope",
        "pause_all",
        "--reason",
        "test",
        "--key",
        key,
        "--ttl-secs",
    ];

    assert_refused(
        &[&base[..], &[over.as_str()]].concat(),
        "--server-will-not-relay",
    );
    // A start that is years away.
    assert_refused(
        &[&base[..], &["60", "--now", "4000000000"]].concat(),
        "--server-will-not-relay",
    );

    for extra in [
        vec![at_limit.as_str()],
        vec![over.as_str(), "--server-will-not-relay"],
    ] {
        let output = Command::new(vigilctl_bin())
            .args(base)
            .args(extra)
            .output()
            .expect("run sign-grant");
        assert!(output.status.success());
        let _: SignedEnvelope = serde_json::from_slice(&output.stdout).expect("grant envelope");
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Run `vigilctl` and return its standard output and its standard error.
fn run_shown(args: &[&str]) -> (String, String) {
    let output = Command::new(vigilctl_bin())
        .args(args)
        .output()
        .expect("run vigilctl");
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(
        output.status.success(),
        "vigilctl {} failed: {stderr}",
        args[0]
    );
    (String::from_utf8(output.stdout).expect("utf8"), stderr)
}

fn run_ok(args: &[&str]) -> String {
    run_shown(args).0
}

/// Write `count` new keys to `dir`. Returns their paths and public keys.
fn new_keys(dir: &std::path::Path, count: usize) -> Vec<(String, ModeratorPublicKey)> {
    (0..count)
        .map(|i| {
            let path = dir.join(format!("holder{i}.json"));
            let path = path.to_str().expect("utf8").to_owned();
            run_ok(&["keygen", "--out", &path]);
            let raw = fs::read_to_string(&path).expect("read key");
            let file: Value = serde_json::from_str(&raw).expect("key json");
            let public = file["public_key_b64"].as_str().expect("public key");
            let public = ModeratorPublicKey::from_base64url(public).expect("public key");
            (path, public)
        })
        .collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[test]
fn cli_signs_with_a_key_saved_as_one_line_of_text() {
    let dir = unique_temp_dir("key-text");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [json_key, text_key, public, policy, envelope] = [
        "key.json",
        "key.txt",
        "key.pub",
        "policy.toml",
        "signed.json",
    ]
    .map(path);

    run_ok(&["keygen", "--out", &json_key, "--pub-out", &public]);
    run_ok(&[
        "init-policy",
        "--profile",
        "standard",
        "--user-id",
        "usr_key_text",
        "--out",
        &policy,
    ]);
    let text = run_ok(&["key-text", "--key", &json_key]);
    assert_eq!(text.lines().count(), 1);
    assert!(text.starts_with(vigil_core::MODERATOR_KEY_TEXT_PREFIX));
    fs::write(&text_key, &text).expect("write key");
    assert_eq!(run_ok(&["key-text", "--key", &text_key]), text);

    let sign = |key: &str| {
        run_ok(&[
            "sign-policy",
            "--policy",
            &policy,
            "--key",
            key,
            "--out",
            &envelope,
        ]);
        fs::read_to_string(&envelope).expect("envelope")
    };
    assert_eq!(sign(&json_key), sign(&text_key));
    for key in [&public, &json_key, &text_key] {
        run_ok(&["verify-policy", "--envelope", &envelope, "--pubkey", key]);
    }

    let new_key = run_ok(&["keygen", "--format", "text"]);
    vigil_core::parse_moderator_key(&new_key).expect("parse new key");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_two_holders_sign_a_release_one_after_the_other() {
    let dir = unique_temp_dir("release");
    let keys = new_keys(&dir, 2);
    let public = keys.iter().map(|k| k.1.clone()).collect();
    let holders = ReleaseKeyHolders::at_enrollment(public, 2).expect("holders");
    let first = dir.join("release.json");
    let first = first.to_str().expect("utf8");
    run_ok(&[
        "sign-release",
        "--device-id",
        "dev_01MAC",
        "--holders-version",
        "1",
        "--reason",
        "sold",
        "--key",
        &keys[0].0,
        "--out",
        first,
    ]);
    let read = |raw: &str| serde_json::from_str::<CosignedEnvelope>(raw).expect("envelope");
    let one = read(&fs::read_to_string(first).expect("read"));
    let now = unix_now();
    verify_release(&one, &holders, "dev_01MAC", now).expect_err("one signature");

    // The first holder cannot be the second one too.
    assert_refused(
        &["cosign", "--envelope", first, "--key", &keys[0].0],
        "more than once",
    );
    let (both, shown) = run_shown(&["cosign", "--envelope", first, "--key", &keys[1].0]);
    for said in ["RELEASE", "dev_01MAC", "sold"] {
        assert!(shown.contains(said), "{shown}");
    }
    let release = verify_release(&read(&both), &holders, "dev_01MAC", now).expect("released");
    assert_eq!(release.reason, "sold");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_says_what_is_wrong_with_a_key_without_showing_it() {
    let dir = unique_temp_dir("key-text-refused");
    let key = run_ok(&["keygen", "--format", "text"]);
    let key = key.trim();
    let body = key
        .strip_prefix(vigil_core::MODERATOR_KEY_TEXT_PREFIX)
        .expect("prefix");
    let last = if key.ends_with('0') { "4" } else { "0" };
    let cases = [
        (body.to_owned(), "not a Vigil key"),
        (format!("vigil_dev_v1_{body}"), "another kind of Vigil key"),
        (key[..key.len() - 1].to_owned(), "cut short"),
        (format!("{}{last}", &key[..key.len() - 1]), "typing mistake"),
        (format!("{{\"secret_key_b64\": [\"{body}\"]}}"), "not valid"),
    ];
    let path = dir.join("key.txt");
    let path = path.to_str().expect("utf8");
    let refused = |key_arg: &str, expected: &str| {
        let output = Command::new(vigilctl_bin())
            .args(["key-text", "--key", key_arg])
            .output()
            .expect("run vigilctl");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert_eq!(output.stdout.len(), 0);
        assert!(
            stderr.contains(expected),
            "{stderr} does not say {expected}"
        );
        assert!(!stderr.contains(&body[8..16]), "the error shows the key");
    };
    for (content, expected) in cases {
        fs::write(path, content).expect("write key");
        refused(path, expected);
    }
    refused(key, "not the key itself");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_holders_sign_a_change_of_the_key_holders() {
    let dir = unique_temp_dir("holders");
    let keys = new_keys(&dir, 2);
    let current = ReleaseKeyHolders::from_single_key(keys[0].1.clone());
    let first = dir.join("change.json");
    let first = first.to_str().expect("utf8");
    let added = keys[1].1.to_base64url();
    let args = |holders: &[&str]| {
        let mut args = vec!["sign-key-holders", "--device-id", "dev_01MAC"];
        args.extend(["--version", "2", "--reason", "second ally"]);
        args.extend(["--key", &keys[0].0, "--out", first]);
        for holder in holders {
            args.extend(["--holder", holder]);
        }
        args.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let refused = args(&[&keys[0].0]);
    let refused: Vec<_> = refused.iter().map(String::as_str).collect();
    assert_refused(&refused, "at least two");
    let begins_like_an_option = std::iter::repeat_with(ModeratorKeypair::generate)
        .map(|keypair| keypair.public_key().to_base64url())
        .find(|key| key.starts_with('-'))
        .expect("key");
    let any_key = args(&[&keys[0].0, &begins_like_an_option]);
    run_ok(&any_key.iter().map(String::as_str).collect::<Vec<_>>());
    let accepted = args(&[&keys[0].0, &added]);
    let (_, shown) = run_shown(&accepted.iter().map(String::as_str).collect::<Vec<_>>());
    let stays = "The key that signs its rules stays the same";
    let locks = "nobody can ever release the device";
    assert!(shown.contains(stays) && shown.contains(locks), "{shown}");
    let spare = args(&[&keys[0].0, &added, &begins_like_an_option]);
    let (_, shown) = run_shown(&spare.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(shown.contains(stays) && !shown.contains(locks), "{shown}");
    run_ok(&accepted.iter().map(String::as_str).collect::<Vec<_>>());

    let (both, shown) = run_shown(&["cosign", "--envelope", first, "--key", &keys[1].0]);
    for said in [
        "KEY HOLDERS",
        keys[0].1.key_id(),
        keys[1].1.key_id(),
        stays,
        locks,
    ] {
        assert!(shown.contains(said), "{shown}");
    }
    let envelope = serde_json::from_str(&both).expect("envelope");
    let next = verify_key_holder_change(&envelope, &current, "dev_01MAC", unix_now());
    assert_eq!(next.expect("accepted").keys().len(), 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_proves_that_a_moderator_has_their_key() {
    let dir = unique_temp_dir("prove-key");
    let keys = new_keys(&dir, 2);
    let (path, public) = &keys[0];
    let now = unix_now();
    let mut asked = KeyCheckChallenge {
        challenge_id: "kch_1".to_owned(),
        moderator_id: "mod_ally\u{1b}[2J".to_owned(),
        moderator_key_id: public.key_id().to_owned(),
        server_pk_b64: "c2VydmVy".to_owned(),
        issued_at: now - 60,
        expires_at: now + 600,
    };
    let text = asked.to_text().expect("text");
    let (signature, shown) = run_shown(&["prove-key", "--challenge", &text, "--key", path]);
    asked.verify(&signature, public, now).expect("proof");
    assert_eq!(signature.trim().len(), 86);
    for said in [public.key_id(), "mod_ally", "c2VydmVy", "approves nothing"] {
        assert!(shown.contains(said), "{shown}");
    }
    assert!(!shown.contains('\u{1b}'), "{shown:?}");

    let refuse = |challenge: &str, key: &str, why: &str| {
        assert_refused(&["prove-key", "--challenge", challenge, "--key", key], why);
    };
    refuse(&text, &keys[1].0, "is for the key");
    refuse("vigil_recovery_v1_e30", path, "not a key check-up");
    asked.expires_at = now - 1;
    let late = asked.to_text().expect("text");
    let (_, shown) = run_shown(&["prove-key", "--challenge", &late, "--key", path]);
    assert!(shown.contains("has expired"), "{shown}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_makes_no_release_with_one_signature() {
    let dir = unique_temp_dir("single-release");
    let keys = new_keys(&dir, 1);
    let key = keys[0].0.as_str();
    let device = ["--device-id", "dev_01MAC", "--reason", "test", "--key", key];
    let refused = |command: &[&str], expected| {
        let args: Vec<_> = command.iter().chain(&device).copied().collect();
        assert_refused(&args, expected);
    };
    refused(&["sign-grant", "--scope", "unenroll"], "sign-release");
    let low = ["sign-release", "--holders-version", "1", "--threshold", "1"];
    refused(&low, "--threshold");
    let long = [
        "sign-release",
        "--holders-version",
        "1",
        "--ttl-secs",
        "1209600",
    ];
    refused(&long, "--ttl-secs");
    let secret = ModeratorKeypair::generate().secret_base64url();
    for action in ["9", "clean_unenroll"] {
        assert_refused(
            &[
                "offline-code",
                "--secret",
                &secret,
                "--device-id",
                "dev_01MAC",
                "--challenge",
                "0000-0000-0000-0001-0100",
                "--action",
                action,
            ],
            "action",
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signs_unlisted_sites_and_says_what_that_means() {
    let dir = unique_temp_dir("unlisted-sites");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let names = [
        "key.json",
        "plain.toml",
        "listed.toml",
        "known.blk",
        "bets.blk",
        "signed.json",
        "public",
    ];
    let [key, plain, listed, known, bets, signed, public] = names.map(path);
    run_ok(&["keygen", "--out", &key, "--pub-out", &public]);
    let mut digests = Vec::new();
    for (file, category) in [(&known, "known-site"), (&bets, "gambling")] {
        let mut builder = BlocklistBuilder::new();
        builder.add_rule("shop.example", category).expect("rule");
        let bytes = builder.build().expect("list");
        digests.push(
            BlocklistRef::parse(&bytes)
                .expect("list")
                .payload_sha256_hex(),
        );
        fs::write(file, bytes).expect("write list");
    }
    let base = r#"
policy_id = "pol_listed"
policy_version = 1
user_id = "usr_listed"
issued_at = 1797532800
not_before = 1797532800
expires_at = 1800124800
"#;
    let write = |digest: &str, more: &str| {
        let section = format!(
            "{base}[unlisted_sites]\nmode = \"known_sites\"\nlist_sha256 = \"{digest}\"\n{more}"
        );
        fs::write(&listed, section).expect("write policy");
    };
    let sign = |more: &[&str]| {
        let mut args = vec![
            "sign-policy",
            "--policy",
            &listed,
            "--key",
            &key,
            "--out",
            &signed,
        ];
        args.extend(more);
        run_shown(&args).1
    };
    fs::write(&plain, base).expect("write policy");
    run_ok(&["sign-policy", "--policy", &plain, "--key", &key]);

    write(&digests[0], "");
    let said = sign(&["--known-sites", &known]);
    for part in [
        "Only the Linux daemon",
        "whoever runs the server can read",
        "starts as soon as",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(
        !said.contains("--known-sites") && !said.contains("another list"),
        "{said}"
    );
    let shown = run_ok(&["verify-policy", "--envelope", &signed, "--pubkey", &public]);
    assert!(shown.contains("pol_listed"), "{shown}");
    let envelope = fs::read_to_string(&signed).expect("signed");
    let envelope: SignedEnvelope = serde_json::from_str(&envelope).expect("envelope");
    let pinned = ModeratorPublicKey::from_base64url(&fs::read_to_string(&public).expect("key"));
    let pinned = pinned.expect("key");
    assert!(verify_policy_with_unlisted_sites(&envelope, &pinned).is_ok());
    assert!(
        verify_policy(&envelope, &pinned).is_err(),
        "an older client would accept it"
    );

    assert!(sign(&[]).contains("Pass the list with --known-sites"));
    assert!(sign(&["--known-sites", &bets]).contains(&digests[1]));
    write(&digests[1], "starts_at = 1798137600\n");
    let said = sign(&["--known-sites", &bets]);
    assert!(
        said.contains("starts 168 hours after") && said.contains("no known sites"),
        "{said}"
    );
    write(&digests[0], "starts_at = 1799000000\n");
    let refused = ["sign-policy", "--policy", &listed, "--key", &key];
    assert_refused(&refused, "14 days");
    write(&digests[0], "");

    let changes = run_ok(&["compare-policies", "--old", &listed, "--new", &plain]);
    let loosened = changes.split("loosens:").nth(1).expect("loosens");
    assert!(
        loosened.contains("No longer blocks sites that are neither known nor approved"),
        "{changes}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signs_hiding_pictures_and_says_what_that_means() {
    let dir = unique_temp_dir("hidden-pictures");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let names = ["key.json", "plain.toml", "hiding.toml", "known.blk"];
    let [key, plain, hiding, known] = names.map(path);
    run_ok(&["keygen", "--out", &key]);
    let mut builder = BlocklistBuilder::new();
    let rule = builder.add_rule("shop.example", "known-site");
    rule.expect("rule");
    let bytes = builder.build().expect("list");
    let list = BlocklistRef::parse(&bytes).expect("list");
    let digest = list.payload_sha256_hex();
    fs::write(&known, bytes).expect("write list");
    let base = "policy_id = \"pol\"\npolicy_version = 1\nuser_id = \"usr\"\nissued_at = 1\nnot_before = 1\n\
                expires_at = 2\n";
    let write = |fields: &str| {
        fs::write(&hiding, format!("{base}[safesearch]\n{fields}\n")).expect("write policy");
    };
    fs::write(&plain, base).expect("write policy");
    let sign = |policy: &str, more: &[&str]| {
        let mut args = vec!["sign-policy", "--policy", policy, "--key", &key];
        args.extend(more);
        run_shown(&args)
    };
    let (envelope, said) = sign(&plain, &["--known-sites", &known]);
    assert!(!envelope.contains("hide_unknown") && !said.contains("pictures on"));
    assert!(said.contains("so no device uses the one given"));

    write("hide_unknown_site_images = true");
    let (envelope, said) = sign(&hiding, &[]);
    assert!(
        envelope.contains("hide_unknown_site_images") && !envelope.contains("known_sites_sha256")
    );
    for part in [
        "nearly the whole web",
        "Tell the person",
        "only Vigil's browser extension hides these pictures",
    ] {
        assert!(said.contains(part), "{part}");
    }

    let with_list = format!("hide_unknown_site_images = true\nknown_sites_sha256 = \"{digest}\"");
    write(&with_list);
    let (_, said) = sign(&hiding, &["--known-sites", &known]);
    assert!(said.contains("missing in many places"));
    assert!(!said.contains("--known-sites") && !said.contains("whole web"));
    assert!(
        sign(&hiding, &[])
            .1
            .contains("Pass the list with --known-sites")
    );
    let changes = run_ok(&["compare-policies", "--old", &plain, "--new", &hiding]);
    assert!(changes.contains("Hides pictures on every site that is neither known nor approved"),);
    write(&with_list.replace(&digest, &"b".repeat(64)));
    let (_, said) = sign(&hiding, &["--known-sites", &known]);
    assert!(said.contains(&digest));

    let refused = ["sign-policy", "--policy", &hiding, "--key", &key];
    write("known_sites_sha256 = \"newest\"\nhide_unknown_site_images = true");
    assert_refused(&refused, "known_sites_sha256 must be");
    write(&with_list.replace("true", "false"));
    assert_refused(&refused, "does nothing without");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signs_closing_denied_apps_and_says_what_that_means() {
    let dir = unique_temp_dir("close-denied");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [key, plain, closing] = ["key.json", "plain.toml", "closing.toml"].map(path);
    run_ok(&["keygen", "--out", &key]);
    let write = |file: &str, apps: &str| {
        let text = format!(
            "policy_id = \"pol\"\npolicy_version = 1\nuser_id = \"usr\"\nissued_at = 1\nnot_before = 1\n\
             expires_at = 2\n[apps]\n{apps}\n"
        );
        fs::write(file, text).expect("write policy");
    };
    let sign = |policy: &str| run_shown(&["sign-policy", "--policy", policy, "--key", &key]);

    write(&plain, r#"deny = ["supertux", "python3"]"#);
    let (envelope, said) = sign(&plain);
    assert!(!envelope.contains("close_denied") && !said.contains("close"));

    write(&closing, "deny = [\"supertux\"]\nclose_denied = true");
    let (envelope, said) = sign(&closing);
    assert!(envelope.contains("close_denied"));
    for part in [
        "Tell the person",
        "only the Linux client closes denied apps so far",
    ] {
        assert!(said.contains(part), "{part}");
    }
    assert!(!said.contains("browsers and launchers"));
    let changes = run_ok(&["compare-policies", "--old", &plain, "--new", &closing]);
    assert!(changes.contains("Closes denied apps on computers"));

    write(
        &closing,
        "deny = [\"steam\", \"firefox\", \"supertux\"]\nclose_denied = true",
    );
    assert!(
        sign(&closing)
            .1
            .contains("such as every tab or game: steam, firefox\n")
    );
    write(&closing, "close_denied = true");
    let (_, said) = sign(&closing);
    assert!(said.contains("names no app") && !said.contains("Tell the person"));

    let refused = ["sign-policy", "--policy", &closing, "--key", &key];
    for (name, expected) in [
        ("python3", "many programs run under the name 'python3'"),
        ("gnome-shell", "Vigil never closes 'gnome-shell'"),
    ] {
        write(
            &closing,
            &format!("deny = [\"{name}\"]\nclose_denied = true"),
        );
        assert_refused(&refused, expected);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sign_policy_refuses_app_limits_outside_the_bounds() {
    let dir = unique_temp_dir("app-limits");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [key, policy, envelope] = ["key.json", "policy.toml", "signed.json"].map(path);
    run_ok(&["keygen", "--out", &key]);

    for profile in ["standard", "strict", "focus"] {
        run_ok(&[
            "init-policy",
            "--profile",
            profile,
            "--user-id",
            "usr_limits",
            "--out",
            &policy,
        ]);
        let written = fs::read_to_string(&policy).expect("policy");
        assert!(written.contains("[[apps.limits]]"), "{profile}: {written}");
        run_ok(&[
            "sign-policy",
            "--policy",
            &policy,
            "--key",
            &key,
            "--out",
            &envelope,
        ]);
    }

    let base = r#"
policy_id = "pol_limits"
policy_version = 1
user_id = "usr_limits"
issued_at = 1797532800
not_before = 1797532800
expires_at = 1800124800

[[apps.limits]]
id = "games"
apps = ["category:games"]
"#;
    for (rule, expected) in [
        (
            "daily_budget_minutes = 0",
            "daily_budget_minutes must be 1 to 1440",
        ),
        (
            "max_opens_per_day = 5000",
            "max_opens_per_day must be 1 to 1000",
        ),
        (
            "cool_down_minutes = 2000",
            "cool_down_minutes must be 1 to 1440",
        ),
        ("mode = \"soft\"", "set at least one of"),
    ] {
        fs::write(&policy, format!("{base}{rule}\n")).expect("write policy");
        assert_refused(
            &["sign-policy", "--policy", &policy, "--key", &key],
            expected,
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signs_sites_left_out_of_content_analysis_within_their_bounds() {
    let dir = unique_temp_dir("excluded-sites");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [key, plain, adding] = ["key.json", "plain.toml", "adding.toml"].map(path);
    run_ok(&["keygen", "--out", &key]);
    let base = r#"
policy_id = "pol_excluded"
policy_version = 1
user_id = "usr_excluded"
issued_at = 1797532800
not_before = 1797532800
expires_at = 1800124800
[local_ai]
enabled = true
"#;
    let write = |sites: &str| {
        fs::write(&adding, format!("{base}excluded_sites = [\"{sites}\"]\n")).expect("write");
    };
    fs::write(&plain, base).expect("write policy");
    let sign = |policy: &str| run_ok(&["sign-policy", "--policy", policy, "--key", &key]);
    assert!(!sign(&plain).contains("excluded_sites"));

    write("forum.example.com");
    let signed = sign(&adding);
    assert!(signed.contains("forum.example.com"), "{signed}");
    let changes = run_ok(&["compare-policies", "--old", &plain, "--new", &adding]);
    let loosened = changes.split("loosens:").nth(1).expect("loosens");
    assert!(
        loosened.contains("Content analysis never looks at the site"),
        "{changes}"
    );
    write("*.example.com");
    assert_refused(
        &["sign-policy", "--policy", &adding, "--key", &key],
        "local_ai.excluded_sites: entry 1",
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signs_the_prompts_on_a_blocked_page_and_says_what_follows_them() {
    let dir = unique_temp_dir("interrupts");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [key, plain, adding] = ["key.json", "plain.toml", "adding.toml"].map(path);
    run_ok(&["keygen", "--out", &key]);
    let base = "policy_id = \"pol\"\npolicy_version = 1\nuser_id = \"usr\"\nissued_at = 1\nnot_before = 1\n\
                expires_at = 2\n";
    let write = |section: &str| {
        fs::write(&adding, format!("{base}[interrupts]\n{section}\n")).expect("write policy");
    };
    fs::write(&plain, base).expect("write policy");
    let sign = |policy: &str| run_shown(&["sign-policy", "--policy", policy, "--key", &key]);
    let notice = "only the browser extension follows interrupts";
    let (signed, shown) = sign(&plain);
    assert!(!signed.contains("interrupts") && !shown.contains(notice));

    write("steps = [\"pause\", \"delay\"]");
    let (signed, shown) = sign(&adding);
    let envelope: SignedEnvelope = serde_json::from_str(&signed).expect("envelope");
    let section =
        r#""interrupts":{"delay_seconds":60,"steps":["pause","delay"],"window_minutes":30}"#;
    assert!(envelope.payload_jcs.contains(section), "{signed}");
    assert!(shown.contains(notice), "{shown}");
    let changes = run_ok(&["compare-policies", "--old", &plain, "--new", &adding]);
    let loosened = changes.split("loosens:").nth(1).expect("loosens");
    assert!(
        loosened.contains("where the rules say so) gentler: pause, then delay, was"),
        "{changes}"
    );

    write("words = \"direct\"\nadult_pages = true");
    let (signed, _) = sign(&adding);
    let envelope: SignedEnvelope = serde_json::from_str(&signed).expect("envelope");
    let section = r#""interrupts":{"adult_pages":true,"delay_seconds":60,"steps":["pause","delay","ally_prompt","block"],"window_minutes":30,"words":"direct"}"#;
    assert!(envelope.payload_jcs.contains(section), "{signed}");
    let changes = run_ok(&["compare-policies", "--old", &plain, "--new", &adding]);
    let tightened = changes.split("tightens:").nth(1).expect("tightens");
    assert!(tightened.contains("say so): direct, was kind"), "{changes}");
    assert!(tightened.contains("say so): on, was off"), "{changes}");

    for (section, expected) in [
        ("steps = [\"pause\", \"dealy\"]", "does not know prompt 2"),
        ("steps = [\"block\", \"pause\"]", "at least as firm"),
        ("steps = []", "1 to 4 prompts"),
        ("window_minutes = 4", "window_minutes must be 5 to 1440"),
        ("delay_seconds = 301", "delay_seconds must be 10 to 300"),
        ("words = \"gentle\"", "does not know these words"),
    ] {
        write(section);
        assert_refused(
            &["sign-policy", "--policy", &adding, "--key", &key],
            expected,
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_signs_only_a_wait_of_14_to_30_days_and_says_that_it_has_no_effect_yet() {
    let dir = unique_temp_dir("exit-wait");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [key, plain, adding] = ["key.json", "plain.toml", "adding.toml"].map(path);
    run_ok(&["keygen", "--out", &key]);
    let base = "policy_id = \"pol\"\npolicy_version = 1\nuser_id = \"usr\"\nissued_at = 1\nnot_before = 1\n\
                expires_at = 2\n";
    let write = |days: &str| {
        fs::write(&adding, format!("{base}exit_wait_days = {days}\n")).expect("write policy");
    };
    fs::write(&plain, base).expect("write policy");
    let sign = |policy: &str| run_shown(&["sign-policy", "--policy", policy, "--key", &key]);
    let (signed, shown) = sign(&plain);
    assert!(!signed.contains("exit_wait_days") && !shown.contains("exit_wait_days"));

    for days in ["14", "30", "365"] {
        write(days);
        let (signed, shown) = sign(&adding);
        let envelope: SignedEnvelope = serde_json::from_str(&signed).expect("envelope");
        let field = format!(r#""exit_wait_days":{days},"#);
        assert!(envelope.payload_jcs.contains(&field), "{signed}");
        assert!(
            shown.contains("exit_wait_days has no effect yet"),
            "{shown}"
        );
    }
    let changes = run_ok(&["compare-policies", "--old", &plain, "--new", &adding]);
    assert!(
        changes.contains("no effect so far): 365 days, was 14 days"),
        "{changes}"
    );

    for days in ["0", "13", "366"] {
        write(days);
        assert_refused(
            &["sign-policy", "--policy", &adding, "--key", &key],
            "exit_wait_days: must be 14 to 365 days",
        );
    }

    // Disabling solo exit and contradicting with solo_exit_without_server.
    fs::write(&adding, format!("{base}solo_exit_enabled = false\n")).expect("write policy");
    let (signed, shown) = sign(&adding);
    let envelope: SignedEnvelope = serde_json::from_str(&signed).expect("envelope");
    assert!(
        envelope
            .payload_jcs
            .contains(r#""solo_exit_enabled":false"#)
    );
    assert!(shown.contains("no effect yet"), "{shown}");
    fs::write(
        &adding,
        format!("{base}solo_exit_enabled = false\nsolo_exit_without_server = true\n"),
    )
    .expect("write policy");
    assert_refused(
        &["sign-policy", "--policy", &adding, "--key", &key],
        "solo_exit_without_server: cannot be enabled when solo_exit_enabled is false",
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_says_what_a_new_policy_loosens_before_it_is_signed() {
    let dir = unique_temp_dir("policy-changes");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let [key, old, new, signed, other] = [
        "key.json",
        "old.toml",
        "new.toml",
        "old.signed.json",
        "other.toml",
    ]
    .map(path);
    let write = |file: &str, version: u64, user: &str, rules: &str| {
        let head = format!(
            "policy_id = \"pol\"\npolicy_version = {version}\nuser_id = \"{user}\"\nissued_at = 1\n\
             not_before = 1\nexpires_at = 2\n[domains]\n"
        );
        fs::write(file, head + rules).expect("write policy");
    };
    write(&old, 1, "usr_a", "deny = [\"a.example\"]\n");
    write(&new, 2, "usr_a", "deny = [\"b.example\"]\n");
    write(&other, 3, "usr_b", "");
    run_ok(&["keygen", "--out", &key]);
    run_ok(&[
        "sign-policy",
        "--policy",
        &old,
        "--key",
        &key,
        "--out",
        &signed,
    ]);

    let expected = "Compared with version 1, version 2 of the policy\n  loosens:\n    \
                    - No longer blocks the site \"a.example\" (only this exact name)\n  tightens:\n    \
                    - Blocks the site \"b.example\" (only this exact name)\n  Not every device enforces every setting: see \
                    docs/architecture/platforms.md\n";
    // A signed policy and its unsigned file read the same.
    for old in [&old, &signed] {
        let shown = run_ok(&["compare-policies", "--old", old, "--new", &new]);
        assert_eq!(shown, expected);
    }
    let sign = ["sign-policy", "--policy", &new, "--key", &key, "--replaces"];
    let (stdout, stderr) = run_shown(&[&sign[..], &[&signed]].concat());
    assert!(stderr.contains(expected), "{stderr}");
    serde_json::from_str::<SignedEnvelope>(&stdout).expect("only the envelope is on stdout");

    let same = run_ok(&["compare-policies", "--old", &old, "--new", &signed]);
    assert!(!same.contains("has no higher version"), "{same}");
    assert!(same.contains("changes nothing that"), "{same}");
    let back = run_ok(&["compare-policies", "--old", &new, "--new", &old]);
    assert!(back.contains("has no higher version"), "{back}");
    let far = dir.join("far.toml").to_str().expect("utf8").to_owned();
    write(&far, 9_000_000_000_000_000_000, "usr_a", "");
    let shown = run_ok(&["compare-policies", "--old", &old, "--new", &far]);
    assert!(shown.contains("will not be accepted"), "{shown}");
    let sign_far = ["sign-policy", "--policy", &far, "--key", &key];
    assert_refused(&sign_far, "name it with --replaces");
    assert_refused(
        &[&sign_far[..], &["--replaces", &old]].concat(),
        "is too high",
    );
    let near = dir.join("near.toml").to_str().expect("utf8").to_owned();
    write(&near, 8_999_999_999_999_999_999, "usr_a", "");
    run_ok(&[&sign_far[..], &["--replaces", &near]].concat());
    let typo = dir.join("typo.toml").to_str().expect("utf8").to_owned();
    write(&typo, 1, "usr_a", "denny = [\"a.example\"]\n");
    let shown = run_ok(&["compare-policies", "--old", &typo, "--new", &new]);
    assert!(
        shown.contains("settings of the old one: domains.denny"),
        "{shown}"
    );
    let warned = |policy: &str| {
        let (stdout, stderr) = run_shown(&["sign-policy", "--policy", policy, "--key", &key]);
        assert!(!stdout.contains("denny"), "{stdout}");
        stderr.contains("will not have them: domains.denny")
    };
    assert!(warned(&typo));
    assert!(!warned(&new));

    assert_refused(&[&sign[..], &[&other]].concat(), "for different users");
    assert_refused(&[&sign[..], &[&key]].concat(), "failed to parse");
    let _ = fs::remove_dir_all(&dir);
}

/// Answer every request on loopback with `body`, and return the address.
fn serve_text(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("connection");
            let mut request = [0; 2048];
            let _ = stream.read(&mut request);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close",
                body.len()
            );
            let _ = write!(stream, "{head}\r\n\r\n{body}");
        }
    });
    format!("http://{address}/list")
}

#[test]
fn cli_fetch_lists_compiles_a_checked_list_and_prepares_the_policy() {
    let dir = unique_temp_dir("fetch-lists");
    let path = |name: &str| dir.join(name).to_str().expect("path utf8").to_owned();
    let vigilctl = |args: &[&str]| {
        Command::new(vigilctl_bin())
            .args(args)
            .output()
            .expect("run vigilctl")
    };
    let write_sources = |url: &str, must_have: &str| {
        let text = format!(
            "schema_version = 1\nlicense = \"CC0-1.0\"\nhelp_sites = [\"help.test\"]\n[[sources]]\n\
             id = \"bets\"\ncategories = [\"gambling\"]\nurl = \"{url}\"\nhomepage = \"https://l.test\"\n\
             licence = \"MIT\"\nmin_entries = 1\nmust_have = [\"{must_have}\"]\n"
        );
        fs::write(path("sources.toml"), text).expect("write");
    };
    let output = vigilctl(&["init-policy", "--user-id", "usr_01", "--format", "json"]);
    let mut policy: Value = serde_json::from_slice(&output.stdout).expect("policy");
    policy["categories"]["deny"] = serde_json::json!(["gambling", "adult"]);
    fs::write(path("policy.json"), policy.to_string()).expect("write");

    let (sources, list, next) = (path("sources.toml"), path("lists.blk"), path("next.json"));
    let (policy_path, key) = (path("policy.json"), path("key.json"));
    let fetch = ["fetch-lists", "--sources", &sources, "--out", &list];
    let prepare = [
        &fetch[..],
        &["--policy", &policy_path, "--policy-out", &next],
    ]
    .concat();

    write_sources(
        &serve_text("# Last modified: today\nbets.test\nhelp.test\n"),
        "bets.test",
    );
    let output = vigilctl(&prepare);
    let warnings = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{warnings}");
    assert!(
        warnings.contains("nothing will block them: adult"),
        "{warnings}"
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary");
    assert_eq!(summary["sources"][0]["last_modified"], "today");
    assert_eq!(
        summary["sources"][0]["help_sites_kept_open"][0],
        "help.test"
    );
    let note = fs::read(path("lists.blk.sources.json")).expect("note");
    assert_eq!(
        serde_json::from_slice::<Value>(&note).expect("note"),
        summary
    );
    let prepared: Value = serde_json::from_slice(&fs::read(&next).expect("next")).expect("json");
    let version = policy["policy_version"].as_u64().expect("version");
    assert_eq!(prepared["policy_version"], version + 1);
    let id = prepared["policy_id"].as_str().expect("id");
    assert_ne!(policy["policy_id"], id);
    assert!(
        warnings.contains(&format!("the new policy_id {id}")),
        "{warnings}"
    );
    assert_eq!(prepared["expires_at"], policy["expires_at"]);
    assert!(
        warnings.contains("ends in 90 days. Its end was not changed"),
        "{warnings}"
    );
    assert_eq!(
        prepared["categories"]["list_bundle_sha256"],
        summary["payload_sha256"]
    );

    // What it prepared can be signed as it is.
    assert!(vigilctl(&["keygen", "--out", &key]).status.success());
    let sign = [
        "sign-policy",
        "--policy",
        &next,
        "--key",
        &key,
        "--category-list",
        &list,
    ];
    let output = vigilctl(&sign);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no sites for them: adult"));

    // A list that fails a check, or cannot be fetched safely, leaves the old one alone.
    let before = fs::read(&list).expect("list");
    write_sources(&serve_text("other.test\n"), "bets.test");
    assert_refused(&fetch, "does not have bets.test");
    write_sources("http://lists.example.test/list", "bets.test");
    assert_refused(&fetch, "cannot download the list bets");
    assert_refused(
        &[&fetch[..], &["--category", "nothing"]].concat(),
        "no source for nothing",
    );
    assert_eq!(fs::read(&list).expect("list"), before);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_compare_lists_says_what_differs_and_refuses_a_list_that_the_rules_do_not_name() {
    let dir = unique_temp_dir("compare-lists");
    let path = |name: &str| dir.join(name).to_str().expect("path utf8").to_owned();
    let compile = |name: &str, sites: &str| {
        let text = path(&format!("{name}.txt"));
        fs::write(&text, sites).expect("write");
        let (list, input) = (path(name), format!("gambling={text}"));
        let (printed, _) = run_shown(&["compile-lists", "--input", &input, "--out", &list]);
        let summary: Value = serde_json::from_str(&printed).expect("summary");
        let digest = summary["payload_sha256"].as_str().expect("digest");
        (list, digest.to_owned())
    };
    let (theirs, digest) = compile("theirs.blk", "bets.test\nmore.test\n");
    let (own, own_digest) = compile("own.blk", "bets.test\nmissing.test\n");
    let rules = path("rules.json");
    let write_rules = |digest: Option<&str>| {
        let args = ["init-policy", "--user-id", "usr_01", "--format", "json"];
        let mut policy: Value = serde_json::from_str(&run_shown(&args).0).expect("policy");
        policy["categories"] = serde_json::json!({ "deny": ["gambling"] });
        if let Some(digest) = digest {
            policy["categories"]["list_bundle_sha256"] = digest.into();
        }
        fs::write(&rules, policy.to_string()).expect("write");
    };
    let base = ["compare-lists", "--list", &theirs, "--own", &own];
    let with_rules = [&base[..], &["--policy", &rules]].concat();

    write_rules(Some(&digest));
    let (text, _) = run_shown(&with_rules);
    assert!(text.starts_with(&format!("The digest of the list is {digest}\ngambling:\n")));
    assert!(text.contains("1 of 2 sites of your list are not blocked by the other  WARNING"));
    assert!(!text.contains("missing.test"), "names are asked for");
    let (text, _) = run_shown(&[&with_rules[..], &["--examples", "3"]].concat());
    assert!(text.contains("    missing.test\n") && text.contains("    more.test\n"));

    write_rules(Some(&own_digest));
    assert_refused(&with_rules, "these rules name another list");
    write_rules(None);
    assert_refused(&with_rules, "these rules name no list");
    assert_refused(
        &["compare-lists", "--list", &rules, "--own", &own],
        "is not an intact list",
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_compile_known_sites_makes_a_list_and_says_what_to_expect() {
    use std::fmt::Write as _;

    let dir = unique_temp_dir("known-sites");
    let path = |name: &str| dir.join(name).to_str().expect("path utf8").to_owned();
    let write_sources = |linked: &str, limit: u32| {
        let suffixes =
            "// ===BEGIN ICANN DOMAINS===\ntest\n// ===BEGIN PRIVATE DOMAINS===\nhosting.test\n";
        let mut text =
            "schema_version = 1\nlicense = \"CC0-1.0\"\nmost_popular = 1000\nmin_sites = 2\n"
                .to_owned();
        for (role, url) in [
            ("popular", "https://popular.test/{month}.csv.gz"),
            ("linked", linked),
            (
                "public_bodies",
                &serve_text("Domain name,Type\ntown.gov,City\n"),
            ),
            ("suffixes", &serve_text(suffixes)),
        ] {
            write!(
                text,
                "[[sources]]\nid = \"{role}\"\nrole = \"{role}\"\nurl = \"{url}\"\n\
                 homepage = \"https://l.test\"\nlicence = \"MIT\"\ncredit = \"The {role} people\"\n\
                 note = \"A copy\"\nmax_download_mb = {limit}\nmin_entries = 1\nmust_have = []\n"
            )
            .expect("text");
        }
        fs::write(path("sources.toml"), text).expect("write");
    };
    let categories = format!(
        "schema_version = 1\nlicense = \"CC0-1.0\"\n[[sources]]\nid = \"bad\"\n\
         categories = [\"adult\", \"anonymizer\", \"explicit-video\", \"gambling\", \"proxy-bypass\"]\n\
         url = \"{}\"\nhomepage = \"https://l.test\"\nlicence = \"MIT\"\nmin_entries = 1\n\
         must_have = [\"bets.test\"]\n",
        serve_text("bets.test\n")
    );
    fs::write(path("categories.toml"), categories).expect("write");
    let popular = "origin,rank\nhttps://www.shop.test,1000\nhttps://bets.test,1000\n";
    fs::write(path("202611.csv"), popular).expect("write");
    let linked = "GlobalRank,TldRank,Domain,TLD\n1,1,shop.test,test\n2,2,bets.test,test\n";
    write_sources(&serve_text(linked), 1);

    let (sources, categories) = (path("sources.toml"), path("categories.toml"));
    let list = path("known.blk");
    let base = [
        "compile-known-sites",
        "--sources",
        &sources,
        "--category-sources",
        &categories,
        "--out",
        &list,
    ];
    let with = |name: &str| {
        let file = path(name);
        let args = base.iter().map(|arg| (*arg).to_owned());
        Vec::from_iter(args.chain(["--popular".to_owned(), file]))
    };
    let refused = |args: &[String], expected: &str| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_refused(&args, expected);
    };

    let good = with("202611.csv");
    let (stdout, stderr) = run_shown(&Vec::from_iter(good.iter().map(String::as_str)));
    let summary: Value = serde_json::from_str(&stdout).expect("summary");
    assert_eq!(summary["known_sites"], 2);
    assert_eq!(summary["left_out_by_category"], 1);
    assert_eq!(summary["sources"][0]["month"], "2026-11");
    let note = fs::read(path("known.blk.sources.json")).expect("note");
    assert_eq!(
        serde_json::from_slice::<Value>(&note).expect("note"),
        summary
    );
    for expected in [
        "Some adult and gambling sites can be on it",
        "Expect more requests",
        "The popular people, as of 2026-11. A copy",
        "The linked people, as of 20",
        "Left out: the sites of bad",
    ] {
        assert!(stderr.contains(expected), "{expected}: {stderr}");
    }

    // Whatever is missing or wrong leaves the old list alone.
    let before = fs::read(&list).expect("list");
    let base = base.map(str::to_owned);
    refused(&base, "https://popular.test/{month}.csv.gz");
    refused(&base, "gunzip");
    refused(&with("202610.csv"), "failed to read");
    fs::write(path("current.csv"), popular).expect("write");
    refused(&with("current.csv"), "does not say what month");
    fs::write(path("999901.csv"), popular).expect("write");
    refused(&with("999901.csv"), "a month that has not come yet");
    fs::write(path("202609.csv"), [0x1f, 0x8b, 8, 0]).expect("write");
    refused(&with("202609.csv"), "still compressed");
    fs::write(path("202608.csv"), "origin,rank\n").expect("write");
    refused(&with("202608.csv"), "should have at least 1");
    write_sources("http://lists.example.test/list", 1);
    refused(&good, "cannot download the source linked");
    write_sources(&serve_text(linked), 0);
    refused(&good, "is larger than 0 bytes");
    assert_eq!(fs::read(&list).expect("list"), before);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sign_policy_warns_about_denied_categories_that_nothing_blocks() {
    let dir = unique_temp_dir("category-warning");
    let path = |name: &str| dir.join(name).to_str().expect("path utf8").to_owned();
    let run = |args: &[&str]| {
        let output = Command::new(vigilctl_bin())
            .args(args)
            .output()
            .expect("run vigilctl");
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{args:?}: {error}");
        (
            serde_json::from_slice::<Value>(&output.stdout).unwrap_or_default(),
            error,
        )
    };
    let (key, list, policy_path) = (path("key.json"), path("lists.blk"), path("policy.json"));
    run(&["keygen", "--out", &key]);
    // The list has every well-known site, so that only what each case changes is warned about.
    let sources = vigil_core::ListSources::bundled().expect("valid");
    let known = sources
        .sources
        .iter()
        .find(|source| source.categories.iter().any(|name| name == "gambling"))
        .expect("source");
    fs::write(path("bets.txt"), known.must_have.join("\n")).expect("write");
    let input = format!("gambling={}", path("bets.txt"));
    let (compiled, _) = run(&["compile-lists", "--input", &input, "--out", &list]);
    let (mut policy, _) = run(&["init-policy", "--user-id", "usr_01", "--format", "json"]);
    let mut sign = |deny: Value, digest: Value, more: &[&str]| {
        policy["categories"] = serde_json::json!({ "deny": deny });
        if !digest.is_null() {
            policy["categories"]["list_bundle_sha256"] = digest;
        }
        fs::write(&policy_path, policy.to_string()).expect("write");
        let args = ["sign-policy", "--policy", &policy_path, "--key", &key];
        let (envelope, warning) = run(&[&args, more].concat());
        assert!(envelope["signature_ed25519"].is_string(), "it is signed");
        warning
    };
    let both = || serde_json::json!(["gambling", "adult"]);
    let digest = || compiled["payload_sha256"].clone();

    let warning = sign(both(), Value::Null, &[]);
    assert!(warning.contains("names no category list: adult, gambling."));
    let warning = sign(both(), digest(), &["--category-list", &list]);
    assert!(warning.contains("no sites for them: adult\n"), "{warning}");
    let warning = sign(both(), "ab".repeat(32).into(), &["--category-list", &list]);
    assert!(warning.contains("names another category list"));
    let warning = sign(both(), digest(), &[]);
    assert!(warning.contains("nobody checked"), "{warning}");
    for (deny, digest) in [
        (serde_json::json!(["gambling"]), digest()),
        (serde_json::json!([]), Value::Null),
    ] {
        assert_eq!(sign(deny, digest, &["--category-list", &list]), "");
    }
    fs::write(path("bets.txt"), known.must_have[1..].join("\n")).expect("write");
    let own = path("own.blk");
    let (compiled, _) = run(&["compile-lists", "--input", &input, "--out", &own]);
    let digest = compiled["payload_sha256"].clone();
    let warning = sign(both(), digest, &["--category-list", &own]);
    assert!(warning.contains("no sites for them: adult\n"), "{warning}");
    assert!(
        warning.contains("lacks well-known sites for these denied categories: gambling."),
        "{warning}"
    );

    let asked = sign(serde_json::json!(["Social-Networks"]), Value::Null, &[]);
    assert!(asked.contains("ask first"), "{asked}");
    assert!(asked.contains("support group"), "{asked}");
    let asked = sign(serde_json::json!(["high-risk-trading"]), Value::Null, &[]);
    assert!(asked.contains("money or open trades"), "{asked}");
    let asked = sign(serde_json::json!(["alcohol"]), Value::Null, &[]);
    assert!(asked.contains("work with alcohol"), "{asked}");

    let args = ["sign-policy", "--policy", &policy_path, "--key", &key];
    assert_refused(
        &[&args[..], &["--category-list", &policy_path]].concat(),
        "invalid category list",
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_list_of_ones_own_leaves_help_open_and_signing_warns_about_sites_denied_by_name() {
    let dir = unique_temp_dir("help-sites");
    let path = |name: &str| dir.join(name).display().to_string();
    let run = |args: &[&str]| {
        let command = Command::new(vigilctl_bin()).args(args).output();
        let output = command.expect("run vigilctl");
        assert!(output.status.success(), "{args:?}");
        output
    };
    let json = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).expect("json");
    let (input, list) = (path("drugs.txt"), path("lists.blk"));
    let compile = ["compile-lists", "--input", &input, "--out", &list];
    fs::write(
        &input,
        "drugs.test\nsamhsa.gov\n*.talktofrank.com\nnottalktofrank.com\n",
    )
    .expect("write");
    let summary = json(&run(&compile).stdout);
    assert_eq!(
        summary["help_sites_kept_open"],
        serde_json::json!(["samhsa.gov", "talktofrank.com"])
    );
    assert_eq!(summary["entry_count"], 2);
    let before = fs::read(&list).expect("list");
    fs::write(&input, "*.org\n").expect("write");
    assert_refused(&compile, "a place to get help. Nothing was written");
    assert_eq!(fs::read(&list).expect("list"), before);

    let (key, policy_path) = (path("key.json"), path("policy.json"));
    run(&["keygen", "--out", &key]);
    let mut policy = json(&run(&["init-policy", "--user-id", "usr_01", "--format", "json"]).stdout);
    let mut warning = |deny: Value| {
        policy["domains"]["deny"] = deny;
        fs::write(&policy_path, policy.to_string()).expect("write");
        let output = run(&["sign-policy", "--policy", &policy_path, "--key", &key]);
        String::from_utf8(output.stderr).expect("utf8")
    };
    let named = warning(serde_json::json!([
        "bets.test",
        "www.aa.org",
        "*.rainn.org"
    ]));
    assert!(
        named.contains("blocks places to get help: www.aa.org, *.rainn.org\n"),
        "{named}"
    );
    assert!(!warning(serde_json::json!(["bets.test", "notaa.org"])).contains("get help:"));

    let exact = warning(serde_json::json!(["bets.test", "*.casino.test"]));
    assert!(
        exact.contains(
            "only the exact name of: bets.test. Names below them, such as www.bets.test,"
        ),
        "{exact}"
    );
    assert!(!warning(serde_json::json!(["*.bets.test", "www.casino.test"])).contains("exact name"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn signing_warns_about_an_allowed_search_engine_without_safesearch() {
    let dir = unique_temp_dir("search-engines");
    let path = |name: &str| dir.join(name).display().to_string();
    let run = |args: &[&str]| {
        let command = Command::new(vigilctl_bin()).args(args).output();
        let output = command.expect("run vigilctl");
        assert!(output.status.success(), "{args:?}");
        output
    };
    let (key, policy_path) = (path("key.json"), path("policy.json"));
    run(&["keygen", "--out", &key]);
    let block = ["--block", "search-engines", "--format", "json"];
    let policy = run(&[&["init-policy", "--user-id", "usr_01"], &block[..]].concat()).stdout;
    let mut policy: Value = serde_json::from_slice(&policy).expect("json");
    let mut warnings = |allow: &[&str]| {
        policy["domains"]["allow"] = serde_json::json!(allow);
        fs::write(&policy_path, policy.to_string()).expect("write");
        let output = run(&["sign-policy", "--policy", &policy_path, "--key", &key]);
        String::from_utf8(output.stderr).expect("utf8")
    };

    let text = warnings(&["www.bing.com", "search.brave.com"]);
    assert!(text.contains("SafeSearch on: search.brave.com. "), "{text}");
    assert!(!warnings(&["www.bing.com"]).contains("SafeSearch"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_policy_blocks_what_is_chosen_by_its_plain_name() {
    let vigilctl = |args: &[&str]| {
        let command = Command::new(vigilctl_bin()).args(args).output();
        command.expect("run vigilctl")
    };
    let policy = |blocks: &[&str]| {
        let mut args = vec!["init-policy", "--user-id", "usr_01", "--format", "json"];
        args.extend(blocks.iter().flat_map(|block| ["--block", *block]));
        let output = vigilctl(&args);
        assert!(output.status.success());
        let policy: Value = serde_json::from_slice(&output.stdout).expect("policy");
        let warnings = String::from_utf8(output.stderr).expect("utf8");
        (policy["categories"]["deny"].clone(), warnings)
    };
    let (plain, _) = policy(&[]);
    assert_eq!(
        plain,
        serde_json::json!(["adult", "explicit-video", "proxy-bypass", "ai-companions"])
    );

    let (deny, warnings) = policy(&["Gambling", "filter-bypass"]);
    let expected = [
        "adult",
        "explicit-video",
        "proxy-bypass",
        "ai-companions",
        "gambling",
        "anonymizer",
    ];
    assert_eq!(deny, serde_json::json!(expected));
    assert_eq!(warnings, "");

    let (deny, asked) = policy(&["dating"]);
    assert_eq!((&deny[4], asked.as_str()), (&"dating".into(), ""));
    let (deny, asked) = policy(&["social-networks"]);
    assert_eq!(deny[4], "social-networks");
    assert!(asked.contains("ask first"), "{asked}");
    assert!(asked.contains("support group"), "{asked}");

    let (deny, asked) = policy(&["high-risk-trading"]);
    assert_eq!(deny[4], "high-risk-trading");
    assert!(asked.contains("money or open trades"), "{asked}");

    let (deny, asked) = policy(&["alcohol"]);
    assert_eq!(deny[4], "alcohol");
    assert!(asked.contains("work with alcohol"), "{asked}");

    let (deny, asked) = policy(&["ai-coding-tools"]);
    assert_eq!(deny[4], "ai-coding-tools");
    assert!(asked.contains("write programs"), "{asked}");

    let (deny, warnings) = policy(&["gamblng"]);
    assert_eq!(deny[4], "gamblng");
    assert!(warnings.contains("has no 'gamblng'"), "{warnings}");
    assert!(warnings.contains("nothing blocks it"), "{warnings}");
    assert!(
        !vigilctl(&["init-policy", "--user-id", "usr_01", "--block", " "])
            .status
            .success()
    );

    let output = vigilctl(&[
        "init-policy",
        "--user-id",
        "usr_01",
        "--format",
        "json",
        "--block",
        "image-search",
    ]);
    let rules: Value = serde_json::from_slice(&output.stdout).expect("policy");
    assert_eq!(rules["safesearch"]["block_image_search"], true);
    assert!(rules["safesearch"].get("block_video_search").is_none());
    assert_eq!(rules["categories"]["deny"], plain);
    let warnings = String::from_utf8(output.stderr).expect("utf8");
    assert!(warnings.contains("extension"), "{warnings}");

    let output = vigilctl(&["block-choices"]);
    let text = String::from_utf8(output.stdout).expect("utf8");
    assert!(
        text.contains("gambling: Gambling and sports betting"),
        "{text}"
    );
    assert_eq!(text.matches("Ask first: ").count(), 5, "{text}");
}

#[test]
fn blocking_an_app_by_name_closes_denied_apps_and_says_so() {
    let dir = unique_temp_dir("block-closes");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let (old, next) = (path("old.toml"), path("next.toml"));
    let init = |profile: &str, more: &[&str]| {
        let args = ["init-policy", "--user-id", "usr_01", "--profile", profile];
        let command = Command::new(vigilctl_bin())
            .args(args)
            .args(["--out", &old])
            .args(more)
            .output();
        command.expect("run vigilctl")
    };
    let block = |what: &[&str]| {
        let _ = fs::remove_file(&next);
        let args = ["block", "--policy", &old, "--out", &next];
        let command = Command::new(vigilctl_bin()).args(args).args(what).output();
        let output = command.expect("run vigilctl");
        let said = String::from_utf8(output.stderr).expect("utf8");
        (output.status.success(), said)
    };
    let read = |file: &str| -> PolicyBundle {
        toml::from_str(&fs::read_to_string(file).expect("read")).expect("policy")
    };
    let meaning = [
        "Work that is not saved can be lost",
        "only the Linux client closes denied apps so far",
    ];

    // Rules from before the switch, which deny an app already. The ally hears that this one closes as well.
    assert!(init("standard", &[]).status.success());
    let mut before = read(&old);
    before.apps.deny.push("openttd".to_owned());
    fs::write(&old, toml::to_string(&before).expect("toml")).expect("write");
    let (ok, said) = block(&["--app", "supertux"]);
    assert!(ok && read(&next).apps.close_denied, "{said}");
    assert!(said.contains("openttd, supertux") && said.contains("close_denied = false"));
    assert!(meaning.iter().all(|part| said.contains(part)), "{said}");

    // An app that is denied already is closed from now on.
    let (ok, said) = block(&["--app", "openttd"]);
    assert!(ok, "{said}");
    assert_eq!(read(&next).apps.deny, ["openttd"]);
    assert!(read(&next).apps.close_denied);

    // Blocking something else does not turn it on.
    let (ok, said) = block(&["gambling-apps"]);
    assert!(ok && !read(&next).apps.close_denied, "{said}");
    assert!(!said.contains("not saved"), "{said}");

    // A name that must not be closed is denied as before, and the ally hears why nothing closes.
    let (ok, said) = block(&["--app", "python3"]);
    assert!(ok && !read(&next).apps.close_denied, "{said}");
    assert!(said.contains("do not close denied apps") && said.contains("'python3'"));
    assert!(!said.contains("not saved"), "{said}");

    // Rules that close denied apps never lose that on the way. These name browsers from the start, and say so.
    let output = init("strict", &[]);
    let said = String::from_utf8(output.stderr).expect("utf8");
    assert!(output.status.success(), "{said}");
    assert!(said.contains("no settings for: Ecosia, Epiphany (GNOME Web)"));
    assert!(meaning.iter().all(|part| said.contains(part)), "{said}");
    assert!(read(&old).apps.deny.contains(&"epiphany".to_owned()));
    let (ok, said) = block(&["--app", "supertux"]);
    assert!(ok && read(&next).apps.close_denied, "{said}");
    assert!(meaning.iter().all(|part| said.contains(part)), "{said}");
    let (ok, said) = block(&["--app", "python3"]);
    assert!(!ok && said.contains("'python3'"), "{said}");
    assert!(!dir.join("next.toml").exists());
    fs::remove_file(&old).expect("remove");
    assert!(!init("strict", &["--block-app", "python3"]).status.success());
    assert!(!dir.join("old.toml").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn gambling_apps_are_blocked_in_new_rules_and_in_ones_that_exist() {
    let dir = unique_temp_dir("block-apps");
    let path = |name: &str| dir.join(name).to_str().expect("utf8").to_owned();
    let run = |args: &[&str]| {
        let command = Command::new(vigilctl_bin()).args(args).output();
        let output = command.expect("run vigilctl");
        let said = String::from_utf8(output.stderr).expect("utf8");
        (output.status.success(), said)
    };
    let read = |name: &str| -> PolicyBundle {
        let text = fs::read_to_string(path(name)).expect("read");
        let json = serde_json::from_str(&text);
        json.unwrap_or_else(|_| toml::from_str(&text).expect("policy"))
    };
    let blocks = |policy: &PolicyBundle| blocks_app_category(policy, AppCategory::Gambling);

    let (old, new, next) = (path("old.toml"), path("new.toml"), path("next.json"));
    let init = ["init-policy", "--user-id", "usr_01", "--out"];
    assert!(run(&[&init[..], &[&old]].concat()).0);
    let apps = [
        "--block",
        "gambling-apps",
        "--block-app",
        "com.example.bets",
    ];
    let (ok, said) = run(&[&init[..], &[&new], &apps[..]].concat());
    assert!(ok, "{said}");
    assert!(said.contains("Device Owner"), "{said}");
    assert!(said.contains("open bets"), "{said}");
    assert!(blocks(&read("new.toml")));
    assert_eq!(read("new.toml").apps.deny, ["com.example.bets"]);
    assert!(read("new.toml").apps.close_denied && !read("old.toml").apps.close_denied);
    // Apps and websites are separate choices.
    assert_eq!(read("new.toml").categories, read("old.toml").categories);

    let block = ["block", "gambling-apps", "--app", "com.example.bets"];
    let files = ["--policy", &old, "--out", &next];
    let (ok, said) = run(&[&block[..], &files[..]].concat());
    assert!(ok, "{said}");
    assert!(said.contains("vigilctl sign-policy"), "{said}");
    let (before, after) = (read("old.toml"), read("next.json"));
    assert!(!blocks(&before) && blocks(&after));
    assert_eq!(after.policy_version, before.policy_version + 1);
    assert_ne!(after.policy_id, before.policy_id);
    let mut same = after.clone();
    same.apps = before.apps.clone();
    same.policy_version = before.policy_version;
    same.policy_id.clone_from(&before.policy_id);
    assert_eq!(same, before);

    // It can be signed as it is.
    let (key, signed) = (path("key.json"), path("signed.json"));
    assert!(run(&["keygen", "--out", &key]).0);
    let (ok, said) = run(&[
        "sign-policy",
        "--policy",
        &next,
        "--key",
        &key,
        "--out",
        &signed,
    ]);
    assert!(ok, "{said}");
    assert!(said.contains("open bets"), "{said}");

    // New websites need a list, and TOML stays TOML.
    let websites = path("websites.toml");
    let (ok, said) = run(&[
        "block",
        "gambling",
        "--policy",
        &next,
        "--out",
        &websites,
        "--ttl-days",
        "200",
    ]);
    assert!(ok, "{said}");
    assert!(said.contains("now ends in 200 days"), "{said}");
    assert!(said.contains("vigilctl fetch-lists"), "{said}");
    assert!(blocks(&read("websites.toml")));

    let refused = path("refused.json");
    let to_refused = |from: &str, what: &[&str]| {
        let (ok, said) = run(&[&["block", "--policy", from, "--out", &refused], what].concat());
        assert!(!ok, "{said}");
        assert!(!dir.join("refused.json").exists());
        said
    };
    assert!(to_refused(&next, &["gambling-apps"]).contains("already"));
    assert!(to_refused(&signed, &["gambling-apps"]).contains("not the signed one"));
    assert!(to_refused(&next, &["--app", "category:gambling"]).contains("is a category"));
    assert!(to_refused(&next, &["--app", "https://x.test/?id=a"]).contains("after id="));
    to_refused(&next, &[]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sign_recovery_prints_a_signature_that_the_account_key_verifies() {
    let dir = unique_temp_dir("sign-recovery");
    let key_path = dir.join("moderator.json");
    let keypair = vigil_core::ModeratorKeypair::generate();
    let key = vigil_core::moderator_key_text(&keypair);
    fs::write(&key_path, key.as_bytes()).expect("write key");
    let challenge = vigil_core::RecoveryChallenge {
        challenge_id: "Y2hhbGxlbmdl".to_owned(),
        email: "ally\u{1b}[2J@example.test".to_owned(),
        issued_at: 0,
        expires_at: u64::from(u32::MAX),
    };
    let run = |challenge: &str| {
        Command::new(vigilctl_bin())
            .args(["sign-recovery", "--challenge", challenge, "--key"])
            .arg(&key_path)
            .output()
            .expect("run vigilctl sign-recovery")
    };

    let output = run(&challenge.to_text().expect("text"));
    assert!(output.status.success(), "{output:?}");
    let signature = String::from_utf8(output.stdout).expect("utf8");
    challenge
        .verify(&signature, keypair.public_key())
        .expect("signature");
    let shown = String::from_utf8(output.stderr).expect("utf8");
    assert!(shown.contains("@example.test"));
    assert!(!shown.contains('\u{1b}'), "{shown:?}");

    let refused = run("vigil_recovery_v1_nonsense");
    assert!(!refused.status.success());
    assert_eq!(String::from_utf8_lossy(&refused.stdout), "");
}
