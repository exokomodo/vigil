//! End-to-end CLI integration tests for `vigilctl`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use vigil_core::{Challenge, OfflineAction, OfflineSecret, OfflineVerifier};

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
