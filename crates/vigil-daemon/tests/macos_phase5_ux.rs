//! Phase 5 macOS Daemon CLI UX (`status`, `print-macos-templates`, `macos-bundle`) tests.

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "vigil-daemon-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
#[cfg(target_os = "macos")]
fn status_prints_the_report_that_the_menu_bar_app_reads() {
    let bin = env!("CARGO_BIN_EXE_vigil-daemon");
    let dir = unique_temp_dir("status");

    // 1. Live `vigil-daemon status --json` succeeds without requiring root or installed MDM.
    let status_out = Command::new(bin)
        .args([
            "status",
            "--json",
            "--portal-url",
            "http://127.0.0.1:8080/?tab=user&user_id=usr_demo",
        ])
        .output()
        .expect("run vigil-daemon status --json");
    assert!(
        status_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&status_out.stdout).expect("valid status JSON");
    assert_eq!(parsed["platform"], "macos");
    assert!(parsed["summary"].is_string());
    assert!(parsed["issues"].is_array());
    assert!(parsed["next_steps"].is_array());
    assert_eq!(
        parsed["portal_url"],
        "http://127.0.0.1:8080/?tab=user&user_id=usr_demo"
    );

    // 2. `--status-file` override returns persisted snapshot accurately.
    let status_file = dir.join("status.json");
    fs::write(
        &status_file,
        serde_json::to_vec_pretty(&parsed).expect("ser"),
    )
    .expect("write status file");
    let cached_out = Command::new(bin)
        .args([
            "status",
            "--json",
            "--status-file",
            status_file.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run status with status-file");
    assert!(cached_out.status.success());
    let cached: serde_json::Value =
        serde_json::from_slice(&cached_out.stdout).expect("valid cached JSON");
    assert_eq!(cached["checked_at"], parsed["checked_at"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn status_says_that_there_is_no_report_for_other_systems() {
    let output = Command::new(env!("CARGO_BIN_EXE_vigil-daemon"))
        .args(["status", "--json"])
        .output()
        .expect("run vigil-daemon status");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no status report for this system"));
}

#[test]
fn print_templates_and_macos_bundle_work() {
    let bin = env!("CARGO_BIN_EXE_vigil-daemon");
    let dir = unique_temp_dir("phase5-ux");

    // 1. `print-macos-templates --kind all` renders LaunchDaemon, LaunchAgent & browser plists cleanly.
    let tmpl_out = Command::new(bin)
        .args(["print-macos-templates", "--kind", "all"])
        .output()
        .expect("run print-macos-templates");
    assert!(tmpl_out.status.success());
    let tmpl_str = String::from_utf8_lossy(&tmpl_out.stdout);
    assert!(tmpl_str.contains("com.exokomodo.vigil.daemon"));
    assert!(tmpl_str.contains("com.exokomodo.vigil.menubar"));
    assert!(tmpl_str.contains("/Library/LaunchAgents/com.exokomodo.vigil.menubar.plist"));
    assert!(tmpl_str.contains("DnsOverHttpsMode"));
    assert!(tmpl_str.contains("EnterprisePoliciesEnabled"));
    assert!(tmpl_str.contains("PrivacyProxyEnabled"));

    // 1b. `print-macos-templates --kind launchagent` honors custom paths.
    let agent_out = Command::new(bin)
        .args([
            "print-macos-templates",
            "--kind",
            "launchagent",
            "--menubar-path",
            "/opt/vigil/vigil-menubar",
            "--binary-path",
            "/opt/vigil/vigil-daemon",
        ])
        .output()
        .expect("run print-macos-templates launchagent");
    assert!(agent_out.status.success());
    let agent_str = String::from_utf8_lossy(&agent_out.stdout);
    assert!(agent_str.contains("<string>com.exokomodo.vigil.menubar</string>"));
    assert!(agent_str.contains("<string>/opt/vigil/vigil-menubar</string>"));
    assert!(agent_str.contains("<string>/opt/vigil/vigil-daemon</string>"));
    assert!(agent_str.contains("<key>RunAtLoad</key>\n\t<true/>"));
    assert!(agent_str.contains("<key>KeepAlive</key>\n\t<true/>"));

    // 2. `macos-bundle` generates turnkey plists, mobileconfig, and executable install script.
    let bundle_dir = dir.join("bundle");
    let bundle_out = Command::new(bin)
        .args([
            "macos-bundle",
            "--out-dir",
            bundle_dir.to_str().expect("utf8 bundle path"),
            "--org",
            "ExoKomodo Family",
            "--server-url",
            "https://vigil.example.org",
        ])
        .output()
        .expect("run macos-bundle");
    assert!(
        bundle_out.status.success(),
        "macos-bundle failed: {}",
        String::from_utf8_lossy(&bundle_out.stderr)
    );

    assert!(bundle_dir.join("com.exokomodo.vigil.daemon.plist").exists());
    assert!(
        bundle_dir
            .join("com.exokomodo.vigil.menubar.plist")
            .exists()
    );
    assert!(bundle_dir.join("com.google.Chrome.plist").exists());
    assert!(bundle_dir.join("org.mozilla.firefox.plist").exists());
    assert!(bundle_dir.join("com.apple.Safari.plist").exists());

    let install_sh = fs::read_to_string(bundle_dir.join("install-macos.sh")).expect("install.sh");
    assert!(install_sh.contains("launchctl bootstrap system"));
    assert!(install_sh.contains("/Library/LaunchAgents/"));

    let mobileconfig =
        fs::read_to_string(bundle_dir.join("vigil-macos.mobileconfig")).expect("mobileconfig");
    assert!(mobileconfig.contains("ExoKomodo Family"));
    assert!(mobileconfig.contains("https://vigil.example.org"));
    assert!(mobileconfig.contains("PayloadRemovalDisallowed"));

    let _ = fs::remove_dir_all(&dir);
}
