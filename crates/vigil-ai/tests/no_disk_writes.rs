//! A run of the pipeline writes nothing to disk.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use vigil_ai::{
    AppSurfaceContext, DeviceResourceState, LocalAiPipeline, PipelineDecision,
    QuantizedInt8VisionClassifier, ScopedVolatileBuffer, VolatileFrame,
};
use vigil_core::LocalAiConfig;

const CHILD: &str = "VIGIL_AI_WRITE_TEST_CHILD";
const SIDE: u32 = 256;

/// Every kind of decision, with frames of the size of a small screenshot.
fn run_pipeline() {
    let config = LocalAiConfig {
        enabled: true,
        ..LocalAiConfig::default()
    };
    let vision = QuantizedInt8VisionClassifier::reference_default();
    let mut pipeline = LocalAiPipeline::new(&config, vision);
    let app = |is_secure_surface| AppSurfaceContext {
        app_id: "org.mozilla.firefox".to_owned(),
        app_category: Some("browsers".to_owned()),
        is_secure_surface,
        domain_if_known: Some("flagged.example.test".to_owned()),
    };
    let device = |screen_awake| DeviceResourceState {
        battery_percent: 90,
        thermal_throttled: false,
        screen_awake,
        foreground_app_category: Some("browsers".to_owned()),
    };
    let frame = |pixel: [u8; 3]| {
        let pixels = pixel.repeat((SIDE * SIDE) as usize);
        VolatileFrame::new(SIDE, SIDE, 3, pixels).expect("frame")
    };
    let (hot, cool) = ([250, 20, 10], [20, 180, 245]);

    let mut run = |secure, awake, pixel| {
        pipeline.evaluate_frame(&app(secure), &device(awake), 1_000, frame(pixel))
    };
    assert!(matches!(
        run(true, true, hot),
        PipelineDecision::SkippedSensitiveApp(_)
    ));
    assert!(matches!(
        run(false, false, hot),
        PipelineDecision::Paused(_)
    ));
    assert!(matches!(
        run(false, true, cool),
        PipelineDecision::BelowThreshold(_)
    ));
    assert!(matches!(
        run(false, true, hot),
        PipelineDecision::BelowThreshold(_)
    ));
    let PipelineDecision::Alert(alert) = run(false, true, hot) else {
        panic!("expected an alert");
    };
    let event = alert.to_telemetry_event("evt_1");
    serde_json::to_vec(&event).expect("event");

    let mut scratch = hot.repeat((SIDE * SIDE) as usize);
    drop(ScopedVolatileBuffer::new(&mut scratch));
    assert!(VolatileFrame::new(SIDE, SIDE, 3, vec![250; 10]).is_err());
}

/// Bytes that this process passed to `write` calls, and how many such calls it made.
#[cfg(target_os = "linux")]
fn written() -> (u64, u64) {
    let counters = fs::read_to_string("/proc/self/io").expect("/proc/self/io");
    let read = |name: &str| {
        let line = counters.lines().find_map(|line| line.strip_prefix(name));
        line.expect("counter").trim().parse().expect("number")
    };
    (read("wchar:"), read("syscw:"))
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .expect("directory")
        .map(|entry| entry.expect("entry").path())
        .collect()
}

/// The measurement runs in a process of its own, where no other test writes. Its working, home and
/// temporary directories are one that starts out empty.
#[test]
fn a_pipeline_run_writes_nothing_to_disk() {
    if env::var_os(CHILD).is_some() {
        measure();
        return;
    }
    let dir = env::temp_dir().join(format!("vigil-ai-writes-{}", std::process::id()));
    fs::create_dir(&dir).expect("create");
    let mut child = Command::new(env::current_exe().expect("test binary"));
    child
        .args(["--exact", "a_pipeline_run_writes_nothing_to_disk"])
        .args(["--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .current_dir(&dir);
    for name in [
        "HOME",
        "USERPROFILE",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
    ] {
        child.env(name, &dir);
    }
    let output = child.output();
    let left = entries(&dir);
    fs::remove_dir_all(&dir).expect("remove");

    let output = output.expect("run");
    let text = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}{errors}");
    assert!(text.contains("1 passed"), "{text}");
    assert!(left.is_empty(), "files were left behind: {left:?}");
}

#[cfg(target_os = "linux")]
fn measure() {
    let before = written();
    run_pipeline();
    assert_eq!(written(), before, "the pipeline wrote (bytes, calls)");

    let control = env::temp_dir().join("control");
    fs::write(&control, b"12345").expect("write");
    fs::remove_file(&control).expect("remove");
    assert_eq!(written(), (before.0 + 5, before.1 + 1));
}

#[cfg(not(target_os = "linux"))]
fn measure() {
    run_pipeline();
    assert_eq!(entries(&env::temp_dir()), Vec::<PathBuf>::new());
}
