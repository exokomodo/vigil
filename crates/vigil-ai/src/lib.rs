//! Optional metadata-only on-device local AI classifier (`vigil-ai`, off by default,
//! `unsafe_code = "forbid"`).
//!
//! Structural privacy guarantees (Design 0001 Section 3.3):
//! - [`VolatileFrame`] holds pixel buffers strictly in volatile RAM, omits `Serialize`/`Clone`
//!   and any disk/network export APIs, and deterministically zeroizes RAM on [`Drop`].
//! - The pipeline reports a [`vigil_core::ContentFinding`], which has no field for text, an image or a
//!   full host name.
//! - [`SensitiveAppGuard`] enforces hardcoded non-overridable baseline exclusions for password
//!   managers, banking/finance apps, healthcare/medical apps, OS lock screens, and any OS
//!   secure surface (`FLAG_SECURE`, `NSWindowSharingNone`, secure text entry).
//! - [`ResourceBudgetGuard`] pauses cleanly under `< 15%` battery, thermal throttling,
//!   screen sleep, or unmonitored foreground categories.

pub mod classifier;
pub mod frame;
pub mod guard;
pub mod pipeline;

pub use classifier::{
    ClassificationScore, QuantizedInt8TextClassifier, QuantizedInt8VisionClassifier,
    TextClassifier, VisionClassifier,
};
pub use frame::{FrameError, ScopedVolatileBuffer, VolatileFrame};
pub use guard::{
    AiResourceStatus, AppSurfaceContext, BASELINE_BANKING_APPS, BASELINE_HEALTHCARE_APPS,
    BASELINE_LOCK_SCREEN_APPS, BASELINE_PASSWORD_MANAGERS, DeviceResourceState, ExclusionReason,
    MIN_BATTERY_PERCENT, ResourceBudgetGuard, SensitiveAppGuard,
};
pub use pipeline::{LocalAiPipeline, PipelineDecision, SustainedConfidenceTracker};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use vigil_core::{
        ContentAction, ContentAnalysisState, ContentCategory, ContentPlatform, ContentReport,
        ContentSurface, LocalAiConfig, RegistrableDomain,
    };
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    struct CountingVisionClassifier {
        calls: Arc<AtomicUsize>,
        score: ClassificationScore,
    }

    impl VisionClassifier for CountingVisionClassifier {
        fn model_name(&self) -> &'static str {
            "counting-test-classifier"
        }

        fn classify(&self, _frame: &VolatileFrame) -> ClassificationScore {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.score.clone()
        }
    }

    fn adult(confidence: f64) -> ClassificationScore {
        ClassificationScore {
            category: Some(ContentCategory::Adult),
            confidence,
        }
    }

    fn enabled_config() -> LocalAiConfig {
        LocalAiConfig {
            enabled: true,
            mode: "metadata_only".to_owned(),
            confidence_threshold: 0.88,
            consecutive_frames: 2,
            sample_interval_ms: 5_000,
            monitored_app_categories: vec!["browsers".to_owned(), "social".to_owned()],
            extra_excluded_apps: vec!["com.custom.vault".to_owned()],
            excluded_sites: Vec::new(),
        }
    }

    fn healthy_browser_resources() -> DeviceResourceState {
        DeviceResourceState {
            battery_percent: 82,
            thermal_throttled: false,
            screen_awake: true,
            foreground_app_category: Some("browsers".to_owned()),
        }
    }

    /// Compiles only while `$type` implements none of the traits: with one of them, `check` is ambiguous.
    macro_rules! assert_implements_none {
        ($type:ty: $($forbidden:path),+) => {{
            trait Check<Marker> {
                fn check() {}
            }
            impl<T: ?Sized> Check<()> for T {}
            $({
                struct Forbidden;
                impl<T: ?Sized + $forbidden> Check<Forbidden> for T {}
            })+
            <$type as Check<_>>::check();
        }};
    }

    #[test]
    fn a_frame_cannot_be_copied_or_serialized() {
        assert_implements_none!(VolatileFrame: Clone, serde::Serialize, serde::de::DeserializeOwned);
        assert_implements_none!(ScopedVolatileBuffer<'static>: Clone, serde::Serialize);
    }

    #[test]
    fn every_way_through_the_pipeline_zeroizes_the_frame_before_it_returns() {
        struct PanickingClassifier;
        impl VisionClassifier for PanickingClassifier {
            fn model_name(&self) -> &'static str {
                "panicking-test-classifier"
            }

            fn classify(&self, _frame: &VolatileFrame) -> ClassificationScore {
                panic!("classifier failed");
            }
        }

        let frame = || {
            let probe = Arc::new(AtomicBool::new(false));
            let frame = VolatileFrame::new(4, 4, 3, [250, 20, 10].repeat(16))
                .expect("frame")
                .with_drop_zeroize_probe(Arc::clone(&probe));
            (frame, probe)
        };
        let browser = AppSurfaceContext {
            app_id: "org.mozilla.firefox".to_owned(),
            app_category: Some("browsers".to_owned()),
            is_secure_surface: false,
            domain_if_known: None,
        };
        let secure = AppSurfaceContext {
            is_secure_surface: true,
            ..browser.clone()
        };
        let awake = healthy_browser_resources();
        let asleep = DeviceResourceState {
            screen_awake: false,
            ..awake.clone()
        };

        let vision = QuantizedInt8VisionClassifier::reference_default();
        let mut pipeline = LocalAiPipeline::new(&enabled_config(), vision);
        let mut outcomes = Vec::new();
        for (context, resources) in [
            (&secure, &awake),
            (&browser, &asleep),
            (&browser, &awake),
            (&browser, &awake),
        ] {
            let (captured, probe) = frame();
            let decision = pipeline.evaluate_frame(context, resources, 1_000, captured);
            assert!(probe.load(Ordering::SeqCst), "{decision:?}");
            outcomes.push(match decision {
                PipelineDecision::SkippedSensitiveApp(_) => "skipped",
                PipelineDecision::Paused(_) => "paused",
                PipelineDecision::BelowThreshold(_) => "below",
                PipelineDecision::Alert(_) => "alert",
            });
        }
        assert_eq!(outcomes, ["skipped", "paused", "below", "alert"]);

        let (captured, probe) = frame();
        let mut pipeline = LocalAiPipeline::new(&enabled_config(), PanickingClassifier);
        let run = std::panic::AssertUnwindSafe(|| {
            pipeline.evaluate_frame(&browser, &awake, 1_000, captured);
        });
        assert!(std::panic::catch_unwind(run).is_err());
        assert!(probe.load(Ordering::SeqCst), "after a panic");
    }

    #[test]
    fn volatile_frame_zeroizes_ram_deterministically_on_drop_and_redacts_debug() {
        assert_zeroize_on_drop::<VolatileFrame>();
        assert_zeroize_on_drop::<ScopedVolatileBuffer<'_>>();

        // 1. Owned VolatileFrame drop probe verifies every byte in pixel slice is wiped to 0u8.
        let probe = Arc::new(AtomicBool::new(false));
        let frame = VolatileFrame::new(4, 4, 3, vec![0xAB; 4 * 4 * 3])
            .expect("valid frame")
            .with_drop_zeroize_probe(Arc::clone(&probe));
        let debug_str = format!("{frame:?}");
        assert!(debug_str.contains("REDACTED_VOLATILE_RAM"));
        assert!(!debug_str.contains("171")); // 0xAB must never leak into Debug output
        drop(frame);
        assert!(
            probe.load(Ordering::SeqCst),
            "VolatileFrame Drop must deterministically zeroize all pixel bytes in RAM"
        );

        // 2. Explicit Zeroize call wipes pixels immediately.
        let mut frame2 = VolatileFrame::new(2, 2, 4, vec![0xFF; 16]).expect("valid frame2");
        frame2.zeroize();
        assert_eq!(frame2.pixels(), &[] as &[u8]);
        assert_eq!(frame2.width(), 0);
        assert_eq!(frame2.height(), 0);

        // 3. ScopedVolatileBuffer wipes caller-owned backing RAM buffer on Drop.
        let mut raw_ram = vec![0xCDu8; 256];
        {
            let scoped = ScopedVolatileBuffer::new(&mut raw_ram);
            assert_eq!(scoped.as_bytes()[0], 0xCD);
        }
        assert!(
            raw_ram.iter().all(|&b| b == 0),
            "ScopedVolatileBuffer Drop must zeroize backing slice"
        );
    }

    #[test]
    fn a_finding_leaves_out_the_app_and_everything_below_the_registrable_domain() {
        let mut pipeline = LocalAiPipeline::new(
            &enabled_config(),
            CountingVisionClassifier {
                calls: Arc::new(AtomicUsize::new(0)),
                score: adult(0.94),
            },
        )
        .with_action_taken(ContentAction::Pause);
        let context = AppSurfaceContext {
            app_id: "org.mozilla.firefox".to_owned(),
            app_category: Some("browsers".to_owned()),
            is_secure_surface: false,
            domain_if_known: Some("private-page.example.test".to_owned()),
        };
        let mut run = || {
            let frame = VolatileFrame::new(2, 2, 3, vec![255; 12]).expect("frame");
            pipeline.evaluate_frame(&context, &healthy_browser_resources(), 1_798_100_000, frame)
        };
        assert!(matches!(run(), PipelineDecision::BelowThreshold(_)));
        let PipelineDecision::Alert(finding) = run() else {
            panic!("expected a finding");
        };

        let event = finding.to_telemetry_event();
        assert_eq!(
            ContentReport::from_event(&event),
            Ok(ContentReport::Finding(finding))
        );
        assert_eq!(
            event.metadata,
            serde_json::json!({
                "category": "adult",
                "confidence_percent": 94,
                "surface": "image",
                "platform": ContentPlatform::current(),
                "domain": "example.test",
                "found_at": 1_798_100_000,
                "action": "pause",
            })
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sensitive_apps_and_secure_surfaces_skip_inference_completely() {
        let calls = Arc::new(AtomicUsize::new(0));
        let capture_calls = Arc::new(AtomicUsize::new(0));
        let classifier = CountingVisionClassifier {
            calls: Arc::clone(&calls),
            score: adult(0.99),
        };
        let mut pipeline = LocalAiPipeline::new(&enabled_config(), classifier);
        let resources = healthy_browser_resources();

        let excluded_cases = [
            (
                AppSurfaceContext {
                    app_id: "com.agilebits.onepassword7".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::PasswordManager,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.bitwarden.desktop".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::PasswordManager,
            ),
            (
                AppSurfaceContext {
                    app_id: "org.keepassxc.keepassxc".to_owned(),
                    app_category: None,
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::PasswordManager,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.apple.Passwords".to_owned(),
                    app_category: None,
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::PasswordManager,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.chase.sig.android".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::BankingOrFinance,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.coinbase.android".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::BankingOrFinance,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.robinhood.android".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::BankingOrFinance,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.example.mycreditunion".to_owned(),
                    app_category: Some("banking".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::BankingOrFinance,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.apple.Health".to_owned(),
                    app_category: None,
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::HealthcareOrMedical,
            ),
            (
                AppSurfaceContext {
                    app_id: "com.apple.loginwindow".to_owned(),
                    app_category: None,
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::OsLockScreenOrAuth,
            ),
            // Android FLAG_SECURE / macOS NSWindowSharingNone even inside a browser!
            (
                AppSurfaceContext {
                    app_id: "org.mozilla.firefox".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: true,
                    domain_if_known: Some("bank.example".to_owned()),
                },
                ExclusionReason::SecureWindowSurface,
            ),
            // Policy extra_excluded_apps merged additively
            (
                AppSurfaceContext {
                    app_id: "com.custom.vault".to_owned(),
                    app_category: Some("browsers".to_owned()),
                    is_secure_surface: false,
                    domain_if_known: None,
                },
                ExclusionReason::PolicyExtraExcludedApp,
            ),
        ];

        for (ctx, expected_reason) in excluded_cases {
            let cap = Arc::clone(&capture_calls);
            let decision = pipeline.evaluate_with_capture(&ctx, &resources, 1_798_100_010, || {
                cap.fetch_add(1, Ordering::SeqCst);
                VolatileFrame::new(2, 2, 3, vec![255; 12]).expect("frame")
            });
            assert_eq!(
                decision,
                PipelineDecision::SkippedSensitiveApp(expected_reason),
                "expected skip for {}",
                ctx.app_id
            );
        }

        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "classifier must receive 0 calls for excluded apps / secure surfaces"
        );
        assert_eq!(
            capture_calls.load(Ordering::SeqCst),
            0,
            "capture closure must never execute for excluded apps / secure surfaces"
        );
    }

    #[test]
    fn resource_budget_pauses_on_low_battery_thermal_sleep_and_unmonitored_category() {
        let calls = Arc::new(AtomicUsize::new(0));
        let classifier = CountingVisionClassifier {
            calls: Arc::clone(&calls),
            score: adult(0.95),
        };
        let mut pipeline = LocalAiPipeline::new(&enabled_config(), classifier);
        let browser_ctx = AppSurfaceContext {
            app_id: "org.mozilla.firefox".to_owned(),
            app_category: Some("browsers".to_owned()),
            is_secure_surface: false,
            domain_if_known: Some("example.test".to_owned()),
        };

        // Battery < 15% reports a battery pause and skips inference.
        let low_battery = DeviceResourceState {
            battery_percent: 14,
            thermal_throttled: false,
            screen_awake: true,
            foreground_app_category: Some("browsers".to_owned()),
        };
        let d_batt = pipeline.evaluate_with_capture(&browser_ctx, &low_battery, 100, || {
            VolatileFrame::new(2, 2, 3, vec![0; 12]).expect("frame")
        });
        assert_eq!(
            d_batt,
            PipelineDecision::Paused(AiResourceStatus::AiPausedBattery)
        );
        assert_eq!(
            AiResourceStatus::AiPausedBattery.reported_state(),
            ContentAnalysisState::PausedBattery
        );

        // Thermal throttling reports a thermal pause.
        let thermal = DeviceResourceState {
            battery_percent: 90,
            thermal_throttled: true,
            screen_awake: true,
            foreground_app_category: Some("browsers".to_owned()),
        };
        let d_therm = pipeline.evaluate_with_capture(&browser_ctx, &thermal, 105, || {
            VolatileFrame::new(2, 2, 3, vec![0; 12]).expect("frame")
        });
        assert_eq!(
            d_therm,
            PipelineDecision::Paused(AiResourceStatus::AiPausedThermal)
        );
        assert_eq!(
            AiResourceStatus::AiPausedThermal.reported_state(),
            ContentAnalysisState::PausedThermal
        );

        // Screen asleep pauses cleanly.
        let asleep = DeviceResourceState {
            battery_percent: 90,
            thermal_throttled: false,
            screen_awake: false,
            foreground_app_category: Some("browsers".to_owned()),
        };
        assert_eq!(
            pipeline.evaluate_with_capture(&browser_ctx, &asleep, 110, || {
                VolatileFrame::new(2, 2, 3, vec![0; 12]).expect("frame")
            }),
            PipelineDecision::Paused(AiResourceStatus::AiPausedScreenAsleep)
        );

        // Foreground app outside monitored_app_categories (e.g., "ide") skips inference.
        let ide_res = DeviceResourceState {
            battery_percent: 90,
            thermal_throttled: false,
            screen_awake: true,
            foreground_app_category: Some("ide".to_owned()),
        };
        assert_eq!(
            pipeline.evaluate_with_capture(&browser_ctx, &ide_res, 115, || {
                VolatileFrame::new(2, 2, 3, vec![0; 12]).expect("frame")
            }),
            PipelineDecision::Paused(AiResourceStatus::AiPausedUnmonitoredCategory)
        );

        // Off by default (LocalAiConfig::default().enabled == false) is reported as disabled.
        let default_guard = ResourceBudgetGuard::from_config(&LocalAiConfig::default());
        assert_eq!(
            default_guard.evaluate(&healthy_browser_resources()),
            AiResourceStatus::AiDisabled
        );
        for (status, state) in [
            (AiResourceStatus::AiDisabled, ContentAnalysisState::Disabled),
            (AiResourceStatus::AiActive, ContentAnalysisState::Running),
            (
                AiResourceStatus::AiPausedScreenAsleep,
                ContentAnalysisState::Running,
            ),
            (
                AiResourceStatus::AiPausedUnmonitoredCategory,
                ContentAnalysisState::Running,
            ),
        ] {
            assert_eq!(status.reported_state(), state);
        }

        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn sustained_confidence_tracker_and_int8_reference_classifiers() {
        let mut tracker = SustainedConfidenceTracker::new(0.88, 2);

        // Below threshold does not advance streak.
        assert_eq!(tracker.record(&adult(0.87)), None);
        assert_eq!(tracker.current_streak(), 0);

        // Single high-confidence frame is not yet sustained (needs 2).
        assert_eq!(tracker.record(&adult(0.91)), None);
        assert_eq!(tracker.current_streak(), 1);

        // Safe frame resets streak cleanly.
        assert_eq!(
            tracker.record(&ClassificationScore {
                category: None,
                confidence: 0.12
            }),
            None
        );
        assert_eq!(tracker.current_streak(), 0);

        // Two consecutive >= 0.88 frames emit sustained alert!
        assert_eq!(tracker.record(&adult(0.88)), None);
        assert_eq!(tracker.record(&adult(0.95)), Some(2));

        // End-to-end deterministic INT8 vision pipeline test.
        let vision = QuantizedInt8VisionClassifier::reference_default();
        let mut pipeline = LocalAiPipeline::new(&enabled_config(), vision);
        let browser_ctx = AppSurfaceContext {
            app_id: "org.mozilla.firefox".to_owned(),
            app_category: Some("browsers".to_owned()),
            is_secure_surface: false,
            domain_if_known: Some("flagged.example.test".to_owned()),
        };
        let resources = healthy_browser_resources();

        // Warm red-dominant frame scores > 0.88 on reference INT8 scorer.
        let hot_pixels = || {
            let mut buf = Vec::with_capacity(16 * 3);
            for _ in 0..16 {
                buf.extend_from_slice(&[250, 20, 10]);
            }
            VolatileFrame::new(4, 4, 3, buf).expect("hot frame")
        };

        // Cool blue-dominant frame scores < 0.20 (safe).
        let cool_pixels = || {
            let mut buf = Vec::with_capacity(16 * 3);
            for _ in 0..16 {
                buf.extend_from_slice(&[20, 180, 245]);
            }
            VolatileFrame::new(4, 4, 3, buf).expect("cool frame")
        };

        assert!(matches!(
            pipeline.evaluate_frame(&browser_ctx, &resources, 1_000, cool_pixels()),
            PipelineDecision::BelowThreshold(score) if score.category.is_none()
        ));
        // Frame #1 flagged -> below sustained count (1 < 2)
        assert!(matches!(
            pipeline.evaluate_frame(&browser_ctx, &resources, 1_005, hot_pixels()),
            PipelineDecision::BelowThreshold(score) if score.category.is_some() && score.confidence >= 0.88
        ));
        // Frame #2 consecutive flagged -> emits a finding
        match pipeline.evaluate_frame(&browser_ctx, &resources, 1_010, hot_pixels()) {
            PipelineDecision::Alert(finding) => {
                assert_eq!(finding.found_at, 1_010);
                assert_eq!(
                    finding.domain.as_ref().map(RegistrableDomain::as_str),
                    Some("example.test")
                );
                assert_eq!(finding.category, ContentCategory::Adult);
                assert!(finding.confidence_percent.percent() >= 88);
                assert_eq!(finding.surface, ContentSurface::Image);
                assert_eq!(finding.action, ContentAction::None);
            }
            other => panic!("expected a finding on 2nd consecutive frame, got {other:?}"),
        }

        // Deterministic INT8 text classifier check.
        let text_clf = QuantizedInt8TextClassifier::reference_default();
        let bad_text = text_clf.classify_text("explicit nsfw porn");
        assert_eq!(bad_text.category, Some(ContentCategory::Adult));
        assert!(bad_text.confidence > 0.90);
        let good_text = text_clf.classify_text("rust docs reference guide");
        assert_eq!(good_text.category, None);
        assert!(good_text.confidence < 0.20);
    }
}
