//! Strictly metadata-only alert schema, sustained-confidence tracker, and guarded
//! on-device local AI evaluation pipeline (Design 0001 Section 3.3).

use serde::{Deserialize, Serialize};
use vigil_core::{LocalAiConfig, TamperEventKind, TelemetryEvent, TelemetrySeverity};

use crate::classifier::{ClassificationScore, VisionClassifier};
use crate::frame::VolatileFrame;
use crate::guard::{
    AiResourceStatus, AppSurfaceContext, DeviceResourceState, ExclusionReason, ResourceBudgetGuard,
    SensitiveAppGuard,
};

/// Strictly metadata-only accountability alert emitted by `vigil-ai`.
///
/// Permanent privacy guarantee: contains **zero raw screenshots** and **zero
/// blurred or redacted image thumbnails**.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalAiAlert {
    /// Unix timestamp (seconds) when sustained classification triggered.
    pub timestamp: u64,
    /// Foreground application identifier.
    pub app_id: String,
    /// Associated domain name, if known from browser/network context.
    pub domain_if_known: Option<String>,
    /// Classification label produced by the local model.
    pub classification_label: String,
    /// Confidence score (`0.0..=1.0`) of the triggering sample.
    pub confidence_score: f64,
    /// Number of consecutive frames meeting or exceeding `confidence_threshold`.
    pub sustained_frames: u32,
    /// Local enforcement action taken (e.g., `"friction_shield"`, `"temp_domain_block"`, `"metadata_alert"`).
    pub action_taken: String,
}

impl LocalAiAlert {
    /// Convert this strictly metadata-only alert into a [`TelemetryEvent`] for heartbeat upload.
    #[must_use]
    pub fn to_telemetry_event(&self, event_id: impl Into<String>) -> TelemetryEvent {
        TelemetryEvent {
            event_id: event_id.into(),
            ts: self.timestamp,
            severity: TelemetrySeverity::Warn,
            kind: TamperEventKind::LocalAiFlagged,
            metadata: serde_json::json!({
                "timestamp": self.timestamp,
                "app_id": self.app_id,
                "domain_if_known": self.domain_if_known,
                "classification_label": self.classification_label,
                "confidence_score": self.confidence_score,
                "sustained_frames": self.sustained_frames,
                "action_taken": self.action_taken,
            }),
        }
    }
}

/// Requires `confidence >= confidence_threshold` (default `0.88`) across `consecutive_frames`
/// (default `2`) consecutive samples with matching flagged labels before emitting an alert.
#[derive(Debug, Clone)]
pub struct SustainedConfidenceTracker {
    confidence_threshold: f64,
    consecutive_frames: u32,
    active_label: Option<String>,
    current_streak: u32,
}

impl SustainedConfidenceTracker {
    /// Create a tracker with explicit `confidence_threshold` and `consecutive_frames` (`>= 1`).
    #[must_use]
    pub fn new(confidence_threshold: f64, consecutive_frames: u32) -> Self {
        Self {
            confidence_threshold: confidence_threshold.clamp(0.0, 1.0),
            consecutive_frames: consecutive_frames.max(1),
            active_label: None,
            current_streak: 0,
        }
    }

    /// Build from [`LocalAiConfig`].
    #[must_use]
    pub fn from_config(config: &LocalAiConfig) -> Self {
        Self::new(config.confidence_threshold, config.consecutive_frames)
    }

    /// Configured confidence threshold (`0.0..=1.0`).
    #[must_use]
    pub const fn confidence_threshold(&self) -> f64 {
        self.confidence_threshold
    }

    /// Configured required consecutive frames.
    #[must_use]
    pub const fn required_consecutive_frames(&self) -> u32 {
        self.consecutive_frames
    }

    /// Current consecutive streak count.
    #[must_use]
    pub const fn current_streak(&self) -> u32 {
        self.current_streak
    }

    /// Reset the consecutive streak (called on app switch, pause, or sensitive-app skip).
    pub fn reset(&mut self) {
        self.active_label = None;
        self.current_streak = 0;
    }

    /// Record a new [`ClassificationScore`]. Returns `Some(sustained_frames)` once the
    /// consecutive threshold is met, or `None` otherwise.
    pub fn record(&mut self, score: &ClassificationScore) -> Option<u32> {
        if !score.flagged || score.confidence < self.confidence_threshold {
            self.reset();
            return None;
        }

        if self.active_label.as_deref() == Some(score.label.as_str()) {
            self.current_streak = self.current_streak.saturating_add(1);
        } else {
            self.active_label = Some(score.label.clone());
            self.current_streak = 1;
        }

        if self.current_streak >= self.consecutive_frames {
            Some(self.current_streak)
        } else {
            None
        }
    }
}

/// Outcome of a single guarded local AI evaluation tick.
#[derive(Debug, Clone, PartialEq)]
pub enum PipelineDecision {
    /// Capture & inference were completely skipped because the foreground surface is sensitive.
    SkippedSensitiveApp(ExclusionReason),
    /// Capture & inference were paused due to policy disabled, battery, thermal, sleep, or category.
    Paused(AiResourceStatus),
    /// Frame was scored and zeroized in RAM; score did not meet sustained alert criteria.
    BelowThreshold(ClassificationScore),
    /// Sustained high-confidence classification triggered a strictly metadata-only [`LocalAiAlert`].
    Alert(LocalAiAlert),
}

/// Complete privacy-enforcing on-device local AI evaluation pipeline.
pub struct LocalAiPipeline<V: VisionClassifier> {
    sensitive_guard: SensitiveAppGuard,
    resource_guard: ResourceBudgetGuard,
    classifier: V,
    tracker: SustainedConfidenceTracker,
    action_taken: String,
}

impl<V: VisionClassifier> LocalAiPipeline<V> {
    /// Construct a guarded pipeline from a verified [`LocalAiConfig`] and [`VisionClassifier`].
    #[must_use]
    pub fn new(config: &LocalAiConfig, classifier: V) -> Self {
        Self {
            sensitive_guard: SensitiveAppGuard::from_config(config),
            resource_guard: ResourceBudgetGuard::from_config(config),
            classifier,
            tracker: SustainedConfidenceTracker::from_config(config),
            action_taken: "friction_shield".to_owned(),
        }
    }

    /// Override the default local action string recorded on emitted alerts.
    #[must_use]
    pub fn with_action_taken(mut self, action_taken: impl Into<String>) -> Self {
        self.action_taken = action_taken.into();
        self
    }

    /// Borrow the underlying [`VisionClassifier`].
    #[must_use]
    pub const fn classifier(&self) -> &V {
        &self.classifier
    }

    /// Guarded capture + inference tick: `capture_frame` and `classifier.classify` are NEVER
    /// invoked when the surface is excluded by [`SensitiveAppGuard`] or paused by
    /// [`ResourceBudgetGuard`]. Any captured [`VolatileFrame`] is dropped and zeroized
    /// immediately after scoring.
    pub fn evaluate_with_capture<F>(
        &mut self,
        ctx: &AppSurfaceContext,
        resources: &DeviceResourceState,
        timestamp: u64,
        capture_frame: F,
    ) -> PipelineDecision
    where
        F: FnOnce() -> VolatileFrame,
    {
        if let Some(reason) = self.sensitive_guard.check_exclusion(ctx) {
            self.tracker.reset();
            return PipelineDecision::SkippedSensitiveApp(reason);
        }

        let res_status = self.resource_guard.evaluate(resources);
        if !res_status.is_active() {
            self.tracker.reset();
            return PipelineDecision::Paused(res_status);
        }

        let frame = capture_frame();
        let score = self.classifier.classify(&frame);
        // Immediately drop VolatileFrame to trigger deterministic RAM zeroization.
        drop(frame);

        if let Some(sustained_frames) = self.tracker.record(&score) {
            PipelineDecision::Alert(LocalAiAlert {
                timestamp,
                app_id: ctx.app_id.clone(),
                domain_if_known: ctx.domain_if_known.clone(),
                classification_label: score.label,
                confidence_score: score.confidence,
                sustained_frames,
                action_taken: self.action_taken.clone(),
            })
        } else {
            PipelineDecision::BelowThreshold(score)
        }
    }

    /// Guarded inference on an already-captured [`VolatileFrame`], guaranteeing deterministic
    /// drop/zeroization on every branch (including skipped/paused branches).
    pub fn evaluate_frame(
        &mut self,
        ctx: &AppSurfaceContext,
        resources: &DeviceResourceState,
        timestamp: u64,
        frame: VolatileFrame,
    ) -> PipelineDecision {
        // Move `frame` into the closure so it is deterministically dropped & zeroized
        // whether `evaluate_with_capture` invokes the closure or skips inference.
        self.evaluate_with_capture(ctx, resources, timestamp, move || frame)
    }
}
