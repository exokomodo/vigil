//! Pluggable local vision/text classifier traits and deterministic pure-Rust
//! quantized INT8 reference scorers (`unsafe_code = "forbid"`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::frame::VolatileFrame;

/// Structured inference score emitted by a local [`VisionClassifier`] or [`TextClassifier`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassificationScore {
    /// Classification label (e.g., `"nsfw_explicit"`, `"explicit_text"`, `"safe"`).
    pub label: String,
    /// Calibrated probability score in `0.0..=1.0`.
    pub confidence: f64,
    /// `true` when the classification indicates flagged content (not `"safe"`).
    pub flagged: bool,
}

/// Pluggable on-device vision classifier operating solely on an ephemeral [`VolatileFrame`].
///
/// Production builds may implement this trait via quantized ONNX / Tract / `CoreML` / NNAPI
/// delegates; [`QuantizedInt8VisionClassifier`] provides a deterministic pure-Rust reference
/// implementation.
pub trait VisionClassifier: Send + Sync {
    /// Human-readable model identifier for audit telemetry.
    fn model_name(&self) -> &str;

    /// Score an ephemeral [`VolatileFrame`] in volatile RAM without retaining pixel bytes.
    fn classify(&self, frame: &VolatileFrame) -> ClassificationScore;
}

/// Pluggable on-device text/keyword classifier operating locally without network calls.
pub trait TextClassifier: Send + Sync {
    /// Human-readable model identifier.
    fn model_name(&self) -> &str;

    /// Score a short text snippet locally.
    fn classify_text(&self, text: &str) -> ClassificationScore;
}

/// Deterministic pure-Rust quantized INT8 linear + sigmoid vision reference classifier.
///
/// Extracts 4 quantized `i8` channel/contrast features from a [`VolatileFrame`]
/// (`[mean_r, mean_g, mean_b, r_minus_b_warmth]`), computes an exact `i32` INT8
/// dot product (`sum(w_i * x_i) + bias`), and applies a calibrated logistic sigmoid.
#[derive(Debug, Clone)]
pub struct QuantizedInt8VisionClassifier {
    model_name: String,
    flagged_label: String,
    weights: [i8; 4],
    bias: i32,
    dequant_scale: f64,
}

impl QuantizedInt8VisionClassifier {
    /// Create a custom quantized INT8 vision scorer.
    #[must_use]
    pub fn new(
        model_name: impl Into<String>,
        flagged_label: impl Into<String>,
        weights: [i8; 4],
        bias: i32,
        dequant_scale: f64,
    ) -> Self {
        Self {
            model_name: model_name.into(),
            flagged_label: flagged_label.into(),
            weights,
            bias,
            dequant_scale,
        }
    }

    /// Reference INT8 weights tuned for deterministic unit/integration testing.
    ///
    /// Scores warm high-red/low-blue frames near `> 0.90` and cool/neutral frames near `< 0.15`.
    #[must_use]
    pub fn reference_default() -> Self {
        Self::new(
            "vigil-int8-vision-ref-v1",
            "nsfw_explicit",
            [6, -3, -6, 8],
            -120,
            0.005,
        )
    }

    /// Quantize a [`VolatileFrame`] into 4 signed `i8` activations (`-128..=127`).
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn extract_int8_features(frame: &VolatileFrame) -> [i8; 4] {
        let pixels = frame.pixels();
        let stride = usize::from(frame.channels());
        if pixels.is_empty() || stride == 0 {
            return [0; 4];
        }

        let mut sum_r: u64 = 0;
        let mut sum_g: u64 = 0;
        let mut sum_b: u64 = 0;
        let mut count: u64 = 0;

        for px in pixels.chunks(stride) {
            let r = u64::from(px[0]);
            let g = u64::from(px.get(1).copied().unwrap_or(px[0]));
            let b = u64::from(px.get(2).copied().unwrap_or(px[0]));
            sum_r += r;
            sum_g += g;
            sum_b += b;
            count += 1;
        }

        if count == 0 {
            return [0; 4];
        }

        let mean_r = i32::try_from(sum_r / count).unwrap_or(0);
        let mean_g = i32::try_from(sum_g / count).unwrap_or(0);
        let mean_b = i32::try_from(sum_b / count).unwrap_or(0);
        let warmth = (mean_r - mean_b).clamp(-127, 127);

        [
            (mean_r - 128).clamp(-128, 127) as i8,
            (mean_g - 128).clamp(-128, 127) as i8,
            (mean_b - 128).clamp(-128, 127) as i8,
            warmth as i8,
        ]
    }
}

impl VisionClassifier for QuantizedInt8VisionClassifier {
    fn model_name(&self) -> &str {
        &self.model_name
    }

    fn classify(&self, frame: &VolatileFrame) -> ClassificationScore {
        let features = Self::extract_int8_features(frame);
        let mut acc: i32 = self.bias;
        for (w, x) in self.weights.iter().zip(features.iter()) {
            acc = acc.saturating_add(i32::from(*w) * i32::from(*x));
        }
        let logit = f64::from(acc) * self.dequant_scale;
        let confidence = sigmoid(logit);
        let flagged = confidence >= 0.5;
        ClassificationScore {
            label: if flagged {
                self.flagged_label.clone()
            } else {
                "safe".to_owned()
            },
            confidence,
            flagged,
        }
    }
}

/// Deterministic pure-Rust quantized INT8 bag-of-tokens text reference classifier.
#[derive(Debug, Clone)]
pub struct QuantizedInt8TextClassifier {
    model_name: String,
    flagged_label: String,
    token_weights: BTreeMap<String, i8>,
    bias: i32,
    dequant_scale: f64,
}

impl QuantizedInt8TextClassifier {
    /// Construct a quantized INT8 text classifier with normalized lowercase token weights.
    #[must_use]
    pub fn new(
        model_name: impl Into<String>,
        flagged_label: impl Into<String>,
        weights: impl IntoIterator<Item = (String, i8)>,
        bias: i32,
        dequant_scale: f64,
    ) -> Self {
        let token_weights = weights
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        Self {
            model_name: model_name.into(),
            flagged_label: flagged_label.into(),
            token_weights,
            bias,
            dequant_scale,
        }
    }

    /// Reference INT8 text classifier for deterministic testing.
    #[must_use]
    pub fn reference_default() -> Self {
        Self::new(
            "vigil-int8-text-ref-v1",
            "explicit_text",
            [
                ("nsfw".to_owned(), 45),
                ("explicit".to_owned(), 45),
                ("porn".to_owned(), 60),
                ("xxx".to_owned(), 55),
                ("docs".to_owned(), -20),
                ("rust".to_owned(), -20),
            ],
            -25,
            0.08,
        )
    }
}

impl TextClassifier for QuantizedInt8TextClassifier {
    fn model_name(&self) -> &str {
        &self.model_name
    }

    fn classify_text(&self, text: &str) -> ClassificationScore {
        let mut acc = self.bias;
        for raw_token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
            if raw_token.is_empty() {
                continue;
            }
            let norm = raw_token.to_ascii_lowercase();
            if let Some(&weight) = self.token_weights.get(&norm) {
                acc = acc.saturating_add(i32::from(weight));
            }
        }
        let confidence = sigmoid(f64::from(acc) * self.dequant_scale);
        let flagged = confidence >= 0.5;
        ClassificationScore {
            label: if flagged {
                self.flagged_label.clone()
            } else {
                "safe".to_owned()
            },
            confidence,
            flagged,
        }
    }
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}
