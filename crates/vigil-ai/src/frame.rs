//! Ephemeral RAM-only frame containers with deterministic zeroization on drop.
//!
//! Structural privacy guarantees:
//! - [`VolatileFrame`] intentionally does **not** implement `serde::Serialize` or `Clone`.
//! - Zero disk, file, network, or thumbnail export APIs exist on [`VolatileFrame`].
//! - Pixel buffers are deterministically zeroized via [`zeroize::Zeroize`] on [`Drop`].

use std::fmt;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors produced when constructing a [`VolatileFrame`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Frame dimensions or channel count are zero.
    #[error("frame dimensions and channels must be non-zero")]
    InvalidDimensions,

    /// Raw pixel buffer length does not match `width * height * channels`.
    #[error("pixel buffer length {actual} does not match expected {expected}")]
    LengthMismatch {
        /// Expected byte length (`width * height * channels`).
        expected: usize,
        /// Actual supplied byte length.
        actual: usize,
    },
}

/// Ephemeral in-RAM image frame held solely for sub-150ms local inference.
///
/// This type intentionally omits `Serialize`, `Deserialize`, `Clone`, and any
/// disk/network export methods so raw image bytes cannot leave volatile RAM.
/// Its pixel buffer is deterministically wiped with [`zeroize`] when dropped.
pub struct VolatileFrame {
    width: u32,
    height: u32,
    channels: u8,
    pixels: Vec<u8>,
    #[cfg(test)]
    zeroized_on_drop: Option<Arc<AtomicBool>>,
}

impl VolatileFrame {
    /// Construct a [`VolatileFrame`] from raw pixel bytes (`RGB` or `RGBA`).
    ///
    /// # Errors
    ///
    /// Returns [`FrameError`] if dimensions are zero or `pixels.len() != width * height * channels`.
    pub fn new(width: u32, height: u32, channels: u8, pixels: Vec<u8>) -> Result<Self, FrameError> {
        Self {
            width,
            height,
            channels,
            pixels,
            #[cfg(test)]
            zeroized_on_drop: None,
        }
        .validated()
    }

    /// Check the dimensions. Pixels that are refused are dropped as a frame, so they are zeroized too.
    fn validated(self) -> Result<Self, FrameError> {
        if self.width == 0 || self.height == 0 || self.channels == 0 {
            return Err(FrameError::InvalidDimensions);
        }
        let expected = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|px| px.checked_mul(usize::from(self.channels)))
            .ok_or(FrameError::InvalidDimensions)?;
        if self.pixels.len() != expected {
            return Err(FrameError::LengthMismatch {
                expected,
                actual: self.pixels.len(),
            });
        }
        Ok(self)
    }

    /// Attach a test-only drop verification flag that records whether every byte
    /// of the backing pixel slice was literally `0u8` after zeroization in `Drop`.
    #[cfg(test)]
    #[must_use]
    pub fn with_drop_zeroize_probe(mut self, probe: Arc<AtomicBool>) -> Self {
        self.zeroized_on_drop = Some(probe);
        self
    }

    /// Frame width in pixels.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Frame height in pixels.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Bytes per pixel (`3` for RGB, `4` for RGBA).
    #[must_use]
    pub const fn channels(&self) -> u8 {
        self.channels
    }

    /// Borrow the volatile pixel bytes strictly for in-process local inference.
    #[must_use]
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }
}

impl fmt::Debug for VolatileFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolatileFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("channels", &self.channels)
            .field("byte_len", &self.pixels.len())
            .field("pixels", &"<REDACTED_VOLATILE_RAM>")
            .finish_non_exhaustive()
    }
}

impl Zeroize for VolatileFrame {
    fn zeroize(&mut self) {
        self.pixels.as_mut_slice().zeroize();
        self.pixels.zeroize();
        self.width = 0;
        self.height = 0;
        self.channels = 0;
    }
}

impl ZeroizeOnDrop for VolatileFrame {}

impl Drop for VolatileFrame {
    fn drop(&mut self) {
        // First wipe every byte in place while length is intact.
        self.pixels.as_mut_slice().zeroize();
        #[cfg(test)]
        if let Some(ref probe) = self.zeroized_on_drop {
            let all_zero = !self.pixels.is_empty() && self.pixels.iter().all(|&b| b == 0);
            probe.store(all_zero, Ordering::SeqCst);
        }
        // Then wipe capacity and reset metadata.
        self.zeroize();
    }
}

/// Borrowed ephemeral frame guard that deterministically zeroizes a caller-owned
/// scratch pixel buffer on [`Drop`] (zero `unsafe` code).
pub struct ScopedVolatileBuffer<'a> {
    buf: &'a mut [u8],
}

impl<'a> ScopedVolatileBuffer<'a> {
    /// Wrap a mutable pixel slice so it is guaranteed to be zeroized upon drop.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf }
    }

    /// Read-only view of the volatile buffer for in-process inference.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf
    }
}

impl fmt::Debug for ScopedVolatileBuffer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedVolatileBuffer")
            .field("byte_len", &self.buf.len())
            .field("bytes", &"<REDACTED_VOLATILE_RAM>")
            .finish()
    }
}

impl Zeroize for ScopedVolatileBuffer<'_> {
    fn zeroize(&mut self) {
        self.buf.zeroize();
    }
}

impl ZeroizeOnDrop for ScopedVolatileBuffer<'_> {}

impl Drop for ScopedVolatileBuffer<'_> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_pixels_are_zeroized() {
        for (width, height) in [(0, 4), (3, 3), (u32::MAX, u32::MAX)] {
            let probe = Arc::new(AtomicBool::new(false));
            let refused = VolatileFrame {
                width,
                height,
                channels: 3,
                pixels: vec![0xAB; 48],
                zeroized_on_drop: Some(Arc::clone(&probe)),
            };
            assert!(refused.validated().is_err());
            assert!(probe.load(Ordering::SeqCst), "{width}x{height}");
        }
    }
}
