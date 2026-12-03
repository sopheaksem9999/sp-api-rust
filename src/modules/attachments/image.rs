//! Image handling that needs no codec: header probing (decompression-bomb guard) and the
//! resizer contract.
//!
//! The crate does not bundle an image codec (the `image` crate is not available to this
//! build). Resizing therefore goes through [`ImageResizer`], which a host plugs in with
//! `SpApiRegistry::attachment_resizer`; without one, a request that needs a resize answers
//! `501`. What always runs, with or without a resizer, is [`probe_dimensions`]: the pixel
//! count is read from the file header and capped **before** anything decodes the image.

/// How a resize treats the aspect ratio (`fit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// Scale to fit inside the box, keeping the aspect ratio.
    Contain,
    /// Fill the box exactly, cropping the overflow (needs both dimensions).
    Crop,
}

impl Fit {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "contain" => Some(Self::Contain),
            "crop" => Some(Self::Crop),
            _ => None,
        }
    }
}

/// Output encoding of a read-time resize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Webp,
    Jpeg,
    Png,
    Gif,
}

impl ImageFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "webp" => Some(Self::Webp),
            "jpg" | "jpeg" => Some(Self::Jpeg),
            "png" => Some(Self::Png),
            "gif" => Some(Self::Gif),
            _ => None,
        }
    }

    pub const fn mime(self) -> &'static str {
        match self {
            Self::Webp => "image/webp",
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
        }
    }
}

/// What to produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResizeSpec {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub fit: Fit,
    /// `None` keeps the source format.
    pub format: Option<ImageFormat>,
}

/// A resized image.
#[derive(Debug, Clone)]
pub struct ResizedImage {
    pub bytes: Vec<u8>,
    pub mime: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResizeError {
    /// The image could not be decoded or encoded.
    #[error("The image could not be processed")]
    Invalid,
}

/// Decodes, resizes and encodes an image. Implementations decode only data whose header
/// passed [`probe_dimensions`] and the pixel cap, and must not panic on malformed input.
pub trait ImageResizer: Send + Sync {
    fn resize(&self, data: &[u8], spec: &ResizeSpec) -> Result<ResizedImage, ResizeError>;
}

/// Width and height from the header of a PNG, GIF, JPEG or WebP file, without decoding the
/// pixels. `None` when the format is not recognised or the header is truncated.
pub fn probe_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        // 8 signature + 4 length + "IHDR" + width + height.
        let w = u32::from_be_bytes(data.get(16..20)?.try_into().ok()?);
        let h = u32::from_be_bytes(data.get(20..24)?.try_into().ok()?);
        return Some((w, h));
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        let w = u16::from_le_bytes(data.get(6..8)?.try_into().ok()?);
        let h = u16::from_le_bytes(data.get(8..10)?.try_into().ok()?);
        return Some((u32::from(w), u32::from(h)));
    }
    if data.starts_with(b"BM") {
        let w = i32::from_le_bytes(data.get(18..22)?.try_into().ok()?);
        let h = i32::from_le_bytes(data.get(22..26)?.try_into().ok()?);
        return Some((w.unsigned_abs(), h.unsigned_abs()));
    }
    if data.len() >= 30 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return match &data[12..16] {
            b"VP8X" => {
                let w = 1 + u32::from_le_bytes([data[24], data[25], data[26], 0]);
                let h = 1 + u32::from_le_bytes([data[27], data[28], data[29], 0]);
                Some((w, h))
            }
            b"VP8 " => {
                let w = u32::from(u16::from_le_bytes([data[26], data[27]]) & 0x3fff);
                let h = u32::from(u16::from_le_bytes([data[28], data[29]]) & 0x3fff);
                Some((w, h))
            }
            b"VP8L" => {
                let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
                Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
            }
            _ => None,
        };
    }
    if data.starts_with(&[0xff, 0xd8]) {
        return jpeg_dimensions(data);
    }
    None
}

fn jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2;
    while i + 4 <= data.len() {
        if data[i] != 0xff {
            i += 1;
            continue;
        }
        let marker = data[i + 1];
        if marker == 0xff {
            i += 1;
            continue;
        }
        // Standalone markers carry no length.
        if marker == 0x01 || (0xd0..=0xd9).contains(&marker) {
            i += 2;
            continue;
        }
        let len = usize::from(u16::from_be_bytes([data[i + 2], data[i + 3]]));
        // SOF0..SOF15 except DHT (c4), JPG (c8) and DAC (cc).
        if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
            let h = u32::from(u16::from_be_bytes([*data.get(i + 5)?, *data.get(i + 6)?]));
            let w = u32::from(u16::from_be_bytes([*data.get(i + 7)?, *data.get(i + 8)?]));
            return Some((w, h));
        }
        i += 2 + len.max(2);
    }
    None
}

/// Whether an image of `width` x `height` is within `max_pixels`. Zero sizes are refused.
pub fn within_pixel_cap(width: u32, height: u32, max_pixels: u64) -> bool {
    width > 0 && height > 0 && u64::from(width) * u64::from(height) <= max_pixels
}

/// The number of frames of a GIF or animated WebP, read from the container structure (no
/// pixel data is decoded); `1` for every other input, for a still image and for data that
/// cannot be parsed. Walking is bounded by the data length.
pub fn count_frames(data: &[u8]) -> u64 {
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return gif_frames(data).max(1);
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return webp_frames(data).max(1);
    }
    1
}

fn skip_sub_blocks(data: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = usize::from(*data.get(i)?);
        i += 1;
        if len == 0 {
            return Some(i);
        }
        i = i.checked_add(len)?;
    }
}

fn gif_frames(data: &[u8]) -> u64 {
    let Some(&flags) = data.get(10) else {
        return 0;
    };
    // Header (6) + logical screen descriptor (7) + optional global color table.
    let mut i = 13;
    if flags & 0x80 != 0 {
        i += 3 * (1usize << ((flags & 0x07) + 1));
    }
    let mut frames = 0;
    while let Some(&block) = data.get(i) {
        match block {
            0x21 => match skip_sub_blocks(data, i + 2) {
                Some(next) => i = next,
                None => break,
            },
            0x2c => {
                frames += 1;
                let Some(&local) = data.get(i + 9) else {
                    break;
                };
                i += 10;
                if local & 0x80 != 0 {
                    i += 3 * (1usize << ((local & 0x07) + 1));
                }
                // LZW minimum code size, then the data sub-blocks.
                match skip_sub_blocks(data, i + 1) {
                    Some(next) => i = next,
                    None => break,
                }
            }
            _ => break,
        }
    }
    frames
}

fn webp_frames(data: &[u8]) -> u64 {
    let mut frames = 0;
    let mut i = 12;
    while i + 8 <= data.len() {
        let size = u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
        if &data[i..i + 4] == b"ANMF" {
            frames += 1;
        }
        // Chunks are padded to an even size.
        let advance = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
            & !1;
        i = match i.checked_add(8).and_then(|n| n.checked_add(advance)) {
            Some(next) => next,
            None => break,
        };
    }
    frames
}

/// Whether `frames` canvases of `width` x `height` stay within `max_pixels` in total.
pub fn within_animation_cap(width: u32, height: u32, frames: u64, max_pixels: u64) -> bool {
    u64::from(width)
        .checked_mul(u64::from(height))
        .and_then(|per_frame| per_frame.checked_mul(frames.max(1)))
        .is_some_and(|total| total <= max_pixels)
}
