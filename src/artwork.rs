//! Sponsor artwork magic-byte validation, content-addressed key derivation, and direct R2 upload.
//!
//! Mirrors `packages/trpc/src/sponsor-artwork.ts` in `kitze.io`:
//! - Still WebP (`RIFF....WEBP`) up to 1 MiB (`1_048_576` bytes)
//! - Animated or still GIF (`GIF87a` / `GIF89a`, `>= 14` bytes, non-zero logical screen width and
//!   height, trailing `0x3b` trailer) up to 10 MiB (`10 * 1024 * 1024` bytes)
//! - Content-addressed object key `sponsors/<sha256(owner)[..24]>/<sha256(bytes)>.<ext>`

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::R2Config;
use crate::service::{PutObjectResult, R2UploadError, put_r2_object_bytes};

/// Maximum total sponsor artwork payload size (10 MiB, applies to GIF uploads).
pub const MAX_ARTWORK_SIZE: usize = 10 * 1024 * 1024;
/// Maximum still sponsor artwork payload size (1 MiB, applies to WebP uploads).
pub const MAX_STILL_ARTWORK_SIZE: usize = 1_048_576;
/// Immutable `Cache-Control` header applied to content-addressed sponsor artwork objects.
pub const ARTWORK_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// Supported sponsor artwork formats validated via magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtworkFormat {
    Webp,
    Gif,
}

impl ArtworkFormat {
    /// Lowercase file extension (`"webp"` or `"gif"`).
    pub fn extension(self) -> &'static str {
        match self {
            Self::Webp => "webp",
            Self::Gif => "gif",
        }
    }

    /// MIME `Content-Type` header (`"image/webp"` or `"image/gif"`).
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
        }
    }

    /// Format-specific maximum payload size in bytes.
    pub fn max_size_bytes(self) -> usize {
        match self {
            Self::Webp => MAX_STILL_ARTWORK_SIZE,
            Self::Gif => MAX_ARTWORK_SIZE,
        }
    }
}

/// Validates sponsor artwork bytes via magic-byte headers and size limits.
///
/// - **GIF**: `14..=MAX_ARTWORK_SIZE` bytes, starts with `GIF87a` or `GIF89a`, non-zero logical
///   screen width (`bytes[6] | bytes[7] != 0`) and height (`bytes[8] | bytes[9] != 0`), and ends
///   with the GIF trailer byte `0x3b`.
/// - **WebP**: `12..=MAX_STILL_ARTWORK_SIZE` bytes, starts with `RIFF` at bytes `0..4` and `WEBP`
///   at bytes `8..12`.
pub fn detect_artwork_format(bytes: &[u8]) -> Option<ArtworkFormat> {
    if bytes.len() < 12 || bytes.len() > MAX_ARTWORK_SIZE {
        return None;
    }
    if bytes.len() >= 14
        && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a")
        && (bytes[6] != 0 || bytes[7] != 0)
        && (bytes[8] != 0 || bytes[9] != 0)
        && bytes.last() == Some(&0x3b)
    {
        return Some(ArtworkFormat::Gif);
    }
    if bytes.len() <= MAX_STILL_ARTWORK_SIZE && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
    {
        if is_animated_webp(bytes) {
            return None;
        }
        return Some(ArtworkFormat::Webp);
    }
    None
}

/// Detects animated WebP containers per RFC 9649: either a `VP8X` chunk with the animation flag
/// (bit 1, `0x02`) set, or an `ANIM`/`ANMF` chunk in the RIFF chunk stream.
fn is_animated_webp(bytes: &[u8]) -> bool {
    if bytes.len() < 20 {
        return false;
    }
    let mut offset = 12usize;
    while offset.saturating_add(8) <= bytes.len() {
        let fourcc = &bytes[offset..offset + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let payload_start = offset + 8;

        if fourcc == b"VP8X" {
            if let Some(&flags) = bytes.get(payload_start)
                && (flags & 0x02) != 0
            {
                return true;
            }
        } else if fourcc == b"ANIM" || fourcc == b"ANMF" {
            return true;
        } else if !fourcc.iter().all(|b| b.is_ascii_alphanumeric() || *b == b' ') {
            // Synthetic/non-chunked test payload; stop scanning.
            break;
        }

        let padded_size = chunk_size.saturating_add(chunk_size & 1);
        let Some(next) = payload_start.checked_add(padded_size) else {
            break;
        };
        if next <= offset || next > bytes.len() {
            break;
        }
        offset = next;
    }
    false
}

/// Derives the content-addressed R2 object key `sponsors/<owner24_hex>/<sha256>.<ext>`.
///
/// `owner24_hex` is the first 24 lowercase hex characters of `SHA-256(owner)` (for example
/// `owner = "kitze.io:<sponsor_id>"`), and `sha256` is the full 64 lowercase hex characters of
/// `SHA-256(bytes)`.
pub fn sponsor_artwork_key(owner: &str, bytes: &[u8], format: ArtworkFormat) -> String {
    let owner_hash = hex::encode(Sha256::digest(owner.as_bytes()));
    let body_hash = hex::encode(Sha256::digest(bytes));
    format!(
        "sponsors/{}/{}.{}",
        &owner_hash[..24],
        body_hash,
        format.extension()
    )
}

/// Returns `true` when `key` matches `^sponsors/[a-f0-9]{24}/[a-f0-9]{64}\.(webp|gif)$`.
pub fn is_sponsor_artwork_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("sponsors/") else {
        return false;
    };
    let Some((owner_hex, filename)) = rest.split_once('/') else {
        return false;
    };
    if owner_hex.len() != 24 || !owner_hex.bytes().all(is_lower_hex) {
        return false;
    }
    let Some((file_hex, ext)) = filename.split_once('.') else {
        return false;
    };
    if !matches!(ext, "webp" | "gif") {
        return false;
    }
    file_hex.len() == 64 && file_hex.bytes().all(is_lower_hex)
}

/// Returns `true` when `value` is a sponsor artwork URL under `public_base_url` whose path matches
/// [`is_sponsor_artwork_key`].
pub fn is_own_artwork_url(value: &str, public_base_url: Option<&str>) -> bool {
    let Some(base_raw) = public_base_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(base_url) = Url::parse(base_raw) else {
        return false;
    };
    if base_url.query().is_some()
        || base_url.fragment().is_some()
        || !base_url.username().is_empty()
        || base_url.password().is_some()
    {
        return false;
    }
    let Ok(candidate_url) = Url::parse(value.trim()) else {
        return false;
    };
    if candidate_url.query().is_some()
        || candidate_url.fragment().is_some()
        || !candidate_url.username().is_empty()
        || candidate_url.password().is_some()
    {
        return false;
    }
    let prefix = format!("{}/", base_url.as_str().trim_end_matches('/'));
    let Some(key) = candidate_url.as_str().strip_prefix(&prefix) else {
        return false;
    };
    is_sponsor_artwork_key(key)
}

/// Validates sponsor artwork magic bytes and size limits, computes its content-addressed key via
/// [`sponsor_artwork_key`], and uploads it directly to R2 via [`put_r2_object_bytes`] with
/// [`ARTWORK_CACHE_CONTROL`].
pub async fn upload_sponsor_artwork_bytes(
    config: &R2Config,
    owner: &str,
    bytes: &[u8],
) -> Result<PutObjectResult, R2UploadError> {
    if bytes.len() > MAX_ARTWORK_SIZE {
        return Err(R2UploadError::FileTooLarge {
            size_bytes: bytes.len() as u64,
            max_bytes: MAX_ARTWORK_SIZE as u64,
        });
    }
    let format = detect_artwork_format(bytes).ok_or_else(|| {
        R2UploadError::InvalidInput("Choose a valid WebP under 1 MB or GIF under 10 MB.".into())
    })?;
    let key = sponsor_artwork_key(owner, bytes, format);
    put_r2_object_bytes(
        config,
        &key,
        bytes,
        format.content_type(),
        Some(ARTWORK_CACHE_CONTROL),
    )
    .await
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_webp() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&[1, 2, 3, 4]);
        out
    }

    fn sample_gif(header: &[u8; 6], width: u16, height: u16, trailer: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(header);
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]); // packed, bg, aspect
        out.push(trailer);
        out
    }

    #[test]
    fn detects_webp_and_gif_magic_bytes_and_enforces_size_limits() {
        let webp = sample_webp();
        assert_eq!(detect_artwork_format(&webp), Some(ArtworkFormat::Webp));
        assert_eq!(ArtworkFormat::Webp.extension(), "webp");
        assert_eq!(ArtworkFormat::Webp.content_type(), "image/webp");

        // WebP with non-UTF8 size bytes in 4..8 still validates cleanly.
        let mut binary_size_webp = b"RIFF\xff\xfe\xfd\xfcWEBP".to_vec();
        assert_eq!(
            detect_artwork_format(&binary_size_webp),
            Some(ArtworkFormat::Webp)
        );
        // Exact 1 MiB WebP succeeds; 1 MiB + 1 byte is rejected.
        binary_size_webp.resize(MAX_STILL_ARTWORK_SIZE, 0);
        assert_eq!(
            detect_artwork_format(&binary_size_webp),
            Some(ArtworkFormat::Webp)
        );
        binary_size_webp.push(0);
        assert_eq!(detect_artwork_format(&binary_size_webp), None);

        // GIF87a and GIF89a valid minimal 14-byte payloads.
        assert_eq!(
            detect_artwork_format(&sample_gif(b"GIF87a", 1, 1, 0x3b)),
            Some(ArtworkFormat::Gif)
        );
        assert_eq!(
            detect_artwork_format(&sample_gif(b"GIF89a", 320, 240, 0x3b)),
            Some(ArtworkFormat::Gif)
        );
        assert_eq!(ArtworkFormat::Gif.extension(), "gif");
        assert_eq!(ArtworkFormat::Gif.content_type(), "image/gif");

        // High-byte-only non-zero width/height (e.g. 256 = 0x00, 0x01) is accepted.
        assert_eq!(
            detect_artwork_format(&sample_gif(b"GIF89a", 256, 256, 0x3b)),
            Some(ArtworkFormat::Gif)
        );

        // Zero width, zero height, missing 0x3b trailer, or <14 bytes rejected.
        assert_eq!(
            detect_artwork_format(&sample_gif(b"GIF89a", 0, 10, 0x3b)),
            None
        );
        assert_eq!(
            detect_artwork_format(&sample_gif(b"GIF89a", 10, 0, 0x3b)),
            None
        );
        assert_eq!(
            detect_artwork_format(&sample_gif(b"GIF89a", 10, 10, 0x00)),
            None
        );
        let short_gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x3b";
        assert_eq!(short_gif.len(), 13);
        assert_eq!(detect_artwork_format(short_gif), None);

        // Exact 10 MiB GIF succeeds; 10 MiB + 1 byte is rejected.
        let mut max_gif = vec![0u8; MAX_ARTWORK_SIZE];
        max_gif[..6].copy_from_slice(b"GIF89a");
        max_gif[6] = 1;
        max_gif[8] = 1;
        max_gif[MAX_ARTWORK_SIZE - 1] = 0x3b;
        assert_eq!(detect_artwork_format(&max_gif), Some(ArtworkFormat::Gif));

        let mut oversize_gif = vec![0u8; MAX_ARTWORK_SIZE + 1];
        oversize_gif[..6].copy_from_slice(b"GIF89a");
        oversize_gif[6] = 1;
        oversize_gif[8] = 1;
        oversize_gif[MAX_ARTWORK_SIZE] = 0x3b;
        assert_eq!(detect_artwork_format(&oversize_gif), None);

        // Non-artwork payloads (SVG, PNG, JPEG, empty, short) rejected.
        assert_eq!(detect_artwork_format(b""), None);
        assert_eq!(detect_artwork_format(b"RIFF\0\0\0\0WEB"), None);
        assert_eq!(detect_artwork_format(b"<svg onload=x>abc"), None);
        assert_eq!(
            detect_artwork_format(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"),
            None
        );
    }

    #[test]
    fn generates_exact_content_addressed_sponsor_artwork_key() {
        let webp = sample_webp();
        let key = sponsor_artwork_key("kitze.io:sp_1", &webp, ArtworkFormat::Webp);
        // Known-answer vector cross-checked against packages/trpc/src/sponsor-artwork.ts.
        assert_eq!(
            key,
            "sponsors/a64d7eaa25b43ee5a36ef8f5/4eed87ecd90a4098e233e620e164b1d3b7f787d4dedda665141721ed84cd4443.webp"
        );
        assert!(is_sponsor_artwork_key(&key));

        let gif_key = sponsor_artwork_key(
            "kitze.io:sp_1",
            &sample_gif(b"GIF89a", 1, 1, 0x3b),
            ArtworkFormat::Gif,
        );
        assert!(gif_key.ends_with(".gif"));
        assert!(is_sponsor_artwork_key(&gif_key));

        assert!(!is_sponsor_artwork_key("sponsors/short/abc.webp"));
        assert!(!is_sponsor_artwork_key(&format!(
            "sponsors/{}/{}.png",
            "a".repeat(24),
            "b".repeat(64)
        )));

        let full_url = format!("https://media.example.com/{key}");
        assert!(is_own_artwork_url(
            &full_url,
            Some("https://media.example.com/")
        ));
        // Normalized base URLs (uppercase host, explicit default port, path prefix) match generated URLs.
        assert!(is_own_artwork_url(
            &full_url,
            Some("https://MEDIA.example.com:443/")
        ));
        let prefixed_url = format!("https://media.example.com/cdn/{key}");
        assert!(is_own_artwork_url(
            &prefixed_url,
            Some("https://MEDIA.example.com:443/cdn/")
        ));
        assert!(!is_own_artwork_url(
            "https://media.example.com/x.webp",
            Some("https://media.example.com")
        ));
        assert!(!is_own_artwork_url(
            &full_url,
            Some("https://other.example.com")
        ));
        assert!(!is_own_artwork_url(&full_url, None));
    }

    #[test]
    fn rejects_animated_webp_while_accepting_static_vp8x_webp() {
        // Static VP8X WebP (flags = 0x10 alpha only, animation bit 0x02 unset) is accepted.
        let mut static_vp8x = Vec::new();
        static_vp8x.extend_from_slice(b"RIFF");
        static_vp8x.extend_from_slice(&26u32.to_le_bytes());
        static_vp8x.extend_from_slice(b"WEBP");
        static_vp8x.extend_from_slice(b"VP8X");
        static_vp8x.extend_from_slice(&10u32.to_le_bytes());
        static_vp8x.extend_from_slice(&[0x10, 0, 0, 0, 1, 0, 0, 1, 0, 0]);
        assert_eq!(
            detect_artwork_format(&static_vp8x),
            Some(ArtworkFormat::Webp)
        );

        // Animated VP8X WebP (flags = 0x02 animation bit set) is rejected.
        let mut animated_vp8x = static_vp8x.clone();
        animated_vp8x[20] = 0x02;
        assert_eq!(detect_artwork_format(&animated_vp8x), None);

        // WebP containing an ANIM chunk even without VP8X flag is rejected.
        let mut anim_chunk = static_vp8x;
        anim_chunk.extend_from_slice(b"ANIM");
        anim_chunk.extend_from_slice(&6u32.to_le_bytes());
        anim_chunk.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        assert_eq!(detect_artwork_format(&anim_chunk), None);
    }
}
