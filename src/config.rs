use std::fmt;

use laravel::config::Section;
use url::{Host, Url};

pub const MIN_PRESIGN_PUT_TTL_SECS: u64 = 30;
pub const MAX_PRESIGN_PUT_TTL_SECS: u64 = 3600;
pub const MIN_PRESIGN_GET_TTL_SECS: u64 = 30;
pub const MAX_PRESIGN_GET_TTL_SECS: u64 = 86_400;
pub const MIN_PENDING_GRACE_SECS: u64 = 60;
pub const MAX_PENDING_GRACE_SECS: u64 = 86_400;
pub const MIN_PUT_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_PUT_TIMEOUT_SECS: u64 = 60;
pub const MAX_PUT_TIMEOUT_SECS: u64 = 3600;
pub const MAX_PURGE_SETTLEMENT_SECS: u64 = 86_400;
/// AWS S3 / Cloudflare R2 single-PUT maximum object size (5 GiB).
pub const MAX_SINGLE_PUT_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Configuration for `laravel-rust-r2-uploads`, loaded from environment variables.
///
/// `Debug` intentionally redacts `access_key_id`, `secret_access_key`, `session_token`,
/// and any embedded credentials or query strings in URL fields.
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct R2Config {
    /// Master switch for R2/S3 uploads (`false` by default so unconfigured apps fail closed).
    #[env("R2_UPLOADS_ENABLED", default = false)]
    pub enabled: bool,

    /// S3-compatible origin-only endpoint (for example `https://<account_id>.r2.cloudflarestorage.com`).
    /// Must NOT contain a path prefix (path-style URLs append `/<bucket>/<key>`).
    #[env("R2_UPLOADS_ENDPOINT", default = "")]
    pub endpoint: String,

    /// Primary bucket name (path-style URLs: `<endpoint>/<bucket>/<key>`).
    #[env("R2_UPLOADS_BUCKET", default = "")]
    pub bucket: String,

    /// Optional dedicated private bucket name.
    ///
    /// REQUIRED (and must differ from `bucket`) whenever `public_base_url` is configured and
    /// `UploadVisibility::Private` uploads are issued, so private objects can never be served
    /// unsigned through a public CDN domain.
    #[env("R2_UPLOADS_PRIVATE_BUCKET", default = "")]
    pub private_bucket: String,

    /// Signing region (`auto` for Cloudflare R2).
    #[env("R2_UPLOADS_REGION", default = "auto")]
    pub region: String,

    /// R2/S3 access key ID (redacted in `Debug`).
    #[env("R2_UPLOADS_ACCESS_KEY_ID", default = "")]
    pub access_key_id: String,

    /// R2/S3 secret access key (redacted in `Debug`).
    #[env("R2_UPLOADS_SECRET_ACCESS_KEY", default = "")]
    pub secret_access_key: String,

    /// Optional AWS STS / temporary credential session token (`X-Amz-Security-Token`, redacted in `Debug`).
    #[env("R2_UPLOADS_SESSION_TOKEN")]
    pub session_token: Option<String>,

    /// Optional public CDN base URL for `Public` uploads (for example `https://media.example.com`).
    #[env("R2_UPLOADS_PUBLIC_BASE_URL")]
    pub public_base_url: Option<String>,

    /// Presigned PUT URL lifetime in seconds (clamped to `30..=3600`).
    #[env("R2_UPLOADS_PRESIGN_PUT_TTL_SECS", default = 300)]
    pub presign_put_ttl_secs: u64,

    /// Presigned GET URL lifetime in seconds (clamped to `30..=86400`).
    #[env("R2_UPLOADS_PRESIGN_GET_TTL_SECS", default = 900)]
    pub presign_get_ttl_secs: u64,

    /// Grace period in seconds after a pending upload's `put_expires_at` before `prune_expired`
    /// marks it deleted, protecting legitimate late confirmations (clamped to `60..=86400`, default `3600`).
    #[env("R2_UPLOADS_PENDING_GRACE_SECS", default = 3600)]
    pub pending_grace_secs: u64,

    /// Maximum allowed file size in bytes (`1..=5 GiB`, default 10 MiB).
    #[env("R2_UPLOADS_MAX_FILE_BYTES", default = 10485760)]
    pub max_file_bytes: u64,

    /// Comma-separated MIME type allowlist.
    #[env(
        "R2_UPLOADS_ALLOWED_CONTENT_TYPES",
        default = "image/png,image/jpeg,image/webp,image/gif"
    )]
    pub allowed_content_types: String,

    /// Opt-in flag allowing script-capable MIME types (`image/svg+xml`, `text/html`,
    /// `application/xhtml+xml`, `text/javascript`, `application/javascript`) for `Public`
    /// uploads (`false` by default to prevent stored XSS on public CDN origins).
    #[env("R2_UPLOADS_ALLOW_ACTIVE_PUBLIC_TYPES", default = false)]
    pub allow_active_public_types: bool,

    /// Allows `http://127.0.0.1` / `http://localhost` / `http://[::1]` endpoints in local dev/tests.
    #[env("R2_UPLOADS_ALLOW_INSECURE_ENDPOINT", default = false)]
    pub allow_insecure_endpoint: bool,

    /// Base timeout in seconds for server-side direct PUT uploads (clamped `15..=3600`, default `60`).
    /// Large payloads automatically scale above this floor based on payload size.
    #[env("R2_UPLOADS_PUT_TIMEOUT_SECS", default = 60)]
    pub put_timeout_secs: u64,

    /// Optional settlement delay in seconds after `put_expires_at` before deleted uploads become
    /// eligible for remote purge, allowing already-accepted in-flight PUTs to settle (clamped `0..=86400`, default `0`).
    #[env("R2_UPLOADS_PURGE_SETTLEMENT_SECS", default = 0)]
    pub purge_settlement_secs: u64,
}

impl fmt::Debug for R2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("R2Config")
            .field("enabled", &self.enabled)
            .field("endpoint", &sanitize_url_for_debug(&self.endpoint))
            .field("bucket", &self.bucket)
            .field("private_bucket", &self.private_bucket)
            .field("region", &self.region)
            .field(
                "access_key_id",
                &if self.access_key_id.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "secret_access_key",
                &if self.secret_access_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "session_token",
                &if self
                    .session_token
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|v| !v.is_empty())
                {
                    Some("[REDACTED]")
                } else {
                    None
                },
            )
            .field(
                "public_base_url",
                &self.public_base_url.as_deref().map(sanitize_url_for_debug),
            )
            .field("presign_put_ttl_secs", &self.presign_put_ttl_secs)
            .field("presign_get_ttl_secs", &self.presign_get_ttl_secs)
            .field("pending_grace_secs", &self.pending_grace_secs)
            .field("max_file_bytes", &self.max_file_bytes)
            .field("allowed_content_types", &self.allowed_content_types)
            .field("allow_active_public_types", &self.allow_active_public_types)
            .field("allow_insecure_endpoint", &self.allow_insecure_endpoint)
            .field("put_timeout_secs", &self.put_timeout_secs)
            .field("purge_settlement_secs", &self.purge_settlement_secs)
            .finish()
    }
}

impl R2Config {
    /// Creates an [`R2Config`] with default settings for programmatic construction.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clamped presigned PUT TTL (`30..=3600` seconds).
    pub fn effective_put_ttl_secs(&self) -> u64 {
        self.presign_put_ttl_secs
            .clamp(MIN_PRESIGN_PUT_TTL_SECS, MAX_PRESIGN_PUT_TTL_SECS)
    }

    /// Clamped presigned GET TTL (`30..=86400` seconds).
    pub fn effective_get_ttl_secs(&self) -> u64 {
        self.presign_get_ttl_secs
            .clamp(MIN_PRESIGN_GET_TTL_SECS, MAX_PRESIGN_GET_TTL_SECS)
    }

    /// Clamped pending confirmation grace period (`60..=86400` seconds).
    pub fn effective_pending_grace_secs(&self) -> u64 {
        self.pending_grace_secs
            .clamp(MIN_PENDING_GRACE_SECS, MAX_PENDING_GRACE_SECS)
    }

    /// Clamped base timeout for server-side direct PUT uploads (`15..=3600` seconds), scaled up
    /// for large payloads so multi-gigabyte uploads do not fail on a fixed short timeout.
    pub fn effective_put_timeout_secs_for_size(&self, size_bytes: u64) -> u64 {
        let base = self
            .put_timeout_secs
            .clamp(MIN_PUT_TIMEOUT_SECS, MAX_PUT_TIMEOUT_SECS);
        // Reserve 15s connection overhead plus at least 1s per MiB (~8 Mbit/s floor).
        let size_based = MIN_PUT_TIMEOUT_SECS.saturating_add(size_bytes / (1024 * 1024));
        base.max(size_based).min(MAX_PUT_TIMEOUT_SECS)
    }

    /// Clamped purge settlement buffer in seconds (`0..=86400`).
    pub fn effective_purge_settlement_secs(&self) -> u64 {
        self.purge_settlement_secs.min(MAX_PURGE_SETTLEMENT_SECS)
    }

    /// Returns the trimmed optional AWS session token (`X-Amz-Security-Token`), if configured.
    pub fn normalized_session_token(&self) -> Option<&str> {
        self.session_token
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }

    /// Parses the configured comma-separated MIME allowlist into normalized media types
    /// (lowercasing type, subtype, and parameter names while preserving case-sensitive parameter values).
    pub fn allowed_mime_types(&self) -> Vec<String> {
        let mut out = Vec::new();
        for item in self
            .allowed_content_types
            .split(',')
            .filter_map(normalize_mime_type)
        {
            if !out.iter().any(|existing| existing == &item) {
                out.push(item);
            }
        }
        out
    }

    /// Validates the S3/R2 endpoint URL (`https://` in production; loopback `http://` only when
    /// `allow_insecure_endpoint` is `true`; origin-only with no path prefix).
    pub fn validated_endpoint(&self) -> Result<Url, String> {
        validate_base_url(
            &self.endpoint,
            self.allow_insecure_endpoint,
            "R2_UPLOADS_ENDPOINT",
            true,
        )
    }

    /// Validates the optional public CDN base URL.
    pub fn validated_public_base_url(&self) -> Result<Option<Url>, String> {
        let Some(raw) = self
            .public_base_url
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };
        validate_base_url(
            raw,
            self.allow_insecure_endpoint,
            "R2_UPLOADS_PUBLIC_BASE_URL",
            false,
        )
        .map(Some)
    }

    /// Validates the primary bucket name.
    pub fn validated_bucket(&self) -> Result<&str, String> {
        validate_bucket_name(&self.bucket, "R2_UPLOADS_BUCKET")
    }

    /// Validates the optional dedicated private bucket name.
    pub fn validated_private_bucket(&self) -> Result<Option<&str>, String> {
        let trimmed = self.private_bucket.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        validate_bucket_name(trimmed, "R2_UPLOADS_PRIVATE_BUCKET").map(Some)
    }

    /// Validates the signing region.
    pub fn validated_region(&self) -> Result<&str, String> {
        let region = self.region.trim();
        if region.is_empty() || region.len() > 64 {
            return Err("R2_UPLOADS_REGION must be 1..=64 bytes".into());
        }
        if !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(
                "R2_UPLOADS_REGION must contain only lowercase ASCII letters, digits, or '-'"
                    .into(),
            );
        }
        Ok(region)
    }

    /// Validates all required settings needed to sign requests.
    pub fn validate_ready(&self) -> Result<(), String> {
        let _ = self.validated_endpoint()?;
        let _ = self.validated_bucket()?;
        let _ = self.validated_private_bucket()?;
        let _ = self.validated_region()?;
        let _ = self.validated_public_base_url()?;

        let access_key = self.access_key_id.trim();
        if access_key.is_empty()
            || access_key
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(
                "R2_UPLOADS_ACCESS_KEY_ID must be non-empty without control characters or whitespace"
                    .into(),
            );
        }
        let secret_key = self.secret_access_key.trim();
        if secret_key.is_empty() || secret_key.bytes().any(|b| b.is_ascii_control()) {
            return Err(
                "R2_UPLOADS_SECRET_ACCESS_KEY must be non-empty without control characters".into(),
            );
        }
        if let Some(token) = self.normalized_session_token()
            && token.bytes().any(|b| b.is_ascii_control())
        {
            return Err("R2_UPLOADS_SESSION_TOKEN must not contain control characters".into());
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > MAX_SINGLE_PUT_BYTES {
            return Err(format!(
                "R2_UPLOADS_MAX_FILE_BYTES must be between 1 and {MAX_SINGLE_PUT_BYTES} bytes (5 GiB)"
            ));
        }
        if self.allowed_mime_types().is_empty() {
            return Err(
                "R2_UPLOADS_ALLOWED_CONTENT_TYPES must include at least one MIME type".into(),
            );
        }
        Ok(())
    }
}

/// Validates a bucket name (`3..=63` lowercase ASCII letters, digits, `-`, or `.`).
pub(crate) fn validate_bucket_name<'a>(raw: &'a str, name: &str) -> Result<&'a str, String> {
    let bucket = raw.trim();
    if bucket.len() < 3 || bucket.len() > 63 {
        return Err(format!("{name} must be 3..=63 bytes"));
    }
    if !bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        || bucket.starts_with('.')
        || bucket.ends_with('.')
        || bucket.starts_with('-')
        || bucket.ends_with('-')
        || bucket.contains("..")
    {
        return Err(format!(
            "{name} must contain only lowercase ASCII letters, digits, '-' or '.'"
        ));
    }
    Ok(bucket)
}

/// Normalizes a media type string by lowercasing `type/subtype` and parameter names while
/// preserving case-sensitive parameter values (such as multipart boundaries).
pub fn normalize_mime_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let mut parts = trimmed.split(';');
    let base = parts.next()?.trim().to_ascii_lowercase();
    if base.is_empty() {
        return None;
    }
    let mut normalized = base;
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        if let Some((name, value)) = param.split_once('=') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name.is_empty() || value.is_empty() {
                return None;
            }
            normalized.push_str("; ");
            normalized.push_str(&name);
            normalized.push('=');
            normalized.push_str(value);
        } else {
            return None;
        }
    }
    Some(normalized)
}

/// Returns `true` for script-capable / active browser content types that pose stored-XSS risk
/// when served from a public origin (HTML, JavaScript/ECMAScript, XML, XSL, and `*+xml` types
/// including SVG and XHTML).
pub fn is_active_content_type(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase();
    base == "text/html"
        || base == "text/xml"
        || base == "application/xml"
        || base == "text/xsl"
        || base.ends_with("+xml")
        || matches!(
            base.as_str(),
            "text/javascript"
                | "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "text/ecmascript"
        )
}

fn validate_base_url(
    raw: &str,
    allow_insecure: bool,
    name: &str,
    require_origin_only: bool,
) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!("{name} must not contain control characters"));
    }

    let parsed = Url::parse(trimmed).map_err(|err| format!("{name} is not a valid URL: {err}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{name} must not contain embedded credentials"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "{name} must not contain a query string or fragment"
        ));
    }
    if parsed.host().is_none() {
        return Err(format!("{name} must include a host"));
    }
    if require_origin_only && !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(format!(
            "{name} must be origin-only without a path prefix (omit '/<bucket>' from the S3 endpoint URL)"
        ));
    }

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_insecure && is_loopback_host(&parsed) => Ok(parsed),
        "http" => Err(format!(
            "{name} must use https:// (http:// is only permitted for localhost/127.0.0.1/[::1] when R2_UPLOADS_ALLOW_INSECURE_ENDPOINT=true)"
        )),
        other => Err(format!("{name} has unsupported scheme '{other}'")),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn sanitize_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match Url::parse(trimmed) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
            }
            if parsed.query().is_some() {
                parsed.set_query(Some("[REDACTED]"));
            }
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "[INVALID_URL]".into(),
    }
}
