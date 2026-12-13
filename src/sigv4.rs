use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::{R2Config, validate_bucket_name};
use crate::service::R2UploadError;

type HmacSha256 = Hmac<Sha256>;

pub const AWS_ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const AWS_SERVICE: &str = "s3";
pub const AWS_TERMINATOR: &str = "aws4_request";
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const MAX_SIGV4_EXPIRES_SECS: u64 = 604_800; // 7 days (AWS SigV4 hard limit)
pub const MAX_OBJECT_KEY_BYTES: usize = 1024;
const MAX_CONTENT_DISPOSITION_BYTES: usize = 255;

/// HTTP method supported for AWS SigV4 signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresignMethod {
    Put,
    Get,
    Head,
    Delete,
}

impl PresignMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
        }
    }
}

/// Output of query-string AWS Signature V4 presigning.
///
/// `Debug` intentionally redacts the signed query string and signature so credentials never appear
/// in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedPresignedUrl {
    pub url: String,
    pub required_headers: BTreeMap<String, String>,
    pub signed_headers: String,
    pub canonical_request: String,
    pub signature: String,
}

impl fmt::Debug for SignedPresignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPresignedUrl")
            .field("url", &redact_presigned_url(&self.url))
            .field("required_headers", &self.required_headers)
            .field("signed_headers", &self.signed_headers)
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

/// Output of empty-body header-based AWS Signature V4 signing (used for server-side `HEAD` and
/// `DELETE` object requests).
#[derive(Clone, PartialEq, Eq)]
pub struct SignedHeaderRequest {
    pub url: String,
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub security_token: Option<String>,
    pub authorization: String,
    pub canonical_request: String,
    pub signature: String,
}

impl fmt::Debug for SignedHeaderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedHeaderRequest")
            .field("url", &redact_presigned_url(&self.url))
            .field("host", &self.host)
            .field("amz_date", &self.amz_date)
            .field("content_sha256", &self.content_sha256)
            .field(
                "security_token",
                &self.security_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("authorization", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

/// Output of header-based AWS Signature V4 signing for a server-side `PUT` with a known body.
///
/// `Debug` intentionally redacts `authorization`, `signature`, and `security_token`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedPutRequest {
    pub url: String,
    pub host: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub content_type: String,
    pub cache_control: Option<String>,
    pub security_token: Option<String>,
    pub signed_headers: String,
    pub authorization: String,
    pub canonical_request: String,
    pub signature: String,
}

impl fmt::Debug for SignedPutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPutRequest")
            .field("url", &redact_presigned_url(&self.url))
            .field("host", &self.host)
            .field("amz_date", &self.amz_date)
            .field("content_sha256", &self.content_sha256)
            .field("content_type", &self.content_type)
            .field("cache_control", &self.cache_control)
            .field(
                "security_token",
                &self.security_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("signed_headers", &self.signed_headers)
            .field("authorization", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

/// Redacts the query string of a presigned URL so `X-Amz-Signature`, `X-Amz-Credential`, and
/// `X-Amz-Security-Token` cannot leak into debug logs.
pub fn redact_presigned_url(raw: &str) -> String {
    match raw.split_once('?') {
        Some((base, _)) => format!("{base}?[REDACTED]"),
        None => raw.to_owned(),
    }
}

/// Redacts both path (object key) and query string of a private presigned URL (`scheme://host/[REDACTED]`).
pub(crate) fn redact_private_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(parsed) => match parsed.host_str() {
            Some(host) => match parsed.port() {
                Some(port) => format!("{}://{host}:{port}/[REDACTED]", parsed.scheme()),
                None => format!("{}://{host}/[REDACTED]", parsed.scheme()),
            },
            None => "[REDACTED]".into(),
        },
        Err(_) => "[REDACTED]".into(),
    }
}

/// RFC 3986 percent-encoding required by AWS SigV4 (unreserved: `A-Za-z0-9-_.~`, uppercase hex).
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b'/' && !encode_slash {
            out.push('/');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Normalizes a header value per AWS SigV4: trims leading/trailing ASCII whitespace and collapses
/// internal runs of ASCII spaces/tabs into a single space.
pub fn canonicalize_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut in_space = false;
    for ch in trimmed.chars() {
        if matches!(ch, ' ' | '\t') {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

/// Strictly validates an R2/S3 object key against path traversal, leading/trailing slashes,
/// empty segments, backslashes, NUL bytes, and ASCII control characters.
pub fn validate_object_key(key: &str) -> Result<(), R2UploadError> {
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_BYTES {
        return Err(R2UploadError::InvalidInput(format!(
            "object key must be 1..={MAX_OBJECT_KEY_BYTES} bytes"
        )));
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(R2UploadError::InvalidInput(
            "object key must not start or end with '/'".into(),
        ));
    }
    if key.contains('\\') || key.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(R2UploadError::InvalidInput(
            "object key must not contain backslashes, NUL, or control characters".into(),
        ));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(R2UploadError::InvalidInput(
                "object key must not contain empty, '.', or '..' path segments".into(),
            ));
        }
    }
    Ok(())
}

/// Builds a path-style canonical URI (`/<encoded_bucket>/<encoded_key>`) per RFC 3986 for an
/// origin-only endpoint.
pub fn canonical_path_style_uri(endpoint: &Url, bucket: &str, key: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    // Origin-only endpoints validated by R2Config have path "" or "/"; preserve no double-encoding.
    for seg in endpoint.path().split('/').filter(|s| !s.is_empty()) {
        segments.push(uri_encode(seg, true));
    }
    segments.push(uri_encode(bucket, true));
    for seg in key.split('/') {
        segments.push(uri_encode(seg, true));
    }
    format!("/{}", segments.join("/"))
}

/// Computes the exact AWS SigV4 `Host` header value (`host` or `host:port` for non-default ports).
pub fn host_header_for_url(endpoint: &Url) -> Result<String, R2UploadError> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| R2UploadError::InvalidConfig("endpoint URL missing host".into()))?;
    let lowered = host.to_ascii_lowercase();
    Ok(match endpoint.port() {
        Some(port) => format!("{lowered}:{port}"),
        None => lowered,
    })
}

/// Deterministically generates an AWS Signature V4 presigned `PUT` URL bound to `content-length`,
/// `content-type`, and `host` against `bucket`.
pub fn sign_presigned_put_at(
    config: &R2Config,
    bucket: &str,
    key: &str,
    content_type: &str,
    content_length: u64,
    ttl_secs: u64,
    now_unix: i64,
) -> Result<SignedPresignedUrl, R2UploadError> {
    sign_presigned_query_at(
        config,
        bucket,
        PresignMethod::Put,
        key,
        Some(content_type),
        Some(content_length),
        None,
        ttl_secs,
        now_unix,
    )
}

/// Deterministically generates an AWS Signature V4 presigned `GET` URL against `bucket`, with an
/// optional signed `response-content-disposition` query override (e.g. `"attachment"`).
pub fn sign_presigned_get_at(
    config: &R2Config,
    bucket: &str,
    key: &str,
    response_content_disposition: Option<&str>,
    ttl_secs: u64,
    now_unix: i64,
) -> Result<SignedPresignedUrl, R2UploadError> {
    sign_presigned_query_at(
        config,
        bucket,
        PresignMethod::Get,
        key,
        None,
        None,
        response_content_disposition,
        ttl_secs,
        now_unix,
    )
}

/// Deterministically generates an AWS Signature Version 4 query-string presigned URL at `now_unix`
/// against `config.bucket`. Rejects [`PresignMethod::Delete`] (use [`sign_header_delete_at`]).
pub fn sign_presigned_url_at(
    config: &R2Config,
    method: PresignMethod,
    key: &str,
    content_type: Option<&str>,
    content_length: Option<u64>,
    ttl_secs: u64,
    now_unix: i64,
) -> Result<SignedPresignedUrl, R2UploadError> {
    let bucket = config
        .validated_bucket()
        .map_err(R2UploadError::InvalidConfig)?;
    sign_presigned_query_at(
        config,
        bucket,
        method,
        key,
        content_type,
        content_length,
        None,
        ttl_secs,
        now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_presigned_query_at(
    config: &R2Config,
    bucket: &str,
    method: PresignMethod,
    key: &str,
    content_type: Option<&str>,
    content_length: Option<u64>,
    response_content_disposition: Option<&str>,
    ttl_secs: u64,
    now_unix: i64,
) -> Result<SignedPresignedUrl, R2UploadError> {
    if method == PresignMethod::Delete {
        return Err(R2UploadError::InvalidInput(
            "presigned DELETE URLs are disallowed; use header-signed DELETE instead".into(),
        ));
    }

    config
        .validate_ready()
        .map_err(R2UploadError::InvalidConfig)?;
    let bucket = validate_bucket_name(bucket, "bucket").map_err(R2UploadError::InvalidInput)?;
    validate_object_key(key)?;

    if ttl_secs == 0 || ttl_secs > MAX_SIGV4_EXPIRES_SECS {
        return Err(R2UploadError::InvalidInput(format!(
            "presign TTL must be between 1 and {MAX_SIGV4_EXPIRES_SECS} seconds"
        )));
    }

    let endpoint = config
        .validated_endpoint()
        .map_err(R2UploadError::InvalidConfig)?;
    let region = config
        .validated_region()
        .map_err(R2UploadError::InvalidConfig)?;
    let access_key_id = config.access_key_id.trim();
    let secret_access_key = config.secret_access_key.trim();
    let session_token = config.normalized_session_token();

    let (amz_date, date_stamp) = format_amz_timestamps(now_unix)?;
    let host = host_header_for_url(&endpoint)?;
    let canonical_uri = canonical_path_style_uri(&endpoint, bucket, key);
    let credential_scope = format!("{date_stamp}/{region}/{AWS_SERVICE}/{AWS_TERMINATOR}");

    // Collect headers in sorted canonical order via BTreeMap.
    let mut headers_to_sign: BTreeMap<&'static str, String> = BTreeMap::new();
    let mut required_headers: BTreeMap<String, String> = BTreeMap::new();
    headers_to_sign.insert("host", host.clone());

    if method == PresignMethod::Put {
        let ct = content_type
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                R2UploadError::InvalidInput(
                    "PUT presigning requires a non-empty content_type".into(),
                )
            })?;
        if ct.bytes().any(|b| b.is_ascii_control()) {
            return Err(R2UploadError::InvalidInput(
                "content_type must not contain control characters".into(),
            ));
        }
        let len = content_length.filter(|&v| v > 0).ok_or_else(|| {
            R2UploadError::InvalidInput("PUT presigning requires a positive content_length".into())
        })?;

        let canonical_ct = canonicalize_header_value(ct);
        let len_str = len.to_string();
        headers_to_sign.insert("content-length", len_str.clone());
        headers_to_sign.insert("content-type", canonical_ct.clone());
        required_headers.insert("content-length".to_owned(), len_str);
        required_headers.insert("content-type".to_owned(), canonical_ct);
    }

    let (canonical_headers, signed_headers) = build_canonical_headers(&headers_to_sign);

    let credential = format!("{access_key_id}/{credential_scope}");
    let expires_str = ttl_secs.to_string();

    let mut query_params: Vec<(String, String)> = vec![
        (
            uri_encode("X-Amz-Algorithm", true),
            uri_encode(AWS_ALGORITHM, true),
        ),
        (
            uri_encode("X-Amz-Credential", true),
            uri_encode(&credential, true),
        ),
        (uri_encode("X-Amz-Date", true), uri_encode(&amz_date, true)),
        (
            uri_encode("X-Amz-Expires", true),
            uri_encode(&expires_str, true),
        ),
        (
            uri_encode("X-Amz-SignedHeaders", true),
            uri_encode(&signed_headers, true),
        ),
    ];

    if let Some(token) = session_token {
        query_params.push((
            uri_encode("X-Amz-Security-Token", true),
            uri_encode(token, true),
        ));
    }

    if let Some(raw_disp) = response_content_disposition {
        let disp = raw_disp.trim();
        if disp.is_empty()
            || disp.len() > MAX_CONTENT_DISPOSITION_BYTES
            || disp.bytes().any(|b| b.is_ascii_control())
        {
            return Err(R2UploadError::InvalidInput(format!(
                "response_content_disposition must be 1..={MAX_CONTENT_DISPOSITION_BYTES} printable bytes"
            )));
        }
        query_params.push((
            uri_encode("response-content-disposition", true),
            uri_encode(disp, true),
        ));
    }

    query_params.sort();

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        UNSIGNED_PAYLOAD,
    );

    let signature = compute_sigv4_signature(
        secret_access_key,
        &date_stamp,
        region,
        &amz_date,
        &credential_scope,
        &canonical_request,
    );

    let url = format!(
        "{}://{}{}?{}&X-Amz-Signature={}",
        endpoint.scheme(),
        host,
        canonical_uri,
        canonical_query,
        signature,
    );

    Ok(SignedPresignedUrl {
        url,
        required_headers,
        signed_headers,
        canonical_request,
        signature,
    })
}

/// Deterministically signs an empty-body `HEAD` request against `bucket` using the `Authorization`
/// header (used by [`crate::R2UploadService::verify_and_confirm_upload`]).
pub fn sign_header_head_at(
    config: &R2Config,
    bucket: &str,
    key: &str,
    now_unix: i64,
) -> Result<SignedHeaderRequest, R2UploadError> {
    sign_header_request_for_bucket_at(config, bucket, PresignMethod::Head, key, now_unix)
}

/// Deterministically signs an empty-body `DELETE` request against `bucket` using the
/// `Authorization` header (used by [`crate::R2UploadService::delete_remote_for`]).
pub fn sign_header_delete_at(
    config: &R2Config,
    bucket: &str,
    key: &str,
    now_unix: i64,
) -> Result<SignedHeaderRequest, R2UploadError> {
    sign_header_request_for_bucket_at(config, bucket, PresignMethod::Delete, key, now_unix)
}

/// Deterministically signs an empty-body S3/R2 HTTP request (`GET`, `HEAD`, or `DELETE`) against
/// `config.bucket` using the `Authorization` header. Rejects [`PresignMethod::Put`].
pub fn sign_header_request_at(
    config: &R2Config,
    method: PresignMethod,
    key: &str,
    now_unix: i64,
) -> Result<SignedHeaderRequest, R2UploadError> {
    let bucket = config
        .validated_bucket()
        .map_err(R2UploadError::InvalidConfig)?;
    sign_header_request_for_bucket_at(config, bucket, method, key, now_unix)
}

pub(crate) fn sign_header_request_for_bucket_at(
    config: &R2Config,
    bucket: &str,
    method: PresignMethod,
    key: &str,
    now_unix: i64,
) -> Result<SignedHeaderRequest, R2UploadError> {
    if method == PresignMethod::Put {
        return Err(R2UploadError::InvalidInput(
            "empty-body header signing does not support PUT; use sign_presigned_put_at".into(),
        ));
    }

    config
        .validate_ready()
        .map_err(R2UploadError::InvalidConfig)?;
    let bucket = validate_bucket_name(bucket, "bucket").map_err(R2UploadError::InvalidInput)?;
    validate_object_key(key)?;

    let endpoint = config
        .validated_endpoint()
        .map_err(R2UploadError::InvalidConfig)?;
    let region = config
        .validated_region()
        .map_err(R2UploadError::InvalidConfig)?;
    let access_key_id = config.access_key_id.trim();
    let secret_access_key = config.secret_access_key.trim();
    let session_token = config.normalized_session_token().map(str::to_owned);

    let (amz_date, date_stamp) = format_amz_timestamps(now_unix)?;
    let host = host_header_for_url(&endpoint)?;
    let canonical_uri = canonical_path_style_uri(&endpoint, bucket, key);
    let credential_scope = format!("{date_stamp}/{region}/{AWS_SERVICE}/{AWS_TERMINATOR}");

    let mut headers_to_sign: BTreeMap<&'static str, String> = BTreeMap::new();
    headers_to_sign.insert("host", host.clone());
    headers_to_sign.insert("x-amz-content-sha256", EMPTY_PAYLOAD_SHA256.to_owned());
    headers_to_sign.insert("x-amz-date", amz_date.clone());
    if let Some(ref token) = session_token {
        headers_to_sign.insert("x-amz-security-token", token.clone());
    }

    let (canonical_headers, signed_headers) = build_canonical_headers(&headers_to_sign);

    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_headers,
        signed_headers,
        EMPTY_PAYLOAD_SHA256,
    );

    let signature = compute_sigv4_signature(
        secret_access_key,
        &date_stamp,
        region,
        &amz_date,
        &credential_scope,
        &canonical_request,
    );

    let authorization = format!(
        "{AWS_ALGORITHM} Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let url = format!("{}://{}{}", endpoint.scheme(), host, canonical_uri);

    Ok(SignedHeaderRequest {
        url,
        host,
        amz_date,
        content_sha256: EMPTY_PAYLOAD_SHA256.to_owned(),
        security_token: session_token,
        authorization,
        canonical_request,
        signature,
    })
}

/// Deterministically signs a server-side S3/R2 `PUT` request against `bucket` with a concrete
/// byte payload using the `Authorization` header (SHA-256 payload digest + signed `content-type`,
/// optional `cache-control`, `host`, `x-amz-content-sha256`, `x-amz-date`, and optional
/// `x-amz-security-token`).
pub fn sign_header_put_at(
    config: &R2Config,
    bucket: &str,
    key: &str,
    body: &[u8],
    content_type: &str,
    cache_control: Option<&str>,
    now_unix: i64,
) -> Result<SignedPutRequest, R2UploadError> {
    let content_sha256 = hex::encode(Sha256::digest(body));
    sign_header_put_with_sha256_at(
        config,
        bucket,
        key,
        &content_sha256,
        content_type,
        cache_control,
        now_unix,
    )
}

/// Deterministically signs a server-side S3/R2 `PUT` request against `bucket` using a precomputed
/// 64-character lowercase hex SHA-256 payload digest (allowing large payloads to hash off the async
/// worker thread via `spawn_blocking`).
pub fn sign_header_put_with_sha256_at(
    config: &R2Config,
    bucket: &str,
    key: &str,
    content_sha256: &str,
    content_type: &str,
    cache_control: Option<&str>,
    now_unix: i64,
) -> Result<SignedPutRequest, R2UploadError> {
    if content_sha256.len() != 64
        || !content_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(R2UploadError::InvalidInput(
            "content_sha256 must be a 64-character lowercase hex digest".into(),
        ));
    }

    config
        .validate_ready()
        .map_err(R2UploadError::InvalidConfig)?;
    let bucket = validate_bucket_name(bucket, "bucket").map_err(R2UploadError::InvalidInput)?;
    validate_object_key(key)?;

    if content_type.bytes().any(|b| b.is_ascii_control()) {
        return Err(R2UploadError::InvalidInput(
            "content_type must be 1..=128 printable bytes".into(),
        ));
    }
    let ct = content_type.trim();
    if ct.is_empty() || ct.len() > 128 {
        return Err(R2UploadError::InvalidInput(
            "content_type must be 1..=128 printable bytes".into(),
        ));
    }
    let canonical_ct = canonicalize_header_value(ct);

    let canonical_cc = match cache_control {
        Some(raw) => {
            if raw.bytes().any(|b| b.is_ascii_control()) || raw.len() > 256 {
                return Err(R2UploadError::InvalidInput(
                    "cache_control must be <= 256 printable bytes".into(),
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(canonicalize_header_value(trimmed))
            }
        }
        None => None,
    };

    let endpoint = config
        .validated_endpoint()
        .map_err(R2UploadError::InvalidConfig)?;
    let region = config
        .validated_region()
        .map_err(R2UploadError::InvalidConfig)?;
    let access_key_id = config.access_key_id.trim();
    let secret_access_key = config.secret_access_key.trim();
    let session_token = config.normalized_session_token().map(str::to_owned);

    let (amz_date, date_stamp) = format_amz_timestamps(now_unix)?;
    let host = host_header_for_url(&endpoint)?;
    let canonical_uri = canonical_path_style_uri(&endpoint, bucket, key);
    let credential_scope = format!("{date_stamp}/{region}/{AWS_SERVICE}/{AWS_TERMINATOR}");
    let content_sha256 = content_sha256.to_owned();

    let mut headers_to_sign: BTreeMap<&'static str, String> = BTreeMap::new();
    headers_to_sign.insert("content-type", canonical_ct.clone());
    if let Some(ref cc) = canonical_cc {
        headers_to_sign.insert("cache-control", cc.clone());
    }
    headers_to_sign.insert("host", host.clone());
    headers_to_sign.insert("x-amz-content-sha256", content_sha256.clone());
    headers_to_sign.insert("x-amz-date", amz_date.clone());
    if let Some(ref token) = session_token {
        headers_to_sign.insert("x-amz-security-token", token.clone());
    }

    let (canonical_headers, signed_headers) = build_canonical_headers(&headers_to_sign);

    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{content_sha256}");

    let signature = compute_sigv4_signature(
        secret_access_key,
        &date_stamp,
        region,
        &amz_date,
        &credential_scope,
        &canonical_request,
    );

    let authorization = format!(
        "{AWS_ALGORITHM} Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let url = format!("{}://{}{}", endpoint.scheme(), host, canonical_uri);

    Ok(SignedPutRequest {
        url,
        host,
        amz_date,
        content_sha256,
        content_type: canonical_ct,
        cache_control: canonical_cc,
        security_token: session_token,
        signed_headers,
        authorization,
        canonical_request,
        signature,
    })
}

fn build_canonical_headers(headers: &BTreeMap<&'static str, String>) -> (String, String) {
    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&canonicalize_header_value(value));
        canonical_headers.push('\n');
        signed_header_names.push(*name);
    }
    (canonical_headers, signed_header_names.join(";"))
}

fn format_amz_timestamps(now_unix: i64) -> Result<(String, String), R2UploadError> {
    let ts = Timestamp::from_second(now_unix)
        .map_err(|err| R2UploadError::InvalidInput(format!("invalid unix timestamp: {err}")))?;
    let amz_date = ts.strftime("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = ts.strftime("%Y%m%d").to_string();
    Ok((amz_date, date_stamp))
}

fn compute_sigv4_signature(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    amz_date: &str,
    credential_scope: &str,
    canonical_request: &str,
) -> String {
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("{AWS_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let signing_key = derive_signing_key(secret_access_key, date_stamp, region);
    hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()))
}

fn derive_signing_key(secret_access_key: &str, date_stamp: &str, region: &str) -> [u8; 32] {
    let mut secret_prefixed = Vec::with_capacity(4 + secret_access_key.len());
    secret_prefixed.extend_from_slice(b"AWS4");
    secret_prefixed.extend_from_slice(secret_access_key.as_bytes());

    let k_date = hmac_sha256(&secret_prefixed, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, AWS_SERVICE.as_bytes());
    hmac_sha256(&k_service, AWS_TERMINATOR.as_bytes())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_aws_s3_sigv4_presigned_get_known_answer_vector() {
        // Verbatim AWS S3 SigV4 Query String Authentication official documentation example:
        // https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
        let canonical_request = concat!(
            "GET\n",
            "/test.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20130524T000000Z",
            "&X-Amz-Expires=86400",
            "&X-Amz-SignedHeaders=host\n",
            "host:examplebucket.s3.amazonaws.com\n\n",
            "host\n",
            "UNSIGNED-PAYLOAD"
        );

        let sig = compute_sigv4_signature(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524",
            "us-east-1",
            "20130524T000000Z",
            "20130524/us-east-1/s3/aws4_request",
            canonical_request,
        );
        assert_eq!(
            sig,
            "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    #[test]
    fn canonicalize_header_value_collapses_internal_whitespace_runs() {
        assert_eq!(
            canonicalize_header_value("  image/png;   charset=\t\tutf-8  "),
            "image/png; charset= utf-8"
        );
        assert_eq!(canonicalize_header_value("   a   b\t\tc  "), "a b c");
    }

    #[test]
    fn sigv4_header_put_matches_ts_sponsor_artwork_known_answer_vectors() {
        let mut cfg = R2Config::new();
        cfg.endpoint = "https://acct.r2.cloudflarestorage.com".into();
        cfg.bucket = "media".into();
        cfg.region = "auto".into();
        cfg.access_key_id = "AKIDEXAMPLE".into();
        cfg.secret_access_key = "test-only-secret".into();

        let webp = b"RIFF\x00\x00\x00\x00WEBP\x01\x02\x03\x04";
        let ts = 1_792_670_400; // 2026-10-22T12:00:00Z

        // Vector 1: without Cache-Control (matches sponsor-artwork.spec.ts test case).
        let signed = sign_header_put_at(&cfg, "media", "k", webp, "image/webp", None, ts).unwrap();
        assert_eq!(signed.url, "https://acct.r2.cloudflarestorage.com/media/k");
        assert_eq!(signed.amz_date, "20261022T120000Z");
        assert_eq!(
            signed.content_sha256,
            "4eed87ecd90a4098e233e620e164b1d3b7f787d4dedda665141721ed84cd4443"
        );
        assert_eq!(
            signed.signed_headers,
            "content-type;host;x-amz-content-sha256;x-amz-date"
        );
        assert_eq!(
            signed.signature,
            "3ccd0b0947dfb46ef352c42c930090e56597afa378edede4614dc1ea237304ca"
        );
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261022/auto/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=3ccd0b0947dfb46ef352c42c930090e56597afa378edede4614dc1ea237304ca"
        );

        // Vector 2: with immutable Cache-Control and content-addressed sponsor artwork key.
        let key = "sponsors/a64d7eaa25b43ee5a36ef8f5/4eed87ecd90a4098e233e620e164b1d3b7f787d4dedda665141721ed84cd4443.webp";
        let signed_cc = sign_header_put_at(
            &cfg,
            "media",
            key,
            webp,
            "image/webp",
            Some("public, max-age=31536000, immutable"),
            ts,
        )
        .unwrap();
        assert_eq!(
            signed_cc.signed_headers,
            "cache-control;content-type;host;x-amz-content-sha256;x-amz-date"
        );
        assert_eq!(
            signed_cc.signature,
            "aac1d6d97068cbfadbf2117d3f570bfdd450b85457b0fee258a12d687af2b80c"
        );

        // Debug output must redact authorization and signature.
        let dbg = format!("{signed_cc:?}");
        assert!(!dbg.contains(&signed_cc.signature));
        assert!(!dbg.contains("AKIDEXAMPLE"));

        // Invalid content_type or cache_control with control chars rejected.
        assert!(sign_header_put_at(&cfg, "media", "k", webp, "", None, ts).is_err());
        assert!(sign_header_put_at(&cfg, "media", "k", webp, "image/webp\r\n", None, ts).is_err());
        assert!(
            sign_header_put_at(
                &cfg,
                "media",
                "k",
                webp,
                "image/webp",
                Some("public\r\nx: y"),
                ts
            )
            .is_err()
        );
    }
}
