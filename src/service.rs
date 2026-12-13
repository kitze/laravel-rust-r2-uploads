use std::collections::BTreeMap;
use std::fmt;

use laravel::db::{self, Transaction};
use laravel::errors::Status;
use laravel::http::client;
use laravel::model::create;
use laravel::time::ToSpan;
use serde::{Deserialize, Serialize};

use crate::config::{
    MIN_PRESIGN_PUT_TTL_SECS, R2Config, is_active_content_type, normalize_mime_type,
};
use crate::models::{R2Upload, R2UploadView, UploadStatus, UploadVisibility};
use crate::sigv4::{
    redact_presigned_url, redact_private_url, sign_header_delete_at, sign_header_head_at,
    sign_header_put_with_sha256_at, sign_presigned_get_at, sign_presigned_put_at, uri_encode,
    validate_object_key,
};
use sha2::{Digest, Sha256};

const ASYNC_HASH_OFFLOAD_THRESHOLD_BYTES: usize = 256 * 1024;

const MAX_OWNER_ID_BYTES: usize = 128;
const MAX_PUBLIC_ID_BYTES: usize = 64;
const MAX_PURPOSE_LEN: usize = 40;
const MAX_CONTENT_TYPE_BYTES: usize = 128;
const MAX_ERROR_MIME_CHARS: usize = 64;
const MAX_ETAG_BYTES: usize = 128;
const MAX_BATCH_LIMIT: i64 = 500;
const DEFAULT_OWNER_LIST_LIMIT: i64 = 100;
const MAX_OWNER_LIST_LIMIT: i64 = 200;

/// Errors returned by [`R2UploadService`] and AWS SigV4 helpers.
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum R2UploadError {
    #[error("R2 uploads are disabled.")]
    #[status(503)]
    Disabled,

    #[error("R2 upload configuration is invalid: {0}")]
    #[status(500)]
    InvalidConfig(String),

    #[error(
        "Private uploads require a dedicated R2_UPLOADS_PRIVATE_BUCKET distinct from R2_UPLOADS_BUCKET when R2_UPLOADS_PUBLIC_BASE_URL is configured."
    )]
    #[status(500)]
    PrivateBucketRequired,

    #[error("Invalid upload request: {0}")]
    #[status(422)]
    InvalidInput(String),

    #[error("Content-Type '{0}' is not allowed for this upload.")]
    #[status(415)]
    DisallowedContentType(String),

    #[error("File size {size_bytes} bytes exceeds maximum allowed {max_bytes} bytes.")]
    #[status(413)]
    FileTooLarge { size_bytes: u64, max_bytes: u64 },

    #[error("Upload record not found.")]
    #[status(404)]
    NotFound,

    #[error("Upload is not in a valid state for this operation: {0}")]
    #[status(409)]
    InvalidState(String),

    #[error("Uploaded object was not found in remote storage.")]
    #[status(409)]
    ObjectNotFound,

    #[error(
        "Uploaded object size ({actual_bytes} bytes) does not match authorized size ({expected_bytes} bytes)."
    )]
    #[status(409)]
    ObjectSizeMismatch {
        expected_bytes: u64,
        actual_bytes: u64,
    },

    #[error("Upload has expired.")]
    #[status(410)]
    Expired,

    #[error("Remote R2 request '{operation}' failed with HTTP {status}.")]
    #[status(502)]
    RemoteError {
        operation: &'static str,
        status: u16,
    },

    #[error("Failed to reach remote R2 endpoint during '{operation}'.")]
    #[status(502)]
    Transport { operation: &'static str },

    #[error("R2 upload storage operation failed.")]
    #[status(500)]
    Storage(laravel::Error),
}

impl From<laravel::Error> for R2UploadError {
    fn from(err: laravel::Error) -> Self {
        Self::Storage(err)
    }
}

/// Request payload for creating a presigned direct upload.
///
/// Defaults to [`UploadVisibility::Private`] (fail-closed) so callers must opt in explicitly to
/// [`UploadVisibility::Public`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CreatePresignedUpload {
    pub owner_id: String,
    /// Path prefix bucketed into `<purpose>/<YYYY>/<MM>/<random>.<ext>` (`[a-z0-9_-]{1,40}`).
    pub purpose: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub visibility: UploadVisibility,
    /// Optional object lifetime in seconds for auto-expiring temporary uploads (must be
    /// `>= 30` seconds; caps the issued PUT URL TTL so the PUT never outlives the object).
    pub expires_in_secs: Option<u64>,
}

impl CreatePresignedUpload {
    /// Creates a new upload request defaulting to [`UploadVisibility::Private`].
    pub fn new(
        owner_id: impl Into<String>,
        purpose: impl Into<String>,
        content_type: impl Into<String>,
        size_bytes: u64,
    ) -> Self {
        Self {
            owner_id: owner_id.into(),
            purpose: purpose.into(),
            content_type: content_type.into(),
            size_bytes,
            visibility: UploadVisibility::Private,
            expires_in_secs: None,
        }
    }

    pub fn visibility(mut self, visibility: UploadVisibility) -> Self {
        self.visibility = visibility;
        self
    }

    pub fn expires_in_secs(mut self, secs: u64) -> Self {
        self.expires_in_secs = Some(secs);
        self
    }
}

/// Response returned when issuing a presigned `PUT` upload.
///
/// Embeds [`R2UploadView`] (omitting internal DB `id`, `owner_id`, `bucket`, and omitting
/// `object_key` for private uploads) so serializing directly to JSON is safe for clients.
/// `Debug` redacts signed query parameters and redacts both `object_key` and URL path for
/// private uploads.
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct PresignedUpload {
    pub upload: R2UploadView,
    pub upload_url: String,
    pub required_headers: BTreeMap<String, String>,
    pub public_url: Option<String>,
    /// Lifetime of the presigned `PUT` URL in seconds.
    pub expires_in_secs: u64,
    #[serde(skip)]
    record: R2Upload,
}

impl PresignedUpload {
    /// Returns the internal [`R2Upload`] ledger record for trusted server-side workflows.
    pub fn record(&self) -> &R2Upload {
        &self.record
    }
}

impl fmt::Debug for PresignedUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_private = self.upload.visibility == UploadVisibility::Private;
        let url_display = if is_private {
            redact_private_url(&self.upload_url)
        } else {
            redact_presigned_url(&self.upload_url)
        };
        let key_display: &str = if is_private {
            "[REDACTED]"
        } else {
            &self.record.object_key
        };
        f.debug_struct("PresignedUpload")
            .field("public_id", &self.upload.public_id)
            .field("visibility", &self.upload.visibility)
            .field("object_key", &key_display)
            .field("upload_url", &url_display)
            .field("required_headers", &self.required_headers)
            .field("public_url", &self.public_url)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Response returned when issuing an owner-authorized presigned `GET` download.
///
/// Embeds [`R2UploadView`] so serializing directly to JSON omits internal DB `id`, `owner_id`,
/// `bucket`, and omits `object_key` for private uploads. `Debug` redacts signed query parameters
/// and redacts both `object_key` and URL path for private uploads.
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct PresignedDownload {
    pub upload: R2UploadView,
    pub download_url: String,
    /// Lifetime of the presigned `GET` URL in seconds (capped by remaining object lifetime).
    pub expires_in_secs: u64,
    #[serde(skip)]
    record: R2Upload,
}

impl PresignedDownload {
    /// Returns the internal [`R2Upload`] ledger record for trusted server-side workflows.
    pub fn record(&self) -> &R2Upload {
        &self.record
    }
}

impl fmt::Debug for PresignedDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_private = self.upload.visibility == UploadVisibility::Private;
        let url_display = if is_private {
            redact_private_url(&self.download_url)
        } else {
            redact_presigned_url(&self.download_url)
        };
        let key_display: &str = if is_private {
            "[REDACTED]"
        } else {
            &self.record.object_key
        };
        f.debug_struct("PresignedDownload")
            .field("public_id", &self.upload.public_id)
            .field("visibility", &self.upload.visibility)
            .field("object_key", &key_display)
            .field("download_url", &url_display)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Result of a server-side direct `PUT` object upload to R2/S3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PutObjectResult {
    pub bucket: String,
    pub key: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub etag: Option<String>,
    /// Public CDN URL (`<R2_UPLOADS_PUBLIC_BASE_URL>/<key>`) when `public_base_url` is set.
    pub public_url: Option<String>,
}

/// Presigned direct upload, signed private download, and DB upload ledger service.
#[derive(Debug, Clone)]
pub struct R2UploadService {
    config: R2Config,
}

impl R2UploadService {
    /// Validates `config` when `config.enabled == true` and constructs a new [`R2UploadService`].
    /// When `config.enabled == false`, construction succeeds and signing/remote operations fail
    /// closed with [`R2UploadError::Disabled`].
    pub fn new(config: R2Config) -> Result<Self, R2UploadError> {
        if config.enabled {
            config
                .validate_ready()
                .map_err(R2UploadError::InvalidConfig)?;
        }
        Ok(Self { config })
    }

    pub fn config(&self) -> &R2Config {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Validates input, resolves the isolated bucket for `req.visibility`, persists a `pending`
    /// row in `r2_uploads` with its exact `bucket` and `put_expires_at`, and returns a presigned
    /// `PUT` URL bound to `content-length`, `content-type`, and `host`.
    ///
    /// - Refuses [`UploadVisibility::Private`] with [`R2UploadError::PrivateBucketRequired`] when
    ///   `R2_UPLOADS_PUBLIC_BASE_URL` is configured without a distinct `R2_UPLOADS_PRIVATE_BUCKET`.
    /// - Denies script-capable MIME types (`image/svg+xml`, `text/html`, `application/xhtml+xml`,
    ///   `text/javascript`, `application/javascript`) for [`UploadVisibility::Public`] unless
    ///   `R2_UPLOADS_ALLOW_ACTIVE_PUBLIC_TYPES=true`.
    pub async fn create_presigned_upload(
        &self,
        req: CreatePresignedUpload,
    ) -> Result<PresignedUpload, R2UploadError> {
        self.ensure_ready()?;

        let owner_id = validate_owner_id(&req.owner_id)?;
        let purpose = validate_purpose(&req.purpose)?;
        let target_bucket = self.resolve_bucket(req.visibility)?.to_owned();

        let Some(content_type) = normalize_mime_type(&req.content_type) else {
            return Err(R2UploadError::DisallowedContentType(
                sanitize_mime_for_error(&req.content_type),
            ));
        };
        if content_type.len() > MAX_CONTENT_TYPE_BYTES
            || !self
                .config
                .allowed_mime_types()
                .iter()
                .any(|allowed| allowed == &content_type)
        {
            return Err(R2UploadError::DisallowedContentType(
                sanitize_mime_for_error(&req.content_type),
            ));
        }

        if req.visibility == UploadVisibility::Public
            && is_active_content_type(&content_type)
            && !self.config.allow_active_public_types
        {
            return Err(R2UploadError::DisallowedContentType(
                sanitize_mime_for_error(&content_type),
            ));
        }

        if req.size_bytes == 0 {
            return Err(R2UploadError::InvalidInput(
                "size_bytes must be greater than zero".into(),
            ));
        }
        if req.size_bytes > self.config.max_file_bytes {
            return Err(R2UploadError::FileTooLarge {
                size_bytes: req.size_bytes,
                max_bytes: self.config.max_file_bytes,
            });
        }
        let size_i64 = i64::try_from(req.size_bytes)
            .map_err(|_| R2UploadError::InvalidInput("size_bytes exceeds i64 range".into()))?;

        let now = laravel::now().timestamp();
        let now_secs = now.as_second();

        let mut put_ttl = self.config.effective_put_ttl_secs();
        let expires_at = match req.expires_in_secs {
            Some(ttl) if ttl < MIN_PRESIGN_PUT_TTL_SECS => {
                return Err(R2UploadError::InvalidInput(format!(
                    "expires_in_secs must be at least {MIN_PRESIGN_PUT_TTL_SECS} seconds"
                )));
            }
            Some(ttl) => {
                // Cap PUT TTL by object lifetime so the presigned PUT URL can never outlive the record.
                put_ttl = put_ttl.min(ttl);
                let ttl_i64 = i64::try_from(ttl).map_err(|_| {
                    R2UploadError::InvalidInput("expires_in_secs overflows timestamp".into())
                })?;
                let exp = now_secs.checked_add(ttl_i64).ok_or_else(|| {
                    R2UploadError::InvalidInput("expires_in_secs overflows timestamp".into())
                })?;
                Some(exp)
            }
            None => None,
        };

        let put_ttl_i64 = i64::try_from(put_ttl)
            .map_err(|_| R2UploadError::InvalidInput("put_ttl overflows timestamp".into()))?;
        let put_expires_at = now_secs.checked_add(put_ttl_i64).ok_or_else(|| {
            R2UploadError::InvalidInput("put_expires_at overflows timestamp".into())
        })?;

        let year = now.strftime("%Y").to_string();
        let month = now.strftime("%m").to_string();
        let ext = extension_for_content_type(&content_type);
        let public_id = format!("upl_{}", laravel::str::random(24));
        let token = laravel::str::random(32);
        let object_key = format!("{purpose}/{year}/{month}/{token}.{ext}");
        validate_object_key(&object_key)?;

        let signed = sign_presigned_put_at(
            &self.config,
            &target_bucket,
            &object_key,
            &content_type,
            req.size_bytes,
            put_ttl,
            now_secs,
        )?;

        let public_url = if req.visibility == UploadVisibility::Public {
            self.config
                .validated_public_base_url()
                .map_err(R2UploadError::InvalidConfig)?
                .map(|base| {
                    let encoded_key = object_key
                        .split('/')
                        .map(|seg| uri_encode(seg, true))
                        .collect::<Vec<_>>()
                        .join("/");
                    format!("{}/{encoded_key}", base.as_str().trim_end_matches('/'))
                })
        } else {
            None
        };

        let record = create!(R2Upload {
            public_id,
            owner_id,
            bucket: target_bucket,
            purpose,
            object_key,
            content_type,
            size_bytes: size_i64,
            visibility: req.visibility.as_str().to_owned(),
            status: UploadStatus::Pending.as_str().to_owned(),
            etag: None,
            put_expires_at,
            expires_at,
            confirmed_at: None,
            purged_at: None,
        })
        .await?;

        let view = record.to_view();
        tracing::info!(
            public_id = %view.public_id,
            visibility = %record.visibility,
            purpose = %record.purpose,
            size_bytes = record.size_bytes,
            "Issued presigned R2 upload"
        );

        Ok(PresignedUpload {
            upload: view,
            upload_url: signed.url,
            required_headers: signed.required_headers,
            public_url,
            expires_in_secs: put_ttl,
            record,
        })
    }

    /// Verifies remote object existence and exact byte length via a SigV4 header-signed `HEAD`
    /// request against R2/S3, captures its `ETag`, and atomically transitions the upload from
    /// `pending` to `confirmed`.
    ///
    /// - Returns uniform [`R2UploadError::NotFound`] on missing ID or owner mismatch (no existence oracle).
    /// - Idempotent when called again by the same owner on an already-`confirmed` (non-expired) row.
    /// - Note: an unexpired presigned `PUT` URL can technically still be replayed by the client
    ///   until `put_expires_at`; downstream consumers requiring strict byte immutability should
    ///   pin reads to the captured `etag` or copy verified objects to an immutable prefix.
    pub async fn verify_and_confirm_upload(
        &self,
        owner_id: &str,
        public_id: &str,
    ) -> Result<R2Upload, R2UploadError> {
        self.ensure_ready()?;

        let owner_id = validate_owner_id(owner_id)?;
        let public_id = validate_public_id(public_id)?;
        let now = laravel::now().timestamp();
        let now_secs = now.as_second();

        let existing = self
            .find_for_owner(&owner_id, &public_id)
            .await?
            .ok_or(R2UploadError::NotFound)?;

        if existing.status == UploadStatus::Confirmed.as_str() {
            if existing.expires_at.is_some_and(|exp| exp <= now_secs) {
                return Err(R2UploadError::Expired);
            }
            return Ok(existing);
        }

        if existing.status != UploadStatus::Pending.as_str() {
            return Err(R2UploadError::InvalidState(format!(
                "upload '{}' has status '{}', expected 'pending'",
                existing.public_id, existing.status
            )));
        }
        if existing.expires_at.is_some_and(|exp| exp <= now_secs) {
            return Err(R2UploadError::Expired);
        }

        // Send a header-signed SigV4 HEAD request to verify object existence, size, and ETag.
        let signed = sign_header_head_at(
            &self.config,
            &existing.bucket,
            &existing.object_key,
            now_secs,
        )?;
        let mut req = client::head(&signed.url)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.content_sha256)
            .header("authorization", &signed.authorization)
            .timeout(10.seconds())
            .configure_transport(|t| t.redirect(client::reqwest::redirect::Policy::none()));
        if let Some(ref token) = signed.security_token {
            req = req.header("x-amz-security-token", token);
        }

        let response = req.await.map_err(|err| {
            tracing::warn!(
                error = %err,
                public_id = %existing.public_id,
                "Failed to reach R2 for HEAD verification"
            );
            R2UploadError::Transport {
                operation: "head_object",
            }
        })?;

        let status = response.status().as_u16();
        if status == 404 {
            return Err(R2UploadError::ObjectNotFound);
        }
        if status != 200 {
            tracing::warn!(
                public_id = %existing.public_id,
                status,
                "R2 HEAD returned non-200 status"
            );
            return Err(R2UploadError::RemoteError {
                operation: "head_object",
                status,
            });
        }

        let expected_bytes = u64::try_from(existing.size_bytes).map_err(|_| {
            R2UploadError::InvalidState("upload record has invalid size_bytes".into())
        })?;
        let actual_bytes = response
            .header("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .ok_or_else(|| {
                R2UploadError::InvalidState(
                    "R2 HEAD response did not include a valid Content-Length header".into(),
                )
            })?;
        if actual_bytes != expected_bytes {
            return Err(R2UploadError::ObjectSizeMismatch {
                expected_bytes,
                actual_bytes,
            });
        }

        let etag = parse_etag(response.header("etag"));

        self.transition_confirmed_tx(&owner_id, &public_id, etag)
            .await
    }

    /// Verified confirmation alias for [`Self::verify_and_confirm_upload`].
    ///
    /// Performs a remote SigV4 `HEAD` check verifying existence and `Content-Length`, captures
    /// `ETag`, and transitions `pending -> confirmed` idempotently. If you intentionally want a
    /// ledger-only client acknowledgement without calling R2, use [`Self::confirm_upload_unchecked`].
    pub async fn confirm_upload(
        &self,
        owner_id: &str,
        public_id: &str,
    ) -> Result<R2Upload, R2UploadError> {
        self.verify_and_confirm_upload(owner_id, public_id).await
    }

    /// Ledger-only client acknowledgement transitioning `pending -> confirmed` WITHOUT verifying
    /// that bytes exist in R2/S3.
    ///
    /// Prefer [`Self::verify_and_confirm_upload`] in production whenever confirmation is used as
    /// an upload integrity signal. Still enforces owner match (uniform `NotFound` on mismatch),
    /// non-expiry, and idempotency when already `confirmed` by the same owner.
    pub async fn confirm_upload_unchecked(
        &self,
        owner_id: &str,
        public_id: &str,
    ) -> Result<R2Upload, R2UploadError> {
        let owner_id = validate_owner_id(owner_id)?;
        let public_id = validate_public_id(public_id)?;
        self.transition_confirmed_tx(&owner_id, &public_id, None)
            .await
    }

    async fn transition_confirmed_tx(
        &self,
        owner_id: &str,
        public_id: &str,
        etag: Option<String>,
    ) -> Result<R2Upload, R2UploadError> {
        let now = laravel::now().timestamp();
        let now_secs = now.as_second();
        let confirmed = UploadStatus::Confirmed.as_str();
        let pending = UploadStatus::Pending.as_str();

        let tx_res: Result<Result<R2Upload, R2UploadError>, laravel::Error> =
            db::transaction(async |tx| {
                let updated = db::query!(
                    tx,
                    "UPDATE r2_uploads
                     SET status = {confirmed},
                         confirmed_at = {now_secs},
                         etag = COALESCE({etag}, etag),
                         updated_at = {now}
                     WHERE public_id = {public_id}
                       AND owner_id = {owner_id}
                       AND status = {pending}
                       AND (expires_at IS NULL OR expires_at > {now_secs})"
                )
                .update()
                .await?;

                let Some(fresh) = find_for_owner_in(tx, owner_id, public_id).await? else {
                    return Ok(Err(R2UploadError::NotFound));
                };

                if updated > 0 {
                    return Ok(Ok(fresh));
                }

                // Idempotent confirm when already confirmed by the same owner and not expired.
                if fresh.status == confirmed {
                    if fresh.expires_at.is_some_and(|exp| exp <= now_secs) {
                        return Ok(Err(R2UploadError::Expired));
                    }
                    return Ok(Ok(fresh));
                }

                if fresh.expires_at.is_some_and(|exp| exp <= now_secs) {
                    return Ok(Err(R2UploadError::Expired));
                }

                Ok(Err(R2UploadError::InvalidState(format!(
                    "upload '{}' has status '{}', expected 'pending'",
                    fresh.public_id, fresh.status
                ))))
            })
            .await;

        tx_res?
    }

    /// Enforces ownership (uniform `NotFound` on mismatch), `confirmed` status, and non-expired
    /// TTL, returning an owner-authorized presigned `GET` URL signed against the upload's stored
    /// `bucket`.
    pub async fn presign_private_download(
        &self,
        owner_id: &str,
        public_id: &str,
    ) -> Result<PresignedDownload, R2UploadError> {
        self.presign_private_download_with_disposition(owner_id, public_id, None)
            .await
    }

    /// Like [`Self::presign_private_download`], with an optional signed
    /// `response-content-disposition` query override (for example `Some("attachment")` or
    /// `Some("attachment; filename=\"photo.png\"")`).
    pub async fn presign_private_download_with_disposition(
        &self,
        owner_id: &str,
        public_id: &str,
        response_content_disposition: Option<&str>,
    ) -> Result<PresignedDownload, R2UploadError> {
        self.ensure_ready()?;

        let owner_id = validate_owner_id(owner_id)?;
        let public_id = validate_public_id(public_id)?;

        let record = self
            .find_for_owner(&owner_id, &public_id)
            .await?
            .ok_or(R2UploadError::NotFound)?;

        if record.status != UploadStatus::Confirmed.as_str() {
            return Err(R2UploadError::InvalidState(format!(
                "upload '{}' has status '{}', expected 'confirmed'",
                record.public_id, record.status
            )));
        }

        let now_secs = laravel::now().timestamp().as_second();

        let mut get_ttl = self.config.effective_get_ttl_secs();
        if let Some(exp) = record.expires_at {
            let Some(remaining_i64) = exp.checked_sub(now_secs).filter(|&rem| rem > 0) else {
                return Err(R2UploadError::Expired);
            };
            let remaining = u64::try_from(remaining_i64).unwrap_or(1).max(1);
            get_ttl = get_ttl.min(remaining);
        }

        let signed = sign_presigned_get_at(
            &self.config,
            &record.bucket,
            &record.object_key,
            response_content_disposition,
            get_ttl,
            now_secs,
        )?;

        let view = record.to_view();
        Ok(PresignedDownload {
            upload: view,
            download_url: signed.url,
            expires_in_secs: get_ttl,
            record,
        })
    }

    /// Verifies ownership (uniform `NotFound` on mismatch) and marks an upload record `deleted`
    /// in the ledger (idempotent if already `deleted`).
    ///
    /// Physical removal from R2/S3 is performed asynchronously by a worker polling
    /// [`Self::list_unpurged_deletions`], calling [`Self::delete_remote_for`], and recording
    /// completion with [`Self::mark_purged`] once `put_expires_at` has elapsed.
    pub async fn delete_record(
        &self,
        owner_id: &str,
        public_id: &str,
    ) -> Result<R2Upload, R2UploadError> {
        let owner_id = validate_owner_id(owner_id)?;
        let public_id = validate_public_id(public_id)?;
        let now = laravel::now().timestamp();
        let deleted = UploadStatus::Deleted.as_str();

        let tx_res: Result<Result<R2Upload, R2UploadError>, laravel::Error> =
            db::transaction(async |tx| {
                db::query!(
                    tx,
                    "UPDATE r2_uploads
                     SET status = {deleted}, updated_at = {now}
                     WHERE public_id = {public_id}
                       AND owner_id = {owner_id}
                       AND status != {deleted}"
                )
                .update()
                .await?;

                let Some(fresh) = find_for_owner_in(tx, &owner_id, &public_id).await? else {
                    return Ok(Err(R2UploadError::NotFound));
                };
                Ok(Ok(fresh))
            })
            .await;

        tx_res?
    }

    /// Sends an AWS SigV4 header-signed `DELETE` request to R2/S3 for a ledger [`R2Upload`]
    /// record using its persisted `bucket` and `object_key`.
    ///
    /// Accepts ONLY HTTP `200` or `204` as success (`404` is rejected as an error because S3/R2
    /// return `204` for a missing object key and `404` indicates `NoSuchBucket` or a misrouted
    /// endpoint).
    pub async fn delete_remote_for(&self, upload: &R2Upload) -> Result<(), R2UploadError> {
        self.ensure_ready()?;
        validate_object_key(&upload.object_key)?;

        let now_secs = laravel::now().timestamp().as_second();
        let signed =
            sign_header_delete_at(&self.config, &upload.bucket, &upload.object_key, now_secs)?;

        let mut req = client::delete(&signed.url)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.content_sha256)
            .header("authorization", &signed.authorization)
            .timeout(10.seconds())
            .configure_transport(|t| t.redirect(client::reqwest::redirect::Policy::none()));
        if let Some(ref token) = signed.security_token {
            req = req.header("x-amz-security-token", token);
        }

        let response = req.await.map_err(|err| {
            tracing::warn!(
                error = %err,
                public_id = %upload.public_id,
                "Failed to reach R2 for DELETE"
            );
            R2UploadError::Transport {
                operation: "delete_object",
            }
        })?;

        let status = response.status().as_u16();
        if matches!(status, 200 | 204) {
            if response
                .header("x-amz-delete-marker")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
            {
                return Err(R2UploadError::InvalidState(format!(
                    "bucket '{}' created a delete marker instead of physically purging '{}'; versioned buckets are not supported for unversioned physical purge",
                    upload.bucket, upload.public_id
                )));
            }
            return Ok(());
        }

        tracing::warn!(
            public_id = %upload.public_id,
            status,
            "R2 DELETE returned non-success status"
        );
        Err(R2UploadError::RemoteError {
            operation: "delete_object",
            status,
        })
    }

    /// Marks up to `limit` (clamped `1..=500`) expired temporary uploads (`expires_at <= now`)
    /// and abandoned `pending` uploads whose persisted `put_expires_at` plus
    /// `R2_UPLOADS_PENDING_GRACE_SECS` has elapsed as `deleted`.
    ///
    /// Race-safe under PostgreSQL `READ COMMITTED` and SQLite: re-applies the complete eligibility
    /// predicate inside every conditional `UPDATE`, so a concurrent `confirm_upload` on a
    /// permanent pending row can never be deleted.
    ///
    /// After pruning, run a durable cleanup worker over [`Self::list_unpurged_deletions`],
    /// [`Self::delete_remote_for`], and [`Self::mark_purged`].
    pub async fn prune_expired(&self, limit: i64) -> Result<Vec<R2Upload>, R2UploadError> {
        let batch_limit = limit.clamp(1, MAX_BATCH_LIMIT);
        let now = laravel::now().timestamp();
        let now_secs = now.as_second();
        let grace_i64 = i64::try_from(self.config.effective_pending_grace_secs()).unwrap_or(3600);
        let pending_cutoff = now_secs.saturating_sub(grace_i64);

        let deleted_status = UploadStatus::Deleted.as_str();
        let pending_status = UploadStatus::Pending.as_str();
        let confirmed_status = UploadStatus::Confirmed.as_str();

        let pruned: Vec<R2Upload> = db::transaction(async |tx| {
            let candidates = db::query!(
                tx,
                "SELECT id, public_id, owner_id, bucket, purpose, object_key, content_type,
                        size_bytes, visibility, status, etag, put_expires_at, expires_at,
                        confirmed_at, purged_at, created_at, updated_at
                 FROM r2_uploads
                 WHERE (status = {pending_status} AND put_expires_at <= {pending_cutoff})
                    OR (status IN ({pending_status}, {confirmed_status}) AND expires_at IS NOT NULL AND expires_at <= {now_secs})
                 ORDER BY id ASC
                 LIMIT {batch_limit}"
            )
            .select_as::<R2Upload>()
            .await?;

            if candidates.is_empty() {
                return Ok(Vec::new());
            }

            let mut uploads = Vec::with_capacity(candidates.len());
            for mut upload in candidates {
                let uid = upload.id;
                let updated = db::query!(
                    tx,
                    "UPDATE r2_uploads
                     SET status = {deleted_status}, updated_at = {now}
                     WHERE id = {uid}
                       AND (
                         (status = {pending_status} AND put_expires_at <= {pending_cutoff})
                         OR (status IN ({pending_status}, {confirmed_status}) AND expires_at IS NOT NULL AND expires_at <= {now_secs})
                       )"
                )
                .update()
                .await?;
                if updated > 0 {
                    upload.status = deleted_status.to_owned();
                    upload.updated_at = now;
                    uploads.push(upload);
                }
            }

            Ok(uploads)
        })
        .await?;

        Ok(pruned)
    }

    /// Lists up to `limit` (clamped `1..=500`) deleted uploads awaiting durable remote deletion
    /// whose presigned `PUT` URL has already expired (plus any configured `purge_settlement_secs`),
    /// ordered oldest-updated first so deferred retries do not starve newer deletions.
    ///
    /// For full-queue traversal within a single polling cycle without starvation, pair with
    /// [`Self::list_unpurged_deletions_after`] or call [`Self::defer_purge_retry`] on failures.
    pub async fn list_unpurged_deletions(
        &self,
        limit: i64,
    ) -> Result<Vec<R2Upload>, R2UploadError> {
        let batch_limit = limit.clamp(1, MAX_BATCH_LIMIT);
        let now_secs = laravel::now().timestamp().as_second();
        let settlement_i64 =
            i64::try_from(self.config.effective_purge_settlement_secs()).unwrap_or(0);
        let purge_cutoff = now_secs.saturating_sub(settlement_i64);
        let deleted_status = UploadStatus::Deleted.as_str();

        db::query!(
            "SELECT id, public_id, owner_id, bucket, purpose, object_key, content_type,
                    size_bytes, visibility, status, etag, put_expires_at, expires_at,
                    confirmed_at, purged_at, created_at, updated_at
             FROM r2_uploads
             WHERE status = {deleted_status}
               AND purged_at IS NULL
               AND put_expires_at <= {purge_cutoff}
             ORDER BY updated_at ASC, id ASC
             LIMIT {batch_limit}"
        )
        .select_as::<R2Upload>()
        .await
        .map_err(Into::into)
    }

    /// Keyset-paginated counterpart to [`Self::list_unpurged_deletions`] returning eligible
    /// unpurged deletions with `id > after_id` ordered by `id ASC`, enabling a cleanup worker to
    /// traverse the entire backlog in a polling cycle even when earlier records repeatedly fail.
    pub async fn list_unpurged_deletions_after(
        &self,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<R2Upload>, R2UploadError> {
        let batch_limit = limit.clamp(1, MAX_BATCH_LIMIT);
        let now_secs = laravel::now().timestamp().as_second();
        let settlement_i64 =
            i64::try_from(self.config.effective_purge_settlement_secs()).unwrap_or(0);
        let purge_cutoff = now_secs.saturating_sub(settlement_i64);
        let deleted_status = UploadStatus::Deleted.as_str();

        db::query!(
            "SELECT id, public_id, owner_id, bucket, purpose, object_key, content_type,
                    size_bytes, visibility, status, etag, put_expires_at, expires_at,
                    confirmed_at, purged_at, created_at, updated_at
             FROM r2_uploads
             WHERE status = {deleted_status}
               AND purged_at IS NULL
               AND put_expires_at <= {purge_cutoff}
               AND id > {after_id}
             ORDER BY id ASC
             LIMIT {batch_limit}"
        )
        .select_as::<R2Upload>()
        .await
        .map_err(Into::into)
    }

    /// Touches `updated_at` on a failing unpurged deletion so it rotates behind older unattempted
    /// rows in [`Self::list_unpurged_deletions`], preventing head-of-line starvation.
    pub async fn defer_purge_retry(&self, public_id: &str) -> Result<bool, R2UploadError> {
        let public_id = validate_public_id(public_id)?;
        let now = laravel::now().timestamp();
        let deleted_status = UploadStatus::Deleted.as_str();

        let updated = db::query!(
            "UPDATE r2_uploads
             SET updated_at = {now}
             WHERE public_id = {public_id}
               AND status = {deleted_status}
               AND purged_at IS NULL"
        )
        .update()
        .await?;

        Ok(updated > 0)
    }

    /// Records that a deleted upload's remote R2/S3 object has been purged. Returns `true` if
    /// this call set `purged_at`, or `false` if already purged or not in `deleted` state.
    pub async fn mark_purged(&self, public_id: &str) -> Result<bool, R2UploadError> {
        let public_id = validate_public_id(public_id)?;
        let now = laravel::now().timestamp();
        let now_secs = now.as_second();
        let deleted_status = UploadStatus::Deleted.as_str();

        let updated = db::query!(
            "UPDATE r2_uploads
             SET purged_at = {now_secs}, updated_at = {now}
             WHERE public_id = {public_id}
               AND status = {deleted_status}
               AND purged_at IS NULL"
        )
        .update()
        .await?;

        Ok(updated > 0)
    }

    /// Owner-scoped lookup returning `None` if the upload does not exist or belongs to a
    /// different owner.
    pub async fn find_for_owner(
        &self,
        owner_id: &str,
        public_id: &str,
    ) -> Result<Option<R2Upload>, R2UploadError> {
        let owner_id = validate_owner_id(owner_id)?;
        let public_id = validate_public_id(public_id)?;
        db::query!(
            "SELECT id, public_id, owner_id, bucket, purpose, object_key, content_type,
                    size_bytes, visibility, status, etag, put_expires_at, expires_at,
                    confirmed_at, purged_at, created_at, updated_at
             FROM r2_uploads
             WHERE public_id = {public_id}
               AND owner_id = {owner_id}
             LIMIT 1"
        )
        .select_one_as::<R2Upload>()
        .await
        .map_err(Into::into)
    }

    /// Lists non-deleted uploads for `owner_id`, ordered newest first (capped at 100 rows; use
    /// [`Self::list_for_owner_paginated`] for explicit pagination).
    pub async fn list_for_owner(&self, owner_id: &str) -> Result<Vec<R2Upload>, R2UploadError> {
        self.list_for_owner_paginated(owner_id, DEFAULT_OWNER_LIST_LIMIT, 0)
            .await
    }

    /// Lists non-deleted uploads for `owner_id` with bounded pagination (`limit` clamped `1..=200`).
    pub async fn list_for_owner_paginated(
        &self,
        owner_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<R2Upload>, R2UploadError> {
        let owner_id = validate_owner_id(owner_id)?;
        let limit = limit.clamp(1, MAX_OWNER_LIST_LIMIT);
        let offset = offset.max(0);
        let deleted = UploadStatus::Deleted.as_str();
        db::query!(
            "SELECT id, public_id, owner_id, bucket, purpose, object_key, content_type,
                    size_bytes, visibility, status, etag, put_expires_at, expires_at,
                    confirmed_at, purged_at, created_at, updated_at
             FROM r2_uploads
             WHERE owner_id = {owner_id}
               AND status != {deleted}
             ORDER BY created_at DESC, id DESC
             LIMIT {limit} OFFSET {offset}"
        )
        .select_as::<R2Upload>()
        .await
        .map_err(Into::into)
    }

    /// Counts currently `pending` uploads for `owner_id` (helper for application-level quota enforcement).
    pub async fn count_pending_for_owner(&self, owner_id: &str) -> Result<u64, R2UploadError> {
        let owner_id = validate_owner_id(owner_id)?;
        let pending = UploadStatus::Pending.as_str();
        let count: i64 = db::query!(
            "SELECT COUNT(*) AS cnt FROM r2_uploads
             WHERE owner_id = {owner_id} AND status = {pending}"
        )
        .scalar()
        .await?
        .unwrap_or(0);
        Ok(u64::try_from(count.max(0)).unwrap_or(0))
    }

    /// Server-side direct `PUT` of raw bytes to the configured primary R2/S3 bucket using AWS
    /// Signature V4 header authentication.
    ///
    /// Fails closed with [`R2UploadError::Disabled`] when `R2_UPLOADS_ENABLED=false`.
    pub async fn put_object_bytes(
        &self,
        key: &str,
        bytes: &[u8],
        content_type: &str,
        cache_control: Option<&str>,
    ) -> Result<PutObjectResult, R2UploadError> {
        self.ensure_ready()?;
        put_r2_object_bytes(&self.config, key, bytes, content_type, cache_control).await
    }

    /// Zero-copy owned-buffer counterpart to [`Self::put_object_bytes`], moving `bytes` directly
    /// into the outbound request body and offloading SHA-256 hashing of large payloads to a
    /// blocking worker thread.
    pub async fn put_object_owned(
        &self,
        key: &str,
        bytes: Vec<u8>,
        content_type: &str,
        cache_control: Option<&str>,
    ) -> Result<PutObjectResult, R2UploadError> {
        self.ensure_ready()?;
        put_r2_object_owned(&self.config, key, bytes, content_type, cache_control).await
    }

    /// Validates sponsor artwork magic bytes and size limits (WebP <= 1 MiB or GIF <= 10 MiB),
    /// computes the content-addressed `sponsors/<owner24_hex>/<sha256>.<ext>` key, and uploads
    /// directly to the configured primary R2 bucket with immutable `Cache-Control`.
    ///
    /// Fails closed with [`R2UploadError::Disabled`] when `R2_UPLOADS_ENABLED=false`.
    pub async fn upload_sponsor_artwork(
        &self,
        owner: &str,
        bytes: &[u8],
    ) -> Result<PutObjectResult, R2UploadError> {
        self.ensure_ready()?;
        crate::artwork::upload_sponsor_artwork_bytes(&self.config, owner, bytes).await
    }

    fn resolve_bucket(&self, visibility: UploadVisibility) -> Result<&str, R2UploadError> {
        let primary = self
            .config
            .validated_bucket()
            .map_err(R2UploadError::InvalidConfig)?;
        let private = self
            .config
            .validated_private_bucket()
            .map_err(R2UploadError::InvalidConfig)?;
        let has_public_base = self
            .config
            .validated_public_base_url()
            .map_err(R2UploadError::InvalidConfig)?
            .is_some();

        match visibility {
            UploadVisibility::Public => Ok(primary),
            UploadVisibility::Private => {
                if has_public_base {
                    match private {
                        Some(pb) if pb != primary => Ok(pb),
                        _ => Err(R2UploadError::PrivateBucketRequired),
                    }
                } else {
                    Ok(private.unwrap_or(primary))
                }
            }
        }
    }

    fn ensure_ready(&self) -> Result<(), R2UploadError> {
        if !self.config.enabled {
            return Err(R2UploadError::Disabled);
        }
        self.config
            .validate_ready()
            .map_err(R2UploadError::InvalidConfig)
    }
}

/// Standalone server-side direct `PUT` of raw bytes to `config.bucket` using AWS Signature V4
/// header authentication (`laravel::http::client::put` / `reqwest` with redirects disabled).
///
/// Validates `config`, `key`, `content_type`, optional `cache_control`, and `config.max_file_bytes`.
/// For large payloads where you already own a `Vec<u8>`, prefer [`put_r2_object_owned`] to avoid
/// duplicating the buffer in memory.
pub async fn put_r2_object_bytes(
    config: &R2Config,
    key: &str,
    bytes: &[u8],
    content_type: &str,
    cache_control: Option<&str>,
) -> Result<PutObjectResult, R2UploadError> {
    put_r2_object_owned(config, key, bytes.to_vec(), content_type, cache_control).await
}

/// Zero-copy owned-buffer direct `PUT` to `config.bucket` using AWS Signature V4 header
/// authentication. Offloads SHA-256 hashing of payloads `>= 256 KiB` onto `spawn_blocking` and
/// scales the HTTP timeout to payload size.
pub async fn put_r2_object_owned(
    config: &R2Config,
    key: &str,
    bytes: Vec<u8>,
    content_type: &str,
    cache_control: Option<&str>,
) -> Result<PutObjectResult, R2UploadError> {
    config
        .validate_ready()
        .map_err(R2UploadError::InvalidConfig)?;

    let size_bytes = bytes.len() as u64;
    if size_bytes > config.max_file_bytes {
        return Err(R2UploadError::FileTooLarge {
            size_bytes,
            max_bytes: config.max_file_bytes,
        });
    }

    let bucket = config
        .validated_bucket()
        .map_err(R2UploadError::InvalidConfig)?;

    let (bytes, content_sha256) = if bytes.len() >= ASYNC_HASH_OFFLOAD_THRESHOLD_BYTES {
        tokio::task::spawn_blocking(move || {
            let digest = hex::encode(Sha256::digest(&bytes));
            (bytes, digest)
        })
        .await
        .map_err(|_| R2UploadError::Transport {
            operation: "put_object",
        })?
    } else {
        let digest = hex::encode(Sha256::digest(&bytes));
        (bytes, digest)
    };

    let now_secs = laravel::now().timestamp().as_second();
    let signed = sign_header_put_with_sha256_at(
        config,
        bucket,
        key,
        &content_sha256,
        content_type,
        cache_control,
        now_secs,
    )?;

    let timeout_secs = i64::try_from(config.effective_put_timeout_secs_for_size(size_bytes))
        .unwrap_or(60);
    let mut req = client::put(&signed.url)
        .body(bytes, &signed.content_type)
        .header("x-amz-date", &signed.amz_date)
        .header("x-amz-content-sha256", &signed.content_sha256)
        .header("authorization", &signed.authorization)
        .timeout(timeout_secs.seconds())
        .configure_transport(|t| t.redirect(client::reqwest::redirect::Policy::none()));
    if let Some(ref cc) = signed.cache_control {
        req = req.header("cache-control", cc);
    }
    if let Some(ref token) = signed.security_token {
        req = req.header("x-amz-security-token", token);
    }

    let response = req.await.map_err(|err| {
        tracing::warn!(error = %err, key = %key, "Failed to reach R2 for direct PUT");
        R2UploadError::Transport {
            operation: "put_object",
        }
    })?;

    let status = response.status().as_u16();
    if !response.status().is_success() {
        tracing::warn!(key = %key, status, "R2 direct PUT returned non-2xx status");
        return Err(R2UploadError::RemoteError {
            operation: "put_object",
            status,
        });
    }

    let etag = parse_etag(response.header("etag"));

    let public_url = config
        .validated_public_base_url()
        .map_err(R2UploadError::InvalidConfig)?
        .map(|base| {
            let encoded_key = key
                .split('/')
                .map(|seg| uri_encode(seg, true))
                .collect::<Vec<_>>()
                .join("/");
            format!("{}/{encoded_key}", base.as_str().trim_end_matches('/'))
        });

    Ok(PutObjectResult {
        bucket: bucket.to_owned(),
        key: key.to_owned(),
        content_type: signed.content_type,
        size_bytes,
        etag,
        public_url,
    })
}

async fn find_for_owner_in(
    tx: &mut Transaction<'_>,
    owner_id: &str,
    public_id: &str,
) -> Result<Option<R2Upload>, laravel::Error> {
    db::query!(
        tx,
        "SELECT id, public_id, owner_id, bucket, purpose, object_key, content_type,
                size_bytes, visibility, status, etag, put_expires_at, expires_at,
                confirmed_at, purged_at, created_at, updated_at
         FROM r2_uploads
         WHERE public_id = {public_id}
           AND owner_id = {owner_id}
         LIMIT 1"
    )
    .select_one_as::<R2Upload>()
    .await
}

/// Validates a safe upload purpose matching `^[a-z0-9_-]{1,40}$`.
pub fn validate_purpose(raw: &str) -> Result<String, R2UploadError> {
    if raw.is_empty() || raw.len() > MAX_PURPOSE_LEN {
        return Err(R2UploadError::InvalidInput(format!(
            "purpose must be 1..={MAX_PURPOSE_LEN} characters matching [a-z0-9_-]"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(R2UploadError::InvalidInput(
            "purpose must contain only lowercase ASCII letters, digits, '_' or '-'".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn validate_owner_id(raw: &str) -> Result<String, R2UploadError> {
    if raw.is_empty() || raw.len() > MAX_OWNER_ID_BYTES {
        return Err(R2UploadError::InvalidInput(format!(
            "owner_id must be 1..={MAX_OWNER_ID_BYTES} bytes"
        )));
    }
    if raw.trim() != raw {
        return Err(R2UploadError::InvalidInput(
            "owner_id must not have leading or trailing whitespace".into(),
        ));
    }
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(R2UploadError::InvalidInput(
            "owner_id must not contain control characters".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn validate_public_id(raw: &str) -> Result<String, R2UploadError> {
    if raw.is_empty() || raw.len() > MAX_PUBLIC_ID_BYTES {
        return Err(R2UploadError::InvalidInput(format!(
            "public_id must be 1..={MAX_PUBLIC_ID_BYTES} bytes"
        )));
    }
    if !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(R2UploadError::InvalidInput(
            "public_id must be printable non-whitespace ASCII without leading/trailing whitespace"
                .into(),
        ));
    }
    Ok(raw.to_owned())
}

fn sanitize_mime_for_error(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() && !c.is_ascii_control())
        .take(MAX_ERROR_MIME_CHARS)
        .collect();
    if cleaned.is_empty() {
        "<empty>".into()
    } else {
        cleaned
    }
}

fn parse_etag(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ETAG_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn extension_for_content_type(content_type: &str) -> &'static str {
    let base = content_type
        .split_once(';')
        .map_or(content_type, |(base, _)| base)
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/avif" => "avif",
        "image/svg+xml" => "svg",
        "application/pdf" => "pdf",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "audio/mpeg" => "mp3",
        "audio/wav" => "wav",
        "audio/ogg" => "ogg",
        "audio/webm" => "webm",
        "text/plain" => "txt",
        "application/json" => "json",
        _ => "bin",
    }
}
