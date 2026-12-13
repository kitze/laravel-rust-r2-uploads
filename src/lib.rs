#![forbid(unsafe_code)]
//! Pure-Rust Cloudflare R2 / S3 AWS Signature V4 presigned direct uploads, private signed
//! downloads, and database upload ledger for Laravel for Rust.

pub mod artwork;
pub mod config;
pub mod models;
pub mod service;
pub mod sigv4;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::artwork::{
    ARTWORK_CACHE_CONTROL, ArtworkFormat, MAX_ARTWORK_SIZE, MAX_STILL_ARTWORK_SIZE,
    detect_artwork_format, is_own_artwork_url, is_sponsor_artwork_key, sponsor_artwork_key,
    upload_sponsor_artwork_bytes,
};
pub use crate::config::{R2Config, is_active_content_type, normalize_mime_type};
pub use crate::models::{R2Upload, R2UploadView, UploadStatus, UploadVisibility};
pub use crate::service::{
    CreatePresignedUpload, PresignedDownload, PresignedUpload, PutObjectResult, R2UploadError,
    R2UploadService, put_r2_object_bytes, put_r2_object_owned, validate_purpose,
};
pub use crate::sigv4::{
    PresignMethod, SignedHeaderRequest, SignedPresignedUrl, SignedPutRequest,
    canonical_path_style_uri, canonicalize_header_value, host_header_for_url, redact_presigned_url,
    sign_header_delete_at, sign_header_head_at, sign_header_put_at, sign_header_put_with_sha256_at,
    sign_header_request_at, sign_presigned_get_at, sign_presigned_put_at, sign_presigned_url_at,
    uri_encode, validate_object_key,
};

laravel::db::migrations!(fn migrations = "database/migrations");

pub struct R2UploadsServiceProvider;

impl ServiceProvider for R2UploadsServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());

        app.singleton(async |app| {
            let config = app.config().section::<R2Config>().clone();
            R2UploadService::new(config).map_err(|err| {
                tracing::error!(error = %err, "Invalid R2Config rejected");
                laravel::Error::from(err)
            })
        });
    }
}
