# laravel-rust-r2-uploads

Pure-Rust Cloudflare R2 / S3 AWS Signature V4 presigned direct uploads, private signed downloads, verified `HEAD` confirmation, and PostgreSQL/SQLite upload ledger for **Laravel for Rust** (`laravel-rust ^0.1.6`) — with zero heavy AWS SDK dependencies.

## Features

- Pure-Rust **AWS Signature Version 4** query-string presigning (`AWS4-HMAC-SHA256`, `UNSIGNED-PAYLOAD`, optional `X-Amz-Security-Token`) and header signing (`HEAD`, `DELETE`) using `hmac`, `sha2`, `hex`, and `url`.
- **Signed `PUT` header constraints**: `PUT` URLs bind `X-Amz-SignedHeaders=content-length;content-type;host` so conforming S3/R2 endpoints reject uploads whose declared `Content-Length` or `Content-Type` differ from the grant.
- **Private bucket isolation**: `CreatePresignedUpload` defaults to `UploadVisibility::Private`. When `R2_UPLOADS_PUBLIC_BASE_URL` is configured, private uploads **require** a distinct `R2_UPLOADS_PRIVATE_BUCKET` (refused with `R2UploadError::PrivateBucketRequired` otherwise) so private objects are never exposed unsigned on a public CDN domain.
- **Verified confirmation**: `verify_and_confirm_upload` (and `confirm_upload`) sends a header-signed SigV4 `HEAD` request to R2/S3, verifies `200 OK` and matching `Content-Length`, stores the `ETag`, and transitions `pending -> confirmed` idempotently. A ledger-only `confirm_upload_unchecked` is also provided when remote verification is intentionally skipped.
- **Race-safe pruning & durable purge**: persists `bucket`, `put_expires_at`, and `purged_at`; enforces `R2_UPLOADS_PENDING_GRACE_SECS` before pruning abandoned pending uploads; re-applies the full eligibility predicate in every conditional `UPDATE`; and exposes `list_unpurged_deletions` + `delete_remote_for` + `mark_purged` for crash-safe background cleanup after `put_expires_at` expires.
- **Client-safe DTOs & redaction**: `PresignedUpload` and `PresignedDownload` embed `R2UploadView` (omitting internal DB `id`, `owner_id`, `bucket`, and omitting `object_key` for private uploads), and `Debug` redacts credentials, query signatures, and private object keys/URL paths.
- **Active-content protection**: blocks script-capable MIME types (`image/svg+xml`, `text/html`, `application/xhtml+xml`, `text/javascript`, `application/javascript`) on `Public` uploads unless `R2_UPLOADS_ALLOW_ACTIVE_PUBLIC_TYPES=true`, and supports `response-content-disposition` on signed downloads.
- **Path-style URLs**: signs `<origin>/<bucket>/<key>` with strict RFC 3986 encoding and origin-only endpoint validation (omit `/<bucket>` from `R2_UPLOADS_ENDPOINT`).
- `#![forbid(unsafe_code)]`.

## Security & Deployment Notes

- **Isolate public origins**: serve public uploads from a dedicated cookieless CDN domain (for example `https://media.example.com`) and verify anonymous access is denied on your `R2_UPLOADS_PRIVATE_BUCKET` across all origins and custom domains.
- **Browser `fetch` PUT & CORS**: browsers cannot set `Content-Length` manually in `fetch()` headers — send a `Blob`/`File` whose exact byte size equals `required_headers["content-length"]` (the browser sets `Content-Length` automatically) along with `Content-Type: required_headers["content-type"]`, and configure bucket CORS to allow `PUT` and `Content-Type` from your app origin.
- **Signed headers vs content sniffing**: SigV4 binds declared `Content-Length` and `Content-Type`, not magic bytes. Inspect file bytes or transcode untrusted uploads if you need format guarantees, and note that a presigned `PUT` stays replayable until `put_expires_at` (pin reads to `etag` or copy to an immutable key if strict immutability is required).
- **Authenticate owners server-side**: derive `owner_id` from authenticated server state, never from client JSON. Owner mismatches uniformly return `R2UploadError::NotFound` to prevent existence oracles.
- **Scheduled cleanup worker**: periodically run `prune_expired(limit)` followed by `list_unpurged_deletions(limit)` → `delete_remote_for(&upload)` → `mark_purged(&upload.public_id)`.

## Install

```toml
[dependencies]
laravel-rust-r2-uploads = { git = "https://github.com/kitze/laravel-rust-r2-uploads" }
```

Register `R2UploadsServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_r2_uploads::R2UploadsServiceProvider);
    })
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `R2_UPLOADS_ENABLED` | `false` | Fail-closed switch; set `true` once credentials are configured. |
| `R2_UPLOADS_ENDPOINT` | `""` | Origin-only `https://<account_id>.r2.cloudflarestorage.com` (no `/<bucket>` path). |
| `R2_UPLOADS_BUCKET` | `""` | Primary / public R2/S3 bucket name. |
| `R2_UPLOADS_PRIVATE_BUCKET` | `""` | Dedicated private bucket (required and must differ from `R2_UPLOADS_BUCKET` when `R2_UPLOADS_PUBLIC_BASE_URL` is set). |
| `R2_UPLOADS_REGION` | `auto` | Signing region (`auto` for Cloudflare R2). |
| `R2_UPLOADS_ACCESS_KEY_ID` | `""` | R2/S3 access key ID (redacted in `Debug`). |
| `R2_UPLOADS_SECRET_ACCESS_KEY` | `""` | R2/S3 secret access key (redacted in `Debug`). |
| `R2_UPLOADS_SESSION_TOKEN` | *(unset)* | Optional temporary STS `X-Amz-Security-Token` (redacted in `Debug`). |
| `R2_UPLOADS_PUBLIC_BASE_URL` | *(unset)* | Optional public CDN base URL for `Public` uploads (e.g. `https://media.example.com`). |
| `R2_UPLOADS_PRESIGN_PUT_TTL_SECS` | `300` | Presigned PUT TTL in seconds (clamped `30..=3600`). |
| `R2_UPLOADS_PRESIGN_GET_TTL_SECS` | `900` | Presigned GET TTL in seconds (clamped `30..=86400`). |
| `R2_UPLOADS_PENDING_GRACE_SECS` | `3600` | Grace period after `put_expires_at` before pruning abandoned pending rows (clamped `60..=86400`). |
| `R2_UPLOADS_MAX_FILE_BYTES` | `10485760` | Maximum allowed upload size in bytes (`1..=5 GiB`, default 10 MiB). |
| `R2_UPLOADS_ALLOWED_CONTENT_TYPES` | `image/png,image/jpeg,image/webp,image/gif` | Comma-separated MIME allowlist. |
| `R2_UPLOADS_ALLOW_ACTIVE_PUBLIC_TYPES` | `false` | Allows script-capable MIME types (`image/svg+xml`, `text/html`, JS) on `Public` uploads when `true`. |
| `R2_UPLOADS_ALLOW_INSECURE_ENDPOINT` | `false` | Allows loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]` endpoints in local dev/tests. |

When `R2_UPLOADS_ENABLED=true`, invalid configuration fails service resolution cleanly rather than starting in a broken state.

## Usage

```rust
use laravel::prelude::*;
use laravel_rust_r2_uploads::{CreatePresignedUpload, R2UploadService};

// Step 1: Server issues a private presigned PUT grant (default visibility is Private).
async fn start_selfie_upload(
    uploads: Inject<R2UploadService>,
    authenticated_user_id: String,
) -> laravel::Result<laravel_rust_r2_uploads::PresignedUpload> {
    let req = CreatePresignedUpload::new(authenticated_user_id, "selfies", "image/webp", 512_000)
        .expires_in_secs(3600);
    let grant = uploads.create_presigned_upload(req).await?;
    // Return `grant` (contains R2UploadView without internal IDs or private object_key) to client.
    // Client sends PUT to `grant.upload_url` with `Content-Type` and exact byte body.
    Ok(grant)
}

// Step 2: After client finishes PUT, server verifies existence + Content-Length via HEAD and confirms.
async fn finish_selfie_upload(
    uploads: Inject<R2UploadService>,
    authenticated_user_id: String,
    public_id: String,
) -> laravel::Result<laravel_rust_r2_uploads::PresignedDownload> {
    let confirmed = uploads
        .verify_and_confirm_upload(&authenticated_user_id, &public_id)
        .await?;

    let download = uploads
        .presign_private_download_with_disposition(
            &authenticated_user_id,
            &confirmed.public_id,
            Some("attachment"),
        )
        .await?;
    Ok(download)
}

// Step 3: Scheduled background cleanup job.
async fn cleanup_expired_uploads(uploads: Inject<R2UploadService>) -> laravel::Result<()> {
    let _ = uploads.prune_expired(100).await?;
    for row in uploads.list_unpurged_deletions(100).await? {
        uploads.delete_remote_for(&row).await?;
        uploads.mark_purged(&row.public_id).await?;
    }
    Ok(())
}
```

## License

MIT — see [LICENSE](LICENSE).
