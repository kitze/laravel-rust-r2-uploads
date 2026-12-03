use std::fmt;

use laravel::model::model;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

/// Visibility mode for an R2 upload record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadVisibility {
    Public,
    Private,
}

impl UploadVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "public" => Some(Self::Public),
            "private" => Some(Self::Private),
            _ => None,
        }
    }
}

/// Lifecycle state of an upload tracked in `r2_uploads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadStatus {
    Pending,
    Confirmed,
    Deleted,
}

impl UploadStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Deleted => "deleted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "confirmed" => Some(Self::Confirmed),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// Internal upload ledger record stored in `r2_uploads`.
///
/// Contains internal columns (`id`, `owner_id`, `bucket`, `object_key`, `purged_at`). Convert to
/// [`R2UploadView`] via [`R2Upload::to_view`] before returning upload metadata to untrusted clients.
#[model(table = "r2_uploads")]
pub struct R2Upload {
    pub id: i64,
    pub public_id: String,
    pub owner_id: String,
    pub bucket: String,
    pub purpose: String,
    pub object_key: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub visibility: String,
    pub status: String,
    pub etag: Option<String>,
    pub put_expires_at: i64,
    pub expires_at: Option<i64>,
    pub confirmed_at: Option<i64>,
    pub purged_at: Option<i64>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl R2Upload {
    pub fn parsed_visibility(&self) -> Option<UploadVisibility> {
        UploadVisibility::parse(&self.visibility)
    }

    pub fn parsed_status(&self) -> Option<UploadStatus> {
        UploadStatus::parse(&self.status)
    }

    /// Converts this internal ledger record into a client-facing [`R2UploadView`] DTO that omits
    /// internal database `id`, `owner_id`, `bucket`, `purged_at`, and omits `object_key` for
    /// private uploads.
    pub fn to_view(&self) -> R2UploadView {
        let visibility = self
            .parsed_visibility()
            .unwrap_or(UploadVisibility::Private);
        let status = self.parsed_status().unwrap_or(UploadStatus::Deleted);
        let object_key = match visibility {
            UploadVisibility::Public => Some(self.object_key.clone()),
            UploadVisibility::Private => None,
        };
        R2UploadView {
            public_id: self.public_id.clone(),
            purpose: self.purpose.clone(),
            object_key,
            content_type: self.content_type.clone(),
            size_bytes: self.size_bytes,
            visibility,
            status,
            etag: self.etag.clone(),
            put_expires_at: self.put_expires_at,
            expires_at: self.expires_at,
            confirmed_at: self.confirmed_at,
        }
    }
}

/// Client-facing DTO for an upload record.
///
/// Omits internal database `id`, `owner_id`, `bucket`, `purged_at`, and omits `object_key` when
/// `visibility == UploadVisibility::Private` (both in JSON serialization and `Debug` output).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct R2UploadView {
    pub public_id: String,
    pub purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
    pub content_type: String,
    pub size_bytes: i64,
    pub visibility: UploadVisibility,
    pub status: UploadStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub put_expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<i64>,
}

impl From<&R2Upload> for R2UploadView {
    fn from(upload: &R2Upload) -> Self {
        upload.to_view()
    }
}

impl fmt::Debug for R2UploadView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let object_key_display: &dyn fmt::Debug = match self.visibility {
            UploadVisibility::Private => &"[REDACTED]",
            UploadVisibility::Public => &self.object_key,
        };
        f.debug_struct("R2UploadView")
            .field("public_id", &self.public_id)
            .field("purpose", &self.purpose)
            .field("object_key", object_key_display)
            .field("content_type", &self.content_type)
            .field("size_bytes", &self.size_bytes)
            .field("visibility", &self.visibility)
            .field("status", &self.status)
            .field("etag", &self.etag)
            .field("put_expires_at", &self.put_expires_at)
            .field("expires_at", &self.expires_at)
            .field("confirmed_at", &self.confirmed_at)
            .finish()
    }
}
