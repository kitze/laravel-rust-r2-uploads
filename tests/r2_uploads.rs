use laravel::foundation::ApplicationBuilder;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_r2_uploads::{
    CreatePresignedUpload, PresignMethod, R2Config, R2UploadError, R2UploadService,
    R2UploadsServiceProvider, UploadStatus, UploadVisibility, canonicalize_header_value,
    sign_header_delete_at, sign_header_head_at, sign_header_request_at, sign_presigned_get_at,
    sign_presigned_put_at, sign_presigned_url_at, validate_object_key, validate_purpose,
};
use serde_json::Value;
use url::Url;

const BASE_TS: i64 = 1_764_720_000; // 2025-12-03T00:00:00Z
const TEST_ACCESS_KEY: &str = "AKIA_TEST_ACCESS_KEY_999";
const TEST_SECRET_KEY: &str = "super_secret_r2_signing_key_do_not_leak";
const TEST_SESSION_TOKEN: &str = "IQoJb3JpZ2luX2VjEC0_secret_session_token";

struct TestEnvOpts<'a> {
    enabled: bool,
    allow_insecure: bool,
    endpoint: &'a str,
    bucket: &'a str,
    private_bucket: &'a str,
    public_base_url: Option<&'a str>,
    session_token: Option<&'a str>,
    allowed_types: &'a str,
    allow_active_public: bool,
    max_file_bytes: &'a str,
    pending_grace_secs: &'a str,
}

impl Default for TestEnvOpts<'_> {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_insecure: false,
            endpoint: "https://acct123.r2.cloudflarestorage.com",
            bucket: "example-public",
            private_bucket: "example-private",
            public_base_url: Some("https://media.example.com"),
            session_token: Some(TEST_SESSION_TOKEN),
            allowed_types: "image/png,image/jpeg,image/webp,image/gif",
            allow_active_public: false,
            max_file_bytes: "2097152",
            pending_grace_secs: "3600",
        }
    }
}

fn configure_with(opts: TestEnvOpts<'_>) -> ApplicationBuilder {
    let mut envs = vec![
        ("CACHE_STORE".to_owned(), "memory".to_owned()),
        ("DB_CONNECTION".to_owned(), "sqlite".to_owned()),
        ("DATABASE_URL".to_owned(), "sqlite::memory:".to_owned()),
        (
            "R2_UPLOADS_ENABLED".to_owned(),
            if opts.enabled { "true" } else { "false" }.to_owned(),
        ),
        ("R2_UPLOADS_ENDPOINT".to_owned(), opts.endpoint.to_owned()),
        ("R2_UPLOADS_BUCKET".to_owned(), opts.bucket.to_owned()),
        (
            "R2_UPLOADS_PRIVATE_BUCKET".to_owned(),
            opts.private_bucket.to_owned(),
        ),
        ("R2_UPLOADS_REGION".to_owned(), "auto".to_owned()),
        (
            "R2_UPLOADS_ACCESS_KEY_ID".to_owned(),
            TEST_ACCESS_KEY.to_owned(),
        ),
        (
            "R2_UPLOADS_SECRET_ACCESS_KEY".to_owned(),
            TEST_SECRET_KEY.to_owned(),
        ),
        (
            "R2_UPLOADS_PRESIGN_PUT_TTL_SECS".to_owned(),
            "300".to_owned(),
        ),
        (
            "R2_UPLOADS_PRESIGN_GET_TTL_SECS".to_owned(),
            "900".to_owned(),
        ),
        (
            "R2_UPLOADS_PENDING_GRACE_SECS".to_owned(),
            opts.pending_grace_secs.to_owned(),
        ),
        (
            "R2_UPLOADS_MAX_FILE_BYTES".to_owned(),
            opts.max_file_bytes.to_owned(),
        ),
        (
            "R2_UPLOADS_ALLOWED_CONTENT_TYPES".to_owned(),
            opts.allowed_types.to_owned(),
        ),
        (
            "R2_UPLOADS_ALLOW_ACTIVE_PUBLIC_TYPES".to_owned(),
            if opts.allow_active_public {
                "true"
            } else {
                "false"
            }
            .to_owned(),
        ),
        (
            "R2_UPLOADS_ALLOW_INSECURE_ENDPOINT".to_owned(),
            if opts.allow_insecure { "true" } else { "false" }.to_owned(),
        ),
    ];

    if let Some(base) = opts.public_base_url {
        envs.push(("R2_UPLOADS_PUBLIC_BASE_URL".to_owned(), base.to_owned()));
    }
    if let Some(tok) = opts.session_token {
        envs.push(("R2_UPLOADS_SESSION_TOKEN".to_owned(), tok.to_owned()));
    }

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(envs)
        .with_providers(|providers| {
            providers.add(R2UploadsServiceProvider);
        })
        .refresh_database()
}

fn create() -> Application {
    configure_with(TestEnvOpts::default()).create()
}

fn create_disabled() -> Application {
    configure_with(TestEnvOpts {
        enabled: false,
        ..Default::default()
    })
    .create()
}

fn create_missing_private_bucket() -> Application {
    configure_with(TestEnvOpts {
        private_bucket: "",
        public_base_url: Some("https://media.example.com"),
        ..Default::default()
    })
    .create()
}

fn create_same_private_bucket() -> Application {
    configure_with(TestEnvOpts {
        bucket: "example-public",
        private_bucket: "example-public",
        public_base_url: Some("https://media.example.com"),
        ..Default::default()
    })
    .create()
}

fn create_no_public_base() -> Application {
    configure_with(TestEnvOpts {
        private_bucket: "",
        public_base_url: None,
        ..Default::default()
    })
    .create()
}

fn create_with_active_types_blocked() -> Application {
    configure_with(TestEnvOpts {
        allowed_types: "image/png,image/svg+xml,text/html,application/xhtml+xml,text/javascript,application/javascript,application/xml,text/xml,application/atom+xml,text/xsl",
        allow_active_public: false,
        ..Default::default()
    })
    .create()
}

fn create_with_active_types_allowed() -> Application {
    configure_with(TestEnvOpts {
        allowed_types: "image/png,image/svg+xml",
        allow_active_public: true,
        ..Default::default()
    })
    .create()
}

fn create_invalid_endpoint_path() -> Application {
    configure_with(TestEnvOpts {
        endpoint: "https://acct123.r2.cloudflarestorage.com/example-public",
        ..Default::default()
    })
    .create()
}

fn create_oversize_max_bytes() -> Application {
    configure_with(TestEnvOpts {
        // 5 GiB + 1 byte
        max_file_bytes: "5368709121",
        ..Default::default()
    })
    .create()
}

fn aws_kat_config(session_token: Option<&str>) -> R2Config {
    let mut cfg = R2Config::new();
    cfg.enabled = true;
    cfg.endpoint = "https://s3.amazonaws.com".into();
    cfg.bucket = "examplebucket".into();
    cfg.region = "us-east-1".into();
    cfg.access_key_id = "AKIAIOSFODNN7EXAMPLE".into();
    cfg.secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into();
    cfg.session_token = session_token.map(str::to_owned);
    cfg
}

#[test]
fn sigv4_known_answer_vectors_session_token_disposition_and_whitespace() {
    // Official AWS S3 SigV4 credentials & timestamp: 2013-05-24T00:00:00Z = 1_369_353_600.
    const AWS_TS: i64 = 1_369_353_600;
    let cfg = aws_kat_config(None);

    // 1. Path-style presigned GET against fixed independently computed AWS SigV4 expected signature.
    let signed_get = sign_presigned_get_at(&cfg, "examplebucket", "test.txt", None, 86_400, AWS_TS)
        .expect("presign GET");
    assert_eq!(
        signed_get.signature,
        "733255ef022bec3f2a8701cd61d4b371f3f28c9f193a1f02279211d48d5193d7"
    );
    assert_eq!(signed_get.signed_headers, "host");

    // 2. Header-signed HEAD against fixed independently computed expected signature.
    let signed_head =
        sign_header_head_at(&cfg, "examplebucket", "test.txt", AWS_TS).expect("header-sign HEAD");
    assert_eq!(
        signed_head.signature,
        "4c35cdebfbfd71b5f1fe886703447d3f18c0ee03b67348361bac756716eaee32"
    );
    assert!(
        signed_head
            .authorization
            .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date")
    );
    assert_eq!(signed_head.security_token, None);

    // 3. Header-signed DELETE WITH session token against fixed independently computed expected signature.
    let cfg_sts = aws_kat_config(Some("IQoJb3JpZ2luX2VjEC0="));
    let signed_del = sign_header_delete_at(&cfg_sts, "examplebucket", "test.txt", AWS_TS)
        .expect("header-sign DELETE with session token");
    assert_eq!(
        signed_del.signature,
        "50e5a096204584f1f85984c3a3295839caaa80581f7f39184cc7331054e93ac4"
    );
    assert!(
        signed_del
            .authorization
            .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token")
    );
    assert_eq!(
        signed_del.security_token.as_deref(),
        Some("IQoJb3JpZ2luX2VjEC0=")
    );
    // Debug must redact authorization, signature, and session token.
    let del_dbg = format!("{signed_del:?}");
    assert!(!del_dbg.contains("IQoJb3JpZ2luX2VjEC0="));
    assert!(!del_dbg.contains(&signed_del.signature));

    // 4. Presigned GET with response-content-disposition AND X-Amz-Security-Token.
    let signed_disp = sign_presigned_get_at(
        &cfg_sts,
        "examplebucket",
        "dir/file name.png",
        Some("attachment; filename=\"photo.png\""),
        300,
        AWS_TS,
    )
    .expect("presign GET with disposition and token");
    let parsed = Url::parse(&signed_disp.url).expect("valid URL");
    assert_eq!(parsed.path(), "/examplebucket/dir/file%20name.png");
    let params: std::collections::BTreeMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        params.get("X-Amz-Security-Token").map(String::as_str),
        Some("IQoJb3JpZ2luX2VjEC0=")
    );
    assert_eq!(
        params
            .get("response-content-disposition")
            .map(String::as_str),
        Some("attachment; filename=\"photo.png\"")
    );

    // 5. Presigned PUT binds content-length;content-type;host and is deterministic.
    let put_a = sign_presigned_put_at(
        &cfg,
        "examplebucket",
        "avatars/2025/12/hero image.png",
        "image/png",
        2_048_000,
        300,
        BASE_TS,
    )
    .expect("presign PUT");
    let put_b = sign_presigned_put_at(
        &cfg,
        "examplebucket",
        "avatars/2025/12/hero image.png",
        "image/png",
        2_048_000,
        300,
        BASE_TS,
    )
    .expect("deterministic repeat");
    assert_eq!(put_a, put_b);
    assert_eq!(put_a.signed_headers, "content-length;content-type;host");

    // 6. Disallowed signing method combinations fail closed.
    assert!(matches!(
        sign_presigned_url_at(
            &cfg,
            PresignMethod::Delete,
            "a/b.png",
            None,
            None,
            60,
            BASE_TS
        ),
        Err(R2UploadError::InvalidInput(_))
    ));
    assert!(matches!(
        sign_header_request_at(&cfg, PresignMethod::Put, "a/b.png", BASE_TS),
        Err(R2UploadError::InvalidInput(_))
    ));

    // 7. Header whitespace normalization collapses internal runs.
    assert_eq!(
        canonicalize_header_value("  foo   bar\t\tbaz  "),
        "foo bar baz"
    );
}

#[test]
fn rejects_path_traversal_bad_purposes_endpoint_paths_and_redacts_config_debug() {
    // Object key validation rejects every path traversal / control char vector.
    assert!(validate_object_key("avatars/2025/12/ok.png").is_ok());
    assert!(validate_object_key("").is_err());
    assert!(validate_object_key("/leading/slash.png").is_err());
    assert!(validate_object_key("trailing/slash/").is_err());
    assert!(validate_object_key("../escape.png").is_err());
    assert!(validate_object_key("avatars/../escape.png").is_err());
    assert!(validate_object_key("avatars/./dot.png").is_err());
    assert!(validate_object_key("avatars//double.png").is_err());
    assert!(validate_object_key("avatars\\backslash.png").is_err());
    assert!(validate_object_key("avatars/nul\0byte.png").is_err());
    assert!(validate_object_key("avatars/ctrl\nline.png").is_err());

    // Purpose validation enforces [a-z0-9_-]{1,40}.
    assert!(validate_purpose("selfies_2026-v1").is_ok());
    assert!(validate_purpose("").is_err());
    assert!(validate_purpose("UPPER").is_err());
    assert!(validate_purpose("../etc").is_err());
    assert!(validate_purpose("a/b").is_err());
    assert!(validate_purpose(&"a".repeat(41)).is_err());

    // Endpoint TLS, loopback (including IPv6), and origin-only path rules (M10).
    let mut cfg = aws_kat_config(Some(TEST_SESSION_TOKEN));
    cfg.endpoint = "http://127.0.0.1:9000".into();
    cfg.allow_insecure_endpoint = false;
    assert!(cfg.validated_endpoint().is_err());

    cfg.allow_insecure_endpoint = true;
    assert!(cfg.validated_endpoint().is_ok());

    cfg.endpoint = "http://localhost:9000".into();
    assert!(cfg.validated_endpoint().is_ok());

    cfg.endpoint = "http://[::1]:9000".into();
    assert!(cfg.validated_endpoint().is_ok());

    // Non-loopback http:// is STILL rejected even with allow_insecure_endpoint=true.
    cfg.endpoint = "http://r2.example.com".into();
    assert!(cfg.validated_endpoint().is_err());

    // Non-empty path in R2_UPLOADS_ENDPOINT MUST be rejected (prevents /bucket/bucket/key).
    cfg.endpoint = "https://acct123.r2.cloudflarestorage.com/my-bucket".into();
    assert!(cfg.validated_endpoint().is_err());

    // Trailing single slash on origin is OK.
    cfg.endpoint = "https://acct123.r2.cloudflarestorage.com/".into();
    assert!(cfg.validated_endpoint().is_ok());

    // Bucket minimum length (3 chars) enforced.
    cfg.bucket = "ab".into();
    assert!(cfg.validated_bucket().is_err());
    cfg.bucket = "example-bucket".into();

    // Empty MIME allowlist rejected.
    cfg.allowed_content_types = "   ".into();
    assert!(cfg.validate_ready().is_err());
    cfg.allowed_content_types = "image/png".into();

    // Config Debug redacts keys, session token, AND embedded credentials/query in misconfigured URLs.
    cfg.endpoint = "https://baduser:badpass@acct123.r2.cloudflarestorage.com/?sig=secret123".into();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!dbg.contains("wJalrXUtnFEMI"));
    assert!(!dbg.contains(TEST_SESSION_TOKEN));
    assert!(!dbg.contains("badpass"));
    assert!(!dbg.contains("secret123"));
    assert!(dbg.contains("[REDACTED]"));
}

#[laravel::test(app = create_missing_private_bucket)]
async fn c1_refuses_private_upload_when_public_cdn_set_without_private_bucket(
    app: Application,
) -> laravel::Result<()> {
    let uploads = app.resolve::<R2UploadService>().await;

    // Default visibility is Private!
    let req = CreatePresignedUpload::new("user_1", "selfies", "image/webp", 4096);
    assert_eq!(req.visibility, UploadVisibility::Private);

    let err = uploads
        .create_presigned_upload(req)
        .await
        .expect_err("private upload without dedicated private bucket must fail");
    assert!(matches!(err, R2UploadError::PrivateBucketRequired));

    // Explicit Public upload succeeds on the public bucket.
    let pub_req = CreatePresignedUpload::new("user_1", "avatars", "image/png", 4096)
        .visibility(UploadVisibility::Public);
    let grant = uploads.create_presigned_upload(pub_req).await?;
    assert_eq!(grant.record().bucket, "example-public");
    assert!(grant.public_url.is_some());

    Ok(())
}

#[laravel::test(app = create_same_private_bucket)]
async fn c1_refuses_private_upload_when_private_bucket_equals_public_bucket(
    app: Application,
) -> laravel::Result<()> {
    let uploads = app.resolve::<R2UploadService>().await;
    let err = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_1",
            "selfies",
            "image/webp",
            4096,
        ))
        .await
        .expect_err("private_bucket == bucket with public_base_url must be refused");
    assert!(matches!(err, R2UploadError::PrivateBucketRequired));
    Ok(())
}

#[laravel::test(app = create_no_public_base)]
async fn private_uploads_succeed_without_private_bucket_when_no_public_cdn_configured(
    app: Application,
) -> laravel::Result<()> {
    let uploads = app.resolve::<R2UploadService>().await;
    let grant = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_1",
            "selfies",
            "image/webp",
            4096,
        ))
        .await?;
    assert_eq!(grant.record().bucket, "example-public");
    assert_eq!(grant.public_url, None);
    Ok(())
}

#[laravel::test(app = create)]
async fn c1_h1_verified_head_confirm_dto_redaction_and_uniform_not_found(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    // 1. Issue a Private upload (default visibility) -> lands in example-private bucket!
    let priv_req =
        CreatePresignedUpload::new("user_1", "selfies", "image/webp", 8192).expires_in_secs(600);
    let priv_grant = uploads.create_presigned_upload(priv_req).await?;
    assert_eq!(priv_grant.upload.visibility, UploadVisibility::Private);
    assert_eq!(priv_grant.upload.status, UploadStatus::Pending);
    assert_eq!(priv_grant.upload.object_key, None);
    assert_eq!(priv_grant.public_url, None);
    assert_eq!(priv_grant.record().bucket, "example-private");
    assert_eq!(priv_grant.upload.put_expires_at, BASE_TS + 300);
    assert_eq!(priv_grant.upload.expires_at, Some(BASE_TS + 600));
    assert!(
        priv_grant
            .upload_url
            .contains("/example-private/selfies/2025/12/")
    );

    // Serialized JSON DTO MUST omit internal DB id, owner_id, bucket, and private object_key!
    let json_val: Value = serde_json::to_value(&priv_grant).unwrap();
    let upload_obj = json_val.get("upload").unwrap().as_object().unwrap();
    assert!(!upload_obj.contains_key("id"));
    assert!(!upload_obj.contains_key("owner_id"));
    assert!(!upload_obj.contains_key("bucket"));
    assert!(!upload_obj.contains_key("purged_at"));
    assert!(!upload_obj.contains_key("object_key"));

    // Debug on private PresignedUpload MUST redact object_key, path, signature, and credentials!
    let priv_dbg = format!("{priv_grant:?}");
    assert!(!priv_dbg.contains(&priv_grant.record().object_key));
    assert!(!priv_dbg.contains("example-private"));
    assert!(!priv_dbg.contains(TEST_ACCESS_KEY));
    assert!(!priv_dbg.contains("X-Amz-Signature"));
    assert!(priv_dbg.contains("[REDACTED]"));

    // 2. Owner mismatch uniformly returns NotFound (no existence oracle)!
    assert!(matches!(
        uploads
            .verify_and_confirm_upload("attacker_99", &priv_grant.upload.public_id)
            .await,
        Err(R2UploadError::NotFound)
    ));
    assert!(matches!(
        uploads
            .confirm_upload_unchecked("attacker_99", &priv_grant.upload.public_id)
            .await,
        Err(R2UploadError::NotFound)
    ));
    assert!(matches!(
        uploads
            .presign_private_download("attacker_99", &priv_grant.upload.public_id)
            .await,
        Err(R2UploadError::NotFound)
    ));
    assert!(matches!(
        uploads
            .delete_record("attacker_99", &priv_grant.upload.public_id)
            .await,
        Err(R2UploadError::NotFound)
    ));
    assert!(
        uploads
            .find_for_owner("attacker_99", &priv_grant.upload.public_id)
            .await?
            .is_none()
    );

    // 3. H1: verify_and_confirm_upload checks remote HEAD -> 404 returns ObjectNotFound!
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response().status(404),
        );
        assert!(matches!(
            uploads
                .verify_and_confirm_upload("user_1", &priv_grant.upload.public_id)
                .await,
            Err(R2UploadError::ObjectNotFound)
        ));
    }

    // 4. H1: HEAD with mismatched Content-Length returns ObjectSizeMismatch!
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(200)
                .header("content-length", "1234")
                .header("etag", "\"wrongsize\""),
        );
        assert!(matches!(
            uploads
                .verify_and_confirm_upload("user_1", &priv_grant.upload.public_id)
                .await,
            Err(R2UploadError::ObjectSizeMismatch {
                expected_bytes: 8192,
                actual_bytes: 1234
            })
        ));
    }

    // 5. H1: HEAD transport failure returns Transport (not fabricated HTTP 502 status)!
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::failed_connection(),
        );
        assert!(matches!(
            uploads
                .verify_and_confirm_upload("user_1", &priv_grant.upload.public_id)
                .await,
            Err(R2UploadError::Transport {
                operation: "head_object"
            })
        ));
    }

    // 6. H1: HEAD 200 with exact Content-Length + ETag transitions pending -> confirmed!
    {
        let http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(200)
                .header("content-length", "8192")
                .header("etag", "\"deadbeef01\""),
        );
        let confirmed = uploads
            .verify_and_confirm_upload("user_1", &priv_grant.upload.public_id)
            .await?;
        assert_eq!(confirmed.parsed_status(), Some(UploadStatus::Confirmed));
        assert_eq!(confirmed.confirmed_at, Some(BASE_TS));
        assert_eq!(confirmed.etag.as_deref(), Some("\"deadbeef01\""));

        http.assert_sent(|req| {
            req.method() == "HEAD"
                && req.url().contains("/example-private/")
                && req.url().contains(&priv_grant.record().object_key)
                && req
                    .header("authorization")
                    .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 Credential="))
                && req.header("x-amz-date").is_some()
                && req.header("x-amz-content-sha256").is_some()
                && req.header("x-amz-security-token") == Some(TEST_SESSION_TOKEN)
        });

        // Re-confirming by the same owner is strictly idempotent (no second HEAD sent!).
        let confirmed_again = uploads
            .confirm_upload("user_1", &priv_grant.upload.public_id)
            .await?;
        assert_eq!(confirmed_again.etag.as_deref(), Some("\"deadbeef01\""));
        http.assert_sent_count(1);
    }

    // 7. Presigned private download with Content-Disposition=attachment signs against example-private
    //    and redacts private object_key in both JSON and Debug!
    let download = uploads
        .presign_private_download_with_disposition(
            "user_1",
            &priv_grant.upload.public_id,
            Some("attachment"),
        )
        .await?;
    assert_eq!(download.expires_in_secs, 600);
    assert!(download.download_url.contains("/example-private/"));
    assert!(
        download
            .download_url
            .contains("response-content-disposition=attachment")
    );
    assert!(download.download_url.contains("X-Amz-Security-Token="));
    assert_eq!(download.upload.object_key, None);

    let dl_json: Value = serde_json::to_value(&download).unwrap();
    let dl_obj = dl_json.get("upload").unwrap().as_object().unwrap();
    assert!(!dl_obj.contains_key("id"));
    assert!(!dl_obj.contains_key("owner_id"));
    assert!(!dl_obj.contains_key("object_key"));

    let dl_dbg = format!("{download:?}");
    assert!(!dl_dbg.contains(&priv_grant.record().object_key));
    assert!(!dl_dbg.contains(TEST_ACCESS_KEY));
    assert!(!dl_dbg.contains("X-Amz-Signature"));
    assert!(dl_dbg.contains("[REDACTED]"));

    // 8. Public upload lands in example-public, exposes public_url and object_key on DTO,
    //    and confirm_upload_unchecked is idempotent.
    let pub_req = CreatePresignedUpload::new("user_1", "avatars", "image/png", 4096)
        .visibility(UploadVisibility::Public);
    let pub_grant = uploads.create_presigned_upload(pub_req).await?;
    assert_eq!(pub_grant.record().bucket, "example-public");
    assert_eq!(
        pub_grant.upload.object_key.as_deref(),
        Some(pub_grant.record().object_key.as_str())
    );
    assert!(
        pub_grant
            .public_url
            .as_deref()
            .unwrap()
            .starts_with("https://media.example.com/avatars/2025/12/")
    );

    let pub_c1 = uploads
        .confirm_upload_unchecked("user_1", &pub_grant.upload.public_id)
        .await?;
    let pub_c2 = uploads
        .confirm_upload_unchecked("user_1", &pub_grant.upload.public_id)
        .await?;
    assert_eq!(pub_c1.parsed_status(), Some(UploadStatus::Confirmed));
    assert_eq!(pub_c1.confirmed_at, pub_c2.confirmed_at);

    // Disabled service rejects delete_remote_for with Disabled.
    let mut disabled_cfg = uploads.config().clone();
    disabled_cfg.enabled = false;
    let disabled_svc = R2UploadService::new(disabled_cfg)?;
    assert!(matches!(
        disabled_svc.delete_remote_for(&pub_c1).await,
        Err(R2UploadError::Disabled)
    ));

    Ok(())
}

#[laravel::test(app = create)]
async fn h2_h3_h4_grace_period_put_cap_race_safe_prune_and_durable_purge(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    // 1. expires_in_secs < 30s is rejected cleanly.
    assert!(matches!(
        uploads
            .create_presigned_upload(
                CreatePresignedUpload::new("user_1", "selfies", "image/webp", 1024)
                    .expires_in_secs(10)
            )
            .await,
        Err(R2UploadError::InvalidInput(_))
    ));

    // 2. expires_in_secs shorter than default put_ttl (300s) caps put_ttl cleanly (H2).
    let short_grant = uploads
        .create_presigned_upload(
            CreatePresignedUpload::new("user_1", "selfies", "image/webp", 1024)
                .expires_in_secs(120),
        )
        .await?;
    assert_eq!(short_grant.expires_in_secs, 120);
    assert_eq!(short_grant.upload.put_expires_at, BASE_TS + 120);
    assert_eq!(short_grant.upload.expires_at, Some(BASE_TS + 120));

    // 3. Create two permanent pending uploads: one will be confirmed late (inside grace), one abandoned.
    let late_confirm = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_1",
            "docs",
            "image/png",
            2048,
        ))
        .await?;
    let abandoned = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_2",
            "drafts",
            "image/jpeg",
            1024,
        ))
        .await?;
    // Also create a pending upload that user deletes immediately while PUT is still valid.
    let early_deleted = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_3",
            "temp",
            "image/png",
            1024,
        ))
        .await?;
    uploads
        .delete_record("user_3", &early_deleted.upload.public_id)
        .await?;

    // At BASE_TS + 10: early_deleted has put_expires_at = BASE_TS + 300 (PUT still valid!).
    // list_unpurged_deletions MUST NOT return it yet (prevents delete-then-PUT orphan, H2).
    app.travel_to(Timestamp::from_second(BASE_TS + 10).unwrap());
    assert!(uploads.list_unpurged_deletions(100).await?.is_empty());

    // At BASE_TS + 305:
    // - short_grant expired at BASE_TS + 120 -> pruned!
    // - late_confirm & abandoned put_expires_at = BASE_TS + 300, STILL inside 3600s grace -> NOT pruned (H4)!
    // - early_deleted put_expires_at = BASE_TS + 300 <= now -> NOW ready for durable purge!
    app.travel_to(Timestamp::from_second(BASE_TS + 305).unwrap());
    let pruned_1 = uploads.prune_expired(100).await?;
    assert_eq!(pruned_1.len(), 1);
    assert_eq!(pruned_1[0].public_id, short_grant.upload.public_id);

    // Late client confirms cleanly inside the grace window!
    let confirmed_late = uploads
        .confirm_upload_unchecked("user_1", &late_confirm.upload.public_id)
        .await?;
    assert_eq!(
        confirmed_late.parsed_status(),
        Some(UploadStatus::Confirmed)
    );

    // Unpurged deletions now include short_grant AND early_deleted (both have put_expires_at <= now).
    let unpurged = uploads.list_unpurged_deletions(100).await?;
    assert_eq!(unpurged.len(), 2);

    // M1: delete_remote_for MUST REJECT HTTP 404 (NoSuchBucket / wrong endpoint)!
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response().status(404),
        );
        assert!(matches!(
            uploads.delete_remote_for(&unpurged[0]).await,
            Err(R2UploadError::RemoteError {
                operation: "delete_object",
                status: 404
            })
        ));
    }

    // Because mark_purged wasn't called after the failure, BOTH rows are still returned for retry (H3)!
    assert_eq!(uploads.list_unpurged_deletions(100).await?.len(), 2);

    // Now simulate successful 204 DELETE + mark_purged.
    {
        let http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response().status(204),
        );
        for row in &unpurged {
            uploads.delete_remote_for(row).await?;
            assert!(uploads.mark_purged(&row.public_id).await?);
            // Second mark_purged is a no-op returning false.
            assert!(!uploads.mark_purged(&row.public_id).await?);
        }
        http.assert_sent_count(2);
    }
    assert!(uploads.list_unpurged_deletions(100).await?.is_empty());

    // Advance past put_expires_at (300) + pending_grace_secs (3600) = 3900:
    // - abandoned pending upload IS pruned!
    // - confirmed_late (permanent confirmed upload) is NEVER pruned!
    app.travel_to(Timestamp::from_second(BASE_TS + 3901).unwrap());
    let pruned_2 = uploads.prune_expired(100).await?;
    assert_eq!(pruned_2.len(), 1);
    assert_eq!(pruned_2[0].public_id, abandoned.upload.public_id);

    let still_confirmed = uploads
        .find_for_owner("user_1", &late_confirm.upload.public_id)
        .await?
        .unwrap();
    assert_eq!(
        still_confirmed.parsed_status(),
        Some(UploadStatus::Confirmed)
    );

    // Bounded batch limit test: create 5 short-lived uploads and prune in batches of 2.
    let t_batch = BASE_TS + 4000;
    app.travel_to(Timestamp::from_second(t_batch).unwrap());
    for _ in 0..5 {
        uploads
            .create_presigned_upload(
                CreatePresignedUpload::new("user_batch", "tmp", "image/png", 512)
                    .expires_in_secs(60),
            )
            .await?;
    }
    app.travel_to(Timestamp::from_second(t_batch + 61).unwrap());
    assert_eq!(uploads.prune_expired(2).await?.len(), 2);
    assert_eq!(uploads.prune_expired(2).await?.len(), 2);
    assert_eq!(uploads.prune_expired(2).await?.len(), 1);
    assert_eq!(uploads.prune_expired(2).await?.len(), 0);

    Ok(())
}

#[laravel::test(app = create_with_active_types_blocked)]
async fn m6_denies_active_script_capable_types_for_public_uploads_by_default(
    app: Application,
) -> laravel::Result<()> {
    let uploads = app.resolve::<R2UploadService>().await;

    for active_mime in [
        "image/svg+xml",
        "text/html",
        "application/xhtml+xml",
        "text/javascript",
        "application/javascript",
        "application/xml",
        "text/xml",
        "application/atom+xml",
        "text/xsl",
    ] {
        let req = CreatePresignedUpload::new("user_1", "assets", active_mime, 1024)
            .visibility(UploadVisibility::Public);
        assert!(
            matches!(
                uploads.create_presigned_upload(req).await,
                Err(R2UploadError::DisallowedContentType(_))
            ),
            "expected Public upload of '{active_mime}' to be denied by default"
        );
    }

    // is_active_content_type matches case-insensitively across XML/+xml families while keeping safe types allowed.
    for active in [
        "IMAGE/SVG+XML",
        "Text/XML; charset=utf-8",
        "Application/XML",
        "application/rss+xml",
        "application/mathml+xml",
        "TEXT/XSL",
    ] {
        assert!(
            laravel_rust_r2_uploads::is_active_content_type(active),
            "expected '{active}' to be classified as active content"
        );
    }
    for passive in ["image/png", "image/webp", "application/json", "application/pdf", "text/plain"] {
        assert!(
            !laravel_rust_r2_uploads::is_active_content_type(passive),
            "expected '{passive}' not to be classified as active content"
        );
    }

    // Private uploads of allowed XML/SVG types succeed since they live in the isolated private bucket.
    let priv_xml = CreatePresignedUpload::new("user_1", "feeds", "application/xml", 1024)
        .visibility(UploadVisibility::Private);
    assert!(uploads.create_presigned_upload(priv_xml).await.is_ok());

    // Private uploads of allowed types (like SVG) succeed since they live in the private bucket.
    let priv_svg = CreatePresignedUpload::new("user_1", "vectors", "image/svg+xml", 1024)
        .visibility(UploadVisibility::Private);
    assert!(uploads.create_presigned_upload(priv_svg).await.is_ok());

    // DisallowedContentType sanitizes control chars and truncates huge untrusted MIME input.
    let nasty_mime = format!("text/html\r\n<script>{}", "x".repeat(200));
    let err = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_1", "assets", nasty_mime, 1024,
        ))
        .await
        .unwrap_err();
    match err {
        R2UploadError::DisallowedContentType(sanitized) => {
            assert!(sanitized.len() <= 64);
            assert!(!sanitized.contains('\r') && !sanitized.contains('\n'));
        }
        other => panic!("expected DisallowedContentType, got {other:?}"),
    }

    Ok(())
}

#[laravel::test(app = create_with_active_types_allowed)]
async fn m6_allows_active_public_types_when_explicitly_opted_in(
    app: Application,
) -> laravel::Result<()> {
    let uploads = app.resolve::<R2UploadService>().await;
    let pub_svg = CreatePresignedUpload::new("user_1", "icons", "image/svg+xml", 1024)
        .visibility(UploadVisibility::Public);
    assert!(uploads.create_presigned_upload(pub_svg).await.is_ok());
    Ok(())
}

#[laravel::test(app = create)]
async fn rejects_whitespace_ids_and_supports_owner_pagination_and_pending_counts(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    // Leading/trailing whitespace in owner_id or public_id MUST be rejected (not trimmed).
    assert!(matches!(
        uploads
            .create_presigned_upload(CreatePresignedUpload::new(
                " user_1 ",
                "avatars",
                "image/png",
                1024
            ))
            .await,
        Err(R2UploadError::InvalidInput(_))
    ));
    assert!(matches!(
        uploads.find_for_owner("user_1", " upl_123 ").await,
        Err(R2UploadError::InvalidInput(_))
    ));

    // Create 3 uploads for user_9, delete 1, confirm 1, leave 1 pending.
    let u1 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("user_9", "a", "image/png", 100))
        .await?;
    let u2 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("user_9", "b", "image/png", 200))
        .await?;
    let _u3 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("user_9", "c", "image/png", 300))
        .await?;

    assert_eq!(uploads.count_pending_for_owner("user_9").await?, 3);
    uploads
        .confirm_upload_unchecked("user_9", &u1.upload.public_id)
        .await?;
    uploads
        .delete_record("user_9", &u2.upload.public_id)
        .await?;

    assert_eq!(uploads.count_pending_for_owner("user_9").await?, 1);
    // list_for_owner excludes deleted rows!
    let active = uploads.list_for_owner("user_9").await?;
    assert_eq!(active.len(), 2);
    let page1 = uploads.list_for_owner_paginated("user_9", 1, 0).await?;
    let page2 = uploads.list_for_owner_paginated("user_9", 1, 1).await?;
    assert_eq!(page1.len(), 1);
    assert_eq!(page2.len(), 1);
    assert_ne!(page1[0].public_id, page2[0].public_id);

    Ok(())
}

#[laravel::test(app = create_disabled)]
async fn disabled_service_fails_closed(app: Application) -> laravel::Result<()> {
    let uploads = app.resolve::<R2UploadService>().await;
    assert!(!uploads.is_enabled());

    assert!(matches!(
        uploads
            .create_presigned_upload(CreatePresignedUpload::new(
                "user_1",
                "avatars",
                "image/png",
                1024,
            ))
            .await,
        Err(R2UploadError::Disabled)
    ));
    assert!(matches!(
        uploads
            .verify_and_confirm_upload("user_1", "upl_fake_123")
            .await,
        Err(R2UploadError::Disabled)
    ));
    assert!(matches!(
        uploads
            .presign_private_download("user_1", "upl_fake_123")
            .await,
        Err(R2UploadError::Disabled)
    ));

    Ok(())
}

#[laravel::test(app = create_invalid_endpoint_path)]
async fn invalid_endpoint_with_path_fails_singleton_resolution(
    _app: Application,
) -> laravel::Result<()> {
    let err = laravel::container::resolve::<R2UploadService>()
        .await
        .expect_err("R2_UPLOADS_ENDPOINT with path must fail singleton resolution when enabled");
    assert!(err.to_string().contains("origin-only"));
    Ok(())
}

#[laravel::test(app = create_oversize_max_bytes)]
async fn invalid_max_file_bytes_over_5gib_fails_singleton_resolution(
    _app: Application,
) -> laravel::Result<()> {
    let err = laravel::container::resolve::<R2UploadService>()
        .await
        .expect_err("R2_UPLOADS_MAX_FILE_BYTES > 5 GiB must fail singleton resolution");
    assert!(err.to_string().contains("R2_UPLOADS_MAX_FILE_BYTES"));
    Ok(())
}

#[laravel::test(app = create)]
async fn concurrent_confirm_vs_prune_and_db_check_constraints(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    let grant = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "user_race",
            "docs",
            "image/png",
            2048,
        ))
        .await?;

    // Advance exactly past put_expires_at (300) + pending_grace_secs (3600) so both confirm and prune compete.
    app.travel_to(Timestamp::from_second(BASE_TS + 3901).unwrap());
    let (confirm_res, prune_res) = tokio::join!(
        uploads.confirm_upload_unchecked("user_race", &grant.upload.public_id),
        uploads.prune_expired(100),
    );
    let pruned = prune_res?;
    let pruned_contains = pruned.iter().any(|u| u.public_id == grant.upload.public_id);
    let final_row = uploads
        .find_for_owner("user_race", &grant.upload.public_id)
        .await?
        .unwrap();

    match confirm_res {
        Ok(_) => {
            // Confirm won: row MUST remain confirmed and MUST NOT appear in pruned!
            assert!(!pruned_contains, "confirmed upload must never be pruned");
            assert_eq!(final_row.parsed_status(), Some(UploadStatus::Confirmed));
        }
        Err(R2UploadError::InvalidState(_)) => {
            // Prune won first: row MUST be deleted and appear in pruned!
            assert!(pruned_contains);
            assert_eq!(final_row.parsed_status(), Some(UploadStatus::Deleted));
        }
        other => panic!("unexpected confirm outcome in race: {other:?}"),
    }

    // DB CHECK constraints reject corrupt direct writes (size_bytes <= 0 or invalid visibility).
    let now = Timestamp::from_second(BASE_TS).unwrap();
    let bad_size = laravel::db::query!(
        "INSERT INTO r2_uploads (public_id, owner_id, bucket, purpose, object_key, content_type, size_bytes, visibility, status, put_expires_at, created_at, updated_at)
         VALUES ('upl_bad_1', 'u1', 'b1', 'p', 'p/2025/12/a.png', 'image/png', 0, 'private', 'pending', 1000, {now}, {now})"
    )
    .insert()
    .await;
    assert!(
        bad_size.is_err(),
        "CHECK constraint must reject size_bytes = 0"
    );

    let bad_vis = laravel::db::query!(
        "INSERT INTO r2_uploads (public_id, owner_id, bucket, purpose, object_key, content_type, size_bytes, visibility, status, put_expires_at, created_at, updated_at)
         VALUES ('upl_bad_2', 'u1', 'b1', 'p', 'p/2025/12/b.png', 'image/png', 10, 'secret', 'pending', 1000, {now}, {now})"
    )
    .insert()
    .await;
    assert!(
        bad_vis.is_err(),
        "CHECK constraint must reject invalid visibility"
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn direct_sigv4_put_object_bytes_and_sponsor_artwork_upload(
    app: Application,
) -> laravel::Result<()> {
    use laravel_rust_r2_uploads::{
        ARTWORK_CACHE_CONTROL, ArtworkFormat, detect_artwork_format, is_own_artwork_url,
        put_r2_object_bytes, sponsor_artwork_key,
    };

    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    let webp = b"RIFF\x00\x00\x00\x00WEBP\x01\x02\x03\x04";
    assert_eq!(detect_artwork_format(webp), Some(ArtworkFormat::Webp));
    let expected_key = sponsor_artwork_key("kitze.io:sp_1", webp, ArtworkFormat::Webp);

    // 1. upload_sponsor_artwork sends SigV4 PUT with immutable Cache-Control and exact body.
    {
        let http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(200)
                .header("etag", "\"etag-webp-1\""),
        );

        let result = uploads
            .upload_sponsor_artwork("kitze.io:sp_1", webp)
            .await?;
        assert_eq!(result.bucket, "example-public");
        assert_eq!(result.key, expected_key);
        assert_eq!(result.content_type, "image/webp");
        assert_eq!(result.size_bytes, webp.len() as u64);
        assert_eq!(result.etag.as_deref(), Some("\"etag-webp-1\""));
        let public_url = result.public_url.as_deref().unwrap();
        assert_eq!(
            public_url,
            format!("https://media.example.com/{expected_key}")
        );
        assert!(is_own_artwork_url(
            public_url,
            Some("https://media.example.com")
        ));

        http.assert_sent(|req| {
            req.method() == laravel::http::Method::PUT
                && req.url()
                    == format!(
                        "https://acct123.r2.cloudflarestorage.com/example-public/{expected_key}"
                    )
                && req.body() == webp
                && req.header("content-type") == Some("image/webp")
                && req.header("cache-control") == Some(ARTWORK_CACHE_CONTROL)
                && req.header("x-amz-date") == Some("20251203T000000Z")
                && req.header("x-amz-content-sha256")
                    == Some("4eed87ecd90a4098e233e620e164b1d3b7f787d4dedda665141721ed84cd4443")
                && req.header("x-amz-security-token") == Some(TEST_SESSION_TOKEN)
                && req
                    .header("authorization")
                    .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 Credential="))
        });
    }

    // 2. Invalid artwork bytes (SVG) rejected before making any network call.
    assert!(matches!(
        uploads
            .upload_sponsor_artwork("kitze.io:sp_1", b"<svg onload=alert(1)>")
            .await,
        Err(R2UploadError::InvalidInput(_))
    ));

    // 3. Standalone put_r2_object_bytes works with an R2Config directly and surfaces non-2xx errors.
    {
        let mut standalone_cfg = uploads.config().clone();
        standalone_cfg.enabled = false; // standalone helper checks validate_ready(), not enabled flag.
        let http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response().status(200),
        );
        let res = put_r2_object_bytes(
            &standalone_cfg,
            "static/hello.txt",
            b"hello r2",
            "text/plain",
            None,
        )
        .await?;
        assert_eq!(res.key, "static/hello.txt");
        assert_eq!(
            res.public_url.as_deref(),
            Some("https://media.example.com/static/hello.txt")
        );
        http.assert_sent(|req| {
            req.method() == laravel::http::Method::PUT
                && req.body() == b"hello r2"
                && req.header("cache-control").is_none()
        });
    }

    // 4. Non-2xx status from R2 returns RemoteError { operation: "put_object", status }.
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response().status(403),
        );
        assert!(matches!(
            uploads
                .put_object_bytes("sponsors/test.webp", webp, "image/webp", None)
                .await,
            Err(R2UploadError::RemoteError {
                operation: "put_object",
                status: 403
            })
        ));
    }

    // 5. Disabled service fails closed with Disabled.
    let mut disabled_cfg = uploads.config().clone();
    disabled_cfg.enabled = false;
    let disabled_svc = R2UploadService::new(disabled_cfg)?;
    assert!(matches!(
        disabled_svc
            .put_object_bytes("sponsors/test.webp", webp, "image/webp", None)
            .await,
        Err(R2UploadError::Disabled)
    ));
    assert!(matches!(
        disabled_svc
            .upload_sponsor_artwork("kitze.io:sp_1", webp)
            .await,
        Err(R2UploadError::Disabled)
    ));

    Ok(())
}

fn create_parameterized_mime_app() -> Application {
    configure_with(TestEnvOpts {
        allowed_types: "text/plain; charset=utf-8,application/json; charset=UTF-8,multipart/form-data; boundary=AaB03x,image/jpeg; foo=Bar",
        ..Default::default()
    })
    .create()
}

#[laravel::test(app = create_parameterized_mime_app)]
async fn parameterized_mimes_preserve_param_value_case_and_resolve_extensions(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    let txt = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "u1",
            "docs",
            "TEXT/PLAIN; Charset=utf-8",
            128,
        ))
        .await?;
    assert_eq!(txt.upload.content_type, "text/plain; charset=utf-8");
    assert!(txt.record().object_key.ends_with(".txt"));

    let json_up = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "u1",
            "docs",
            "Application/JSON; CHARSET=UTF-8",
            128,
        ))
        .await?;
    assert_eq!(json_up.upload.content_type, "application/json; charset=UTF-8");
    assert!(json_up.record().object_key.ends_with(".json"));

    let jpg = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "u1",
            "pics",
            "Image/JPEG; FOO=Bar",
            128,
        ))
        .await?;
    assert!(jpg.record().object_key.ends_with(".jpg"));

    // Case-sensitive multipart boundary parameter value is preserved and enforced.
    let mp_ok = uploads
        .create_presigned_upload(CreatePresignedUpload::new(
            "u1",
            "forms",
            "MULTIPART/FORM-DATA; Boundary=AaB03x",
            128,
        ))
        .await?;
    assert_eq!(
        mp_ok.upload.content_type,
        "multipart/form-data; boundary=AaB03x"
    );
    assert!(
        uploads
            .create_presigned_upload(CreatePresignedUpload::new(
                "u1",
                "forms",
                "multipart/form-data; boundary=aab03x",
                128,
            ))
            .await
            .is_err()
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn purge_queue_avoids_starvation_rejects_delete_markers_and_handles_etag_and_owned_put(
    app: Application,
) -> laravel::Result<()> {
    use laravel_rust_r2_uploads::put_r2_object_owned;

    app.travel_to(Timestamp::from_second(BASE_TS).unwrap());
    let uploads = app.resolve::<R2UploadService>().await;

    // 1. Create 3 uploads, delete all 3, advance past put_expires_at.
    let g1 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("u1", "a", "image/png", 100))
        .await?;
    let g2 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("u1", "b", "image/png", 100))
        .await?;
    let g3 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("u1", "c", "image/png", 100))
        .await?;
    for g in [&g1, &g2, &g3] {
        uploads.delete_record("u1", &g.upload.public_id).await?;
    }

    app.travel_to(Timestamp::from_second(BASE_TS + 310).unwrap());

    // Batch size 2: first two fail persistently; cursor pagination AND defer_purge_retry both reach g3!
    let page1 = uploads.list_unpurged_deletions_after(0, 2).await?;
    assert_eq!(page1.len(), 2);
    let page2 = uploads
        .list_unpurged_deletions_after(page1.last().unwrap().id, 2)
        .await?;
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].public_id, g3.upload.public_id);

    // Deferring g1 and g2 rotates g3 to the front of list_unpurged_deletions(2)!
    app.travel_to(Timestamp::from_second(BASE_TS + 320).unwrap());
    assert!(uploads.defer_purge_retry(&g1.upload.public_id).await?);
    assert!(uploads.defer_purge_retry(&g2.upload.public_id).await?);
    let next_batch = uploads.list_unpurged_deletions(2).await?;
    assert_eq!(next_batch[0].public_id, g3.upload.public_id);

    // 2. delete_remote_for rejects versioned-bucket delete markers (x-amz-delete-marker: true).
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(204)
                .header("x-amz-delete-marker", "true"),
        );
        assert!(matches!(
            uploads.delete_remote_for(&next_batch[0]).await,
            Err(R2UploadError::InvalidState(_))
        ));
    }

    // 3. ETag boundaries: 128 bytes preserved verbatim; 129 bytes dropped (never silently truncated).
    let etag_128 = format!("\"{}\"", "a".repeat(126));
    let etag_129 = format!("\"{}\"", "b".repeat(127));
    assert_eq!(etag_128.len(), 128);
    assert_eq!(etag_129.len(), 129);

    let h128 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("u2", "e", "image/png", 50))
        .await?;
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(200)
                .header("content-length", "50")
                .header("etag", &etag_128),
        );
        let confirmed = uploads
            .verify_and_confirm_upload("u2", &h128.upload.public_id)
            .await?;
        assert_eq!(confirmed.etag.as_deref(), Some(etag_128.as_str()));
    }

    let h129 = uploads
        .create_presigned_upload(CreatePresignedUpload::new("u2", "e", "image/png", 50))
        .await?;
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(200)
                .header("content-length", "50")
                .header("etag", &etag_129),
        );
        let confirmed = uploads
            .verify_and_confirm_upload("u2", &h129.upload.public_id)
            .await?;
        assert_eq!(confirmed.etag, None);
    }

    // 4. Owned PUT handles large payloads (>256 KiB offload) and identical 128/129 ETag boundaries,
    //    and timeout scales above 15s for large uploads.
    let mut cfg = uploads.config().clone();
    assert!(cfg.effective_put_timeout_secs_for_size(512 * 1024 * 1024) >= 512);
    cfg.put_timeout_secs = 120;
    assert_eq!(cfg.effective_put_timeout_secs_for_size(1024), 120);

    let big_payload = vec![0xABu8; 300 * 1024];
    {
        let _http = client::fake().with(
            "https://acct123.r2.cloudflarestorage.com/*",
            client::response()
                .status(200)
                .header("etag", &etag_129),
        );
        let res = put_r2_object_owned(
            &cfg,
            "large/blob.bin",
            big_payload,
            "application/octet-stream",
            None,
        )
        .await?;
        assert_eq!(res.size_bytes, 300 * 1024);
        assert_eq!(res.etag, None);
    }

    // 5. Purge settlement buffer delays purge eligibility beyond put_expires_at.
    let mut settled_cfg = uploads.config().clone();
    settled_cfg.purge_settlement_secs = 120;
    let settled_svc = R2UploadService::new(settled_cfg)?;
    app.travel_to(Timestamp::from_second(BASE_TS + 350).unwrap());
    // g1/g2/g3 had put_expires_at = BASE_TS + 300; with 120s settlement they are ineligible at +350
    assert!(settled_svc.list_unpurged_deletions(10).await?.is_empty());
    app.travel_to(Timestamp::from_second(BASE_TS + 425).unwrap());
    assert_eq!(settled_svc.list_unpurged_deletions(10).await?.len(), 3);

    Ok(())
}
