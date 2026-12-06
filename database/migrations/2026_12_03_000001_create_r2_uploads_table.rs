use laravel::db::{AnyTransaction, Driver, col};

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // MySQL/MariaDB utf8mb4 InnoDB unique index keys cap at 3072 bytes (<= 768 chars);
    // generated keys are <= 86 ASCII bytes, so 512 keeps uniqueness portable across all drivers.
    let object_key_len = if matches!(tx.driver(), Driver::Postgres | Driver::Sqlite) {
        1024
    } else {
        512
    };

    tx.schema()
        .create("r2_uploads", |table| {
            table.id();
            table.string("public_id").length(64).unique();
            table.string("owner_id").length(128);
            table.string("bucket").length(64);
            table.string("purpose").length(64);
            table.string("object_key").length(object_key_len).unique();
            table.string("content_type").length(128);
            table.big_integer("size_bytes");
            table.string("visibility").length(16);
            table.string("status").length(16);
            table.string("etag").length(128).nullable();
            table.big_integer("put_expires_at");
            table.big_integer("expires_at").nullable();
            table.big_integer("confirmed_at").nullable();
            table.big_integer("purged_at").nullable();
            table.timestamps();

            table
                .index(["owner_id", "status"])
                .name("r2_uploads_owner_status_idx");
            table
                .index(["owner_id", "created_at"])
                .name("r2_uploads_owner_created_idx");
            table
                .index(["status", "expires_at"])
                .name("r2_uploads_status_expires_idx");
            table
                .index(["status", "put_expires_at"])
                .name("r2_uploads_status_put_expires_idx");
            table
                .index(["status", "purged_at", "put_expires_at"])
                .name("r2_uploads_unpurged_idx");

            table.check(
                "r2_uploads_visibility_check",
                col("visibility").is_in(["public", "private"]),
            );
            table.check(
                "r2_uploads_status_check",
                col("status").is_in(["pending", "confirmed", "deleted"]),
            );
            table.check("r2_uploads_size_check", col("size_bytes").gt(0));
            table.check("r2_uploads_put_expires_check", col("put_expires_at").gt(0));
        })
        .await
}
