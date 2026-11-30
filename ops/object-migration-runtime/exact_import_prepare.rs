//! Reviewed synthetic raw-object preparation. Never publishes a discoverable root or writes SQL.
use super::*;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authorization {
    intent_id: Uuid,
    scope_sha256: String,
    plan_sha256: String,
    not_before_db_ms: i64,
    expires_at_db_ms: i64,
    synthetic_only: bool,
    allow_target_tenant_cas_write: bool,
    allow_target_run_staging_write: bool,
    max_total_decoded_bytes: u64,
}

fn validate_authorization(auth: &Authorization, scope: &[u8], plan: &[u8], now: i64) -> Result<()> {
    if !auth.synthetic_only
        || !auth.allow_target_tenant_cas_write
        || !auth.allow_target_run_staging_write
        || auth.scope_sha256 != sha(scope)
        || auth.plan_sha256 != sha(plan)
        || now < auth.not_before_db_ms
        || now >= auth.expires_at_db_ms
        || auth.max_total_decoded_bytes == 0
    {
        return Err("REVIEWED_SYNTHETIC_OBJECT_AUTHORIZATION_REQUIRED".into());
    }
    Ok(())
}

fn persist_new(path: &std::path::Path, value: &serde_json::Value) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}

async fn db_now(pool: &PgPool) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)")
            .fetch_one(pool)
            .await?,
    )
}

async fn copy_raw(
    scope: &Scope,
    source: &ArchiveStore,
    target: &ArchiveStore,
    expected: &memeloop_token_center::archive::CasArchiveObject,
    intent: Uuid,
    side: &str,
) -> Result<serde_json::Value> {
    authorize_reference(scope, expected)?;
    let mut input = source.open_stream(&expected.object_locator, None).await?;
    let mut writer = target
        .start_compressed_writer(&format!(
            "tenants/{}/exact-import-staging/{intent}/{side}",
            scope.tenant_id
        ))
        .await?;
    let mut digest = blake3::Hasher::new();
    let mut sha256 = Sha256::new();
    let mut length = 0_u64;
    while let Some(chunk) = input.stream.next().await {
        let chunk = chunk?;
        length = length
            .checked_add(chunk.len() as u64)
            .ok_or("source length overflow")?;
        if length > expected.size_bytes {
            return Err("SOURCE_OBJECT_CHANGED".into());
        }
        digest.update(&chunk);
        sha256.update(&chunk);
        writer.write(chunk).await?;
    }
    let staged = writer.finish_staged().await?;
    if length != expected.size_bytes
        || digest.finalize().to_hex().as_str() != expected.blake3_digest
    {
        return Err("SOURCE_OBJECT_CHANGED".into());
    }
    let object = target
        .promote_staged_text_to_cas(scope.tenant_id, &staged)
        .await?;
    if object.size_bytes != expected.size_bytes || object.blake3_digest != expected.blake3_digest {
        return Err("TARGET_OBJECT_CONTENT_MISMATCH".into());
    }
    // Read back the actual target reference, never the source locator or backend.
    let mut output = target.open_stream(&object.object_locator, None).await?;
    let mut actual_sha = Sha256::new();
    let mut actual_len = 0_u64;
    while let Some(chunk) = output.stream.next().await {
        let chunk = chunk?;
        actual_len = actual_len
            .checked_add(chunk.len() as u64)
            .ok_or("target length overflow")?;
        if actual_len > length {
            return Err("TARGET_OBJECT_CONTENT_MISMATCH".into());
        }
        actual_sha.update(&chunk);
    }
    let expected_sha = format!("{:x}", sha256.finalize());
    if actual_len != length || format!("{:x}", actual_sha.finalize()) != expected_sha {
        return Err("TARGET_OBJECT_CONTENT_MISMATCH".into());
    }
    Ok(
        serde_json::json!({"side":side,"source":expected,"target":object,"decoded_sha256":expected_sha,"decoded_bytes":length}),
    )
}

pub(super) async fn prepare_verified(
    scope: &Scope,
    scope_bytes: &[u8],
    reviewed_bytes: &[u8],
    auth: &Authorization,
    source: &PgPool,
    target: &PgPool,
    source_archive: &ArchiveStore,
    target_archive: &ArchiveStore,
    output: &std::path::Path,
) -> Result<()> {
    validate_scope(scope)?;
    validate_authorization(auth, scope_bytes, reviewed_bytes, db_now(target).await?)?;
    if scope.requests.len() != 1 {
        return Err("FIRST_OBJECT_PREPARE_REQUIRES_ONE_EXACT_REQUEST".into());
    }
    let reviewed: serde_json::Value = serde_json::from_slice(reviewed_bytes)?;
    let current = verified_plan(scope, scope_bytes, source, target, source_archive).await?;
    if current != reviewed {
        return Err("REVIEWED_PLAN_CHANGED".into());
    }
    let item = &current["ordered_items"][0];
    if item["source_complete"] != true
        || item["source_business_terminal"] != true
        || item["financial_authority"] != "settled_reservation_and_single_usage_ledger"
        || item["target_existing_identity_classification"] != "absent"
    {
        return Err("COMPLETE_SETTLED_SOURCE_AND_ABSENT_TARGET_REQUIRED".into());
    }
    let exact = &scope.requests[0];
    let expected = memeloop_token_center::archive::SemanticPublication {
        format_version: 2,
        tenant_id: scope.tenant_id,
        request_id: exact.request_id,
        revision: exact.revision,
        projection_version: exact.projection_version,
        manifest: exact.manifest.clone(),
    };
    let (_, manifest) = source_archive
        .semantic_archive_authority_at_publication(&expected, &exact.leaf)
        .await?;
    let request = manifest
        .raw_sources
        .request
        .as_ref()
        .ok_or("request source missing")?;
    let response = manifest
        .raw_sources
        .response
        .as_ref()
        .ok_or("response source missing")?;
    authorize_reference(scope, request)?;
    authorize_reference(scope, response)?;
    let total = request
        .size_bytes
        .checked_add(response.size_bytes)
        .ok_or("source length overflow")?;
    if total > auth.max_total_decoded_bytes {
        return Err("REVIEWED_OBJECT_BUDGET_EXCEEDED".into());
    }
    // Intent is immutable and reserved before any target write. Existing/unknown
    // intent never resumes automatically, even if its final receipt is absent.
    if output.exists() {
        return Err("EXISTING_OBJECT_RECEIPT_RECONCILIATION_REQUIRED".into());
    }
    let intent_path = output.with_extension("intent.json");
    persist_new(
        &intent_path,
        &serde_json::json!({"kind":"exact_import_raw_object_intent","authorization":auth,"scope_sha256":sha(scope_bytes),"plan_sha256":sha(reviewed_bytes),"publication":expected,"state":"reserved_not_published"}),
    )?;
    validate_authorization(auth, scope_bytes, reviewed_bytes, db_now(target).await?)?;
    let nonce = format!(
        "exact-import-target-authority:{}:{}",
        auth.intent_id,
        Uuid::now_v7()
    );
    let challenge = target_archive
        .put_tenant_content(scope.tenant_id, Bytes::from(nonce.clone()))
        .await?;
    let challenge_bytes = target_archive
        .get_tenant_content(scope.tenant_id, &challenge, nonce.len())
        .await?;
    if challenge_bytes.as_ref() != nonce.as_bytes() {
        return Err("TARGET_WRITE_AUTHORITY_UNVERIFIED".into());
    }
    let mut objects = Vec::new();
    for (side, object) in [("request", request), ("response", response)] {
        validate_authorization(auth, scope_bytes, reviewed_bytes, db_now(target).await?)?;
        objects.push(
            copy_raw(
                scope,
                source_archive,
                target_archive,
                object,
                auth.intent_id,
                side,
            )
            .await?,
        );
    }
    let after = verified_plan(scope, scope_bytes, source, target, source_archive).await?;
    if current != after {
        return Err("SOURCE_OR_TARGET_METADATA_CHANGED".into());
    }
    validate_authorization(auth, scope_bytes, reviewed_bytes, db_now(target).await?)?;
    persist_new(
        output,
        &serde_json::json!({"kind":"exact_import_raw_object_preparation","intent_id":auth.intent_id,"scope_sha256":sha(scope_bytes),"plan_sha256":sha(reviewed_bytes),"status":"RAW_OBJECTS_VERIFIED_NOT_PUBLISHED","target_authority_challenge":challenge,"objects":objects,"publication_written":false,"business_sql_written":false,"financial_replay":false,"canonical_graph_prepared":false,"blocking":["CANONICAL_GRAPH_IMPORTER_MISSING","ATOMIC_READER_VISIBILITY_GATE_MISSING"]}),
    )?;
    Ok(())
}

pub(crate) async fn run(
    scope_path: &std::path::Path,
    plan_path: &std::path::Path,
    authorization_path: &std::path::Path,
    output: &std::path::Path,
) -> Result<()> {
    // Freeze all reviewed inputs before configuration/network access.
    let scope_bytes = std::fs::read(scope_path)?;
    let plan_bytes = std::fs::read(plan_path)?;
    let authorization_bytes = std::fs::read(authorization_path)?;
    let scope: Scope = serde_json::from_slice(&scope_bytes)?;
    let authorization: Authorization = serde_json::from_slice(&authorization_bytes)?;
    validate_scope(&scope)?;
    if std::env::var("MTC_EXACT_IMPORT_PROFILE").as_deref() != Ok("stage-synthetic-object-prepare")
        || std::env::var("MTC_EXACT_IMPORT_OBJECT_AUTHORIZATION_SHA256")
            .ok()
            .as_deref()
            != Some(sha(&authorization_bytes).as_str())
    {
        return Err("REVIEWED_SYNTHETIC_OBJECT_AUTHORIZATION_REQUIRED".into());
    }
    let config = Config::from_env()?;
    if config.archive_backend != memeloop_token_center::config::ArchiveBackend::S3
        || object_identity(&config)? != scope.source.object_identity_sha256
    {
        return Err("SOURCE_S3_AUTHORITY_MISMATCH".into());
    }
    let mut target_config = config.clone();
    target_config.training_s3 = None;
    target_config.s3_endpoint = Some(std::env::var("MTC_EXACT_IMPORT_TARGET_S3_ENDPOINT")?);
    target_config.s3_bucket = Some(std::env::var("MTC_EXACT_IMPORT_TARGET_S3_BUCKET")?);
    target_config.s3_region = std::env::var("MTC_EXACT_IMPORT_TARGET_S3_REGION")?;
    target_config.s3_access_key = Some(std::env::var("MTC_EXACT_IMPORT_TARGET_S3_ACCESS_KEY")?);
    target_config.s3_secret_key = Some(std::env::var("MTC_EXACT_IMPORT_TARGET_S3_SECRET_KEY")?);
    if object_identity(&target_config)? != scope.target.object_identity_sha256
        || scope.source.object_identity_sha256 == scope.target.object_identity_sha256
    {
        return Err("INDEPENDENT_TARGET_S3_AUTHORITY_MISMATCH".into());
    }
    let source = PgPoolOptions::new()
        .max_connections(1)
        .connect(&config.database_url)
        .await?;
    let target = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("MTC_EXACT_IMPORT_TARGET_DATABASE_URL")?)
        .await?;
    let source_archive = ArchiveStore::from_config(&config).await?;
    let target_archive = ArchiveStore::from_config(&target_config).await?;
    prepare_verified(
        &scope,
        &scope_bytes,
        &plan_bytes,
        &authorization,
        &source,
        &target,
        &source_archive,
        &target_archive,
        output,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn object_authorization_binds_plan_scope_budget_and_finite_window() {
        let mut auth = Authorization {
            intent_id: Uuid::now_v7(),
            scope_sha256: sha(b"scope"),
            plan_sha256: sha(b"plan"),
            not_before_db_ms: 10,
            expires_at_db_ms: 20,
            synthetic_only: true,
            allow_target_tenant_cas_write: true,
            allow_target_run_staging_write: true,
            max_total_decoded_bytes: 1,
        };
        assert!(validate_authorization(&auth, b"scope", b"plan", 10).is_ok());
        for now in [9, 20] {
            assert!(validate_authorization(&auth, b"scope", b"plan", now).is_err());
        }
        assert!(validate_authorization(&auth, b"scope-changed", b"plan", 15).is_err());
        assert!(validate_authorization(&auth, b"scope", b"plan-changed", 15).is_err());
        auth.allow_target_tenant_cas_write = false;
        assert!(validate_authorization(&auth, b"scope", b"plan", 15).is_err());
    }
}

#[cfg(test)]
pub(super) async fn verify_synthetic_contract(
    scope: &Scope,
    source: &PgPool,
    target: &PgPool,
    source_archive: &ArchiveStore,
    target_archive: &ArchiveStore,
) {
    let directory = tempfile::tempdir().unwrap();
    for complete in [false, true] {
        let mut selected = scope.clone();
        selected.requests = vec![scope.requests[if complete { 0 } else { 1 }].clone()];
        let scope_bytes = serde_json::to_vec(&selected).unwrap();
        let reviewed = verified_plan(&selected, &scope_bytes, source, target, source_archive)
            .await
            .unwrap();
        let plan_bytes = serde_json::to_vec_pretty(&reviewed).unwrap();
        let now = db_now(target).await.unwrap();
        let auth = Authorization {
            intent_id: Uuid::now_v7(),
            scope_sha256: sha(&scope_bytes),
            plan_sha256: sha(&plan_bytes),
            not_before_db_ms: now - 1000,
            expires_at_db_ms: now + 600000,
            synthetic_only: true,
            allow_target_tenant_cas_write: true,
            allow_target_run_staging_write: true,
            max_total_decoded_bytes: 1024 * 1024,
        };
        let output = directory.path().join(if complete {
            "complete.json"
        } else {
            "partial.json"
        });
        let before = source_metadata(source, &selected, &selected.requests[0])
            .await
            .unwrap();
        let result = prepare_verified(
            &selected,
            &scope_bytes,
            &plan_bytes,
            &auth,
            source,
            target,
            source_archive,
            target_archive,
            &output,
        )
        .await;
        if !complete {
            assert!(result.is_err());
            assert!(!output.exists());
            assert!(!output.with_extension("intent.json").exists());
            continue;
        }
        result.unwrap();
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(receipt["status"], "RAW_OBJECTS_VERIFIED_NOT_PUBLISHED");
        assert_eq!(receipt["objects"].as_array().unwrap().len(), 2);
        assert_eq!(receipt["publication_written"], false);
        assert_eq!(receipt["business_sql_written"], false);
        assert_eq!(receipt["financial_replay"], false);
        let original = std::fs::read(&output).unwrap();
        assert!(
            prepare_verified(
                &selected,
                &scope_bytes,
                &plan_bytes,
                &auth,
                source,
                target,
                source_archive,
                target_archive,
                &output
            )
            .await
            .is_err()
        );
        assert_eq!(original, std::fs::read(&output).unwrap());
        assert_eq!(
            before,
            source_metadata(source, &selected, &selected.requests[0])
                .await
                .unwrap()
        );
        let mut roots = Box::pin(target_archive.durable_roots());
        assert!(
            roots.next().await.is_none(),
            "raw preparation must not publish any reader-visible root"
        );
    }
    let business: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM request_record_locators")
        .fetch_one(target)
        .await
        .unwrap();
    let financial: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ledger_entries")
        .fetch_one(target)
        .await
        .unwrap();
    assert_eq!((business, financial), (0, 0));
}
