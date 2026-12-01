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
    /// Separate permits: raw byte budget excludes compression and temporary copies.
    allow_bounded_compression_overhead: bool,
    allow_intent_reservation_write: bool,
    source_stores: Vec<StoreAuthority>,
    target_store: StoreAuthority,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoreAuthority {
    normalized_endpoint: String,
    bucket: String,
    /// Independently reviewed storage deployment identity, shared across aliases.
    physical_store_id: String,
    sole_owner_credential_scope_receipt_sha256: String,
}
fn normalized_endpoint(raw: &str) -> Result<String> {
    let address = url::Url::parse(raw)?;
    if !matches!(address.scheme(), "http" | "https")
        || address.host_str().is_none()
        || !address.username().is_empty()
        || address.password().is_some()
        || address.query().is_some()
        || address.fragment().is_some()
        || address.path() != "/"
    {
        return Err("UNRESOLVED_PHYSICAL_STORE_ALIAS".into());
    }
    Ok(address.as_str().trim_end_matches('/').to_owned())
}
fn validate_store_authorities(
    auth: &Authorization,
    source: &Config,
    target: &Config,
) -> Result<()> {
    let mut configured = vec![(
        normalized_endpoint(
            source
                .s3_endpoint
                .as_deref()
                .ok_or("source endpoint missing")?,
        )?,
        source.s3_bucket.clone().ok_or("source bucket missing")?,
    )];
    if let Some(training) = &source.training_s3 {
        configured.push((
            normalized_endpoint(&training.endpoint)?,
            training.bucket.clone(),
        ));
    }
    if auth.source_stores.len() != configured.len() {
        return Err("SOURCE_BACKEND_AUTHORITY_INCOMPLETE".into());
    }
    for authority in auth
        .source_stores
        .iter()
        .chain(std::iter::once(&auth.target_store))
    {
        if normalized_endpoint(&authority.normalized_endpoint)? != authority.normalized_endpoint
            || authority.bucket.is_empty()
            || authority.physical_store_id.is_empty()
            || authority.sole_owner_credential_scope_receipt_sha256.len() != 64
            || !authority
                .sole_owner_credential_scope_receipt_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err("INDEPENDENT_PHYSICAL_STORE_RECEIPT_REQUIRED".into());
        }
    }
    for ((endpoint, bucket), authority) in configured.iter().zip(&auth.source_stores) {
        if endpoint != &authority.normalized_endpoint || bucket != &authority.bucket {
            return Err("SOURCE_BACKEND_AUTHORITY_CHANGED".into());
        }
    }
    let target_endpoint = normalized_endpoint(
        target
            .s3_endpoint
            .as_deref()
            .ok_or("target endpoint missing")?,
    )?;
    let target_bucket = target.s3_bucket.as_deref().ok_or("target bucket missing")?;
    if target_endpoint != auth.target_store.normalized_endpoint
        || target_bucket != auth.target_store.bucket
    {
        return Err("TARGET_BACKEND_AUTHORITY_CHANGED".into());
    }
    if auth.source_stores.iter().any(|source| {
        source.bucket == target_bucket
            && (source.normalized_endpoint == target_endpoint
                || source.physical_store_id == auth.target_store.physical_store_id)
    }) {
        return Err("SOURCE_TARGET_PHYSICAL_BUCKET_OVERLAP".into());
    }
    Ok(())
}
fn reservation_store(config: &Config) -> Result<std::sync::Arc<dyn object_store::ObjectStore>> {
    Ok(std::sync::Arc::new(
        object_store::aws::AmazonS3Builder::new()
            .with_endpoint(
                config
                    .s3_endpoint
                    .as_ref()
                    .ok_or("target endpoint missing")?,
            )
            .with_bucket_name(config.s3_bucket.as_ref().ok_or("target bucket missing")?)
            .with_region(&config.s3_region)
            .with_access_key_id(
                config
                    .s3_access_key
                    .as_ref()
                    .ok_or("target access missing")?,
            )
            .with_secret_access_key(
                config
                    .s3_secret_key
                    .as_ref()
                    .ok_or("target secret missing")?,
            )
            .with_allow_http(config.s3_allow_http)
            .build()?,
    ))
}
fn validate_authorization(auth: &Authorization, scope: &[u8], plan: &[u8], now: i64) -> Result<()> {
    if !auth.synthetic_only
        || !auth.allow_target_tenant_cas_write
        || !auth.allow_target_run_staging_write
        || !auth.allow_bounded_compression_overhead
        || !auth.allow_intent_reservation_write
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
    auth: &Authorization,
    scope_bytes: &[u8],
    plan_bytes: &[u8],
    target_db: &PgPool,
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
    validate_authorization(auth, scope_bytes, plan_bytes, db_now(target_db).await?)?;
    let staged = writer.finish_staged().await?;
    if length != expected.size_bytes
        || digest.finalize().to_hex().as_str() != expected.blake3_digest
    {
        return Err("SOURCE_OBJECT_CHANGED".into());
    }
    validate_authorization(auth, scope_bytes, plan_bytes, db_now(target_db).await?)?;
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
    source_config: &Config,
    target_config: &Config,
) -> Result<()> {
    validate_store_authorities(auth, source_config, target_config)?;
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
    let raw = manifest
        .raw_sources
        .as_ref()
        .ok_or("source original provenance missing")?;
    let request = &raw.request;
    let response = raw.response.as_ref().ok_or("response source missing")?;
    authorize_reference(scope, request)?;
    authorize_reference(scope, response)?;
    let nonce = format!(
        "exact-import-target-authority:{}:{}",
        auth.intent_id,
        Uuid::now_v7()
    );
    let total = request
        .size_bytes
        .checked_add(response.size_bytes)
        .and_then(|total| total.checked_add(nonce.len() as u64))
        .ok_or("source length overflow")?;
    if total > auth.max_total_decoded_bytes {
        return Err("REVIEWED_OBJECT_BUDGET_EXCEEDED".into());
    }
    // Intent is immutable and reserved before any target write. Existing/unknown
    // intent never resumes automatically, even if its final receipt is absent.
    if output.exists() {
        return Err("EXISTING_OBJECT_RECEIPT_RECONCILIATION_REQUIRED".into());
    }
    let reservation_key = format!(
        "tenants/{}/exact-import-intents/{}.json",
        scope.tenant_id, auth.intent_id
    );
    let pending = serde_json::json!({"kind":"exact_import_raw_object_intent","authorization":auth,"scope_sha256":sha(scope_bytes),"plan_sha256":sha(reviewed_bytes),"publication":expected,"state":"reserved_not_published","raw_expected":[request,response],"staging_objects":[format!("tenants/{}/exact-import-staging/{}/request.mtcz1",scope.tenant_id,auth.intent_id),format!("tenants/{}/exact-import-staging/{}/response.mtcz1",scope.tenant_id,auth.intent_id)],"challenge_expected_blake3":blake3::hash(nonce.as_bytes()).to_hex().to_string(),"failure_policy":"RECONCILE_ONLY_RETAIN_SOURCE_AND_TARGET_OBLIGATION"});
    let reservation = reservation_store(target_config)?;
    validate_authorization(auth, scope_bytes, reviewed_bytes, db_now(target).await?)?;
    match reservation
        .put_opts(
            &object_store::path::Path::from(reservation_key.clone()),
            object_store::PutPayload::from_bytes(Bytes::from(serde_json::to_vec(&pending)?)),
            object_store::PutOptions {
                mode: object_store::PutMode::Create,
                ..Default::default()
            },
        )
        .await
    {
        Ok(_) => {}
        Err(object_store::Error::AlreadyExists { .. }) => {
            return Err("EXISTING_INTENT_READONLY_RECONCILIATION_REQUIRED".into());
        }
        Err(_) => return Err("INTENT_COMMIT_UNKNOWN_READONLY_RECONCILIATION_REQUIRED".into()),
    }
    validate_authorization(auth, scope_bytes, reviewed_bytes, db_now(target).await?)?;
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
                auth,
                scope_bytes,
                reviewed_bytes,
                target,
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
        &serde_json::json!({"kind":"exact_import_raw_object_preparation","intent_id":auth.intent_id,"scope_sha256":sha(scope_bytes),"plan_sha256":sha(reviewed_bytes),"status":"RAW_OBJECTS_VERIFIED_NOT_PUBLISHED","target_authority_challenge":challenge,"objects":objects,"publication_written":false,"business_sql_written":false,"financial_replay":false,"canonical_graph_prepared":false,"reservation_key":reservation_key,"budget_semantics":"decoded request+response+challenge; explicitly authorized compression staging and create-only reservation overhead","blocking":["CANONICAL_GRAPH_IMPORTER_MISSING","ATOMIC_READER_VISIBILITY_GATE_MISSING"]}),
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
        &config,
        &target_config,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn target_overlaps_source_primary_with_training_rejects_before_any_http_put() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let puts = Arc::new(AtomicUsize::new(0));
        let observed = puts.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = [0; 2048];
                let size = socket.read(&mut bytes).await.unwrap();
                if bytes[..size].starts_with(b"PUT ") {
                    observed.fetch_add(1, Ordering::SeqCst);
                }
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let mut source = Config::for_test("sqlite::memory:".into());
        source.archive_backend = memeloop_token_center::config::ArchiveBackend::S3;
        source.s3_endpoint = Some(endpoint.clone());
        source.s3_bucket = Some("synthetic-source".into());
        source.s3_region = "us-east-1".into();
        source.s3_access_key = Some("synthetic".into());
        source.s3_secret_key = Some("synthetic".into());
        source.s3_allow_http = true;
        source.training_s3 = Some(memeloop_token_center::config::TrainingS3Config {
            endpoint: endpoint.clone(),
            bucket: "synthetic-training".into(),
            region: "us-east-1".into(),
            access_key: "synthetic".into(),
            secret_key: "synthetic".into(),
            allow_http: true,
        });
        let mut target = source.clone();
        target.training_s3 = None;
        assert_ne!(
            object_identity(&source).unwrap(),
            object_identity(&target).unwrap()
        );
        let authority = |bucket: &str| StoreAuthority {
            normalized_endpoint: endpoint.clone(),
            bucket: bucket.into(),
            physical_store_id: "synthetic-loopback-instance".into(),
            sole_owner_credential_scope_receipt_sha256: "a".repeat(64),
        };
        let auth = Authorization {
            intent_id: Uuid::now_v7(),
            scope_sha256: sha(b"scope"),
            plan_sha256: sha(b"plan"),
            not_before_db_ms: 0,
            expires_at_db_ms: i64::MAX,
            synthetic_only: true,
            allow_target_tenant_cas_write: true,
            allow_target_run_staging_write: true,
            max_total_decoded_bytes: 1,
            allow_bounded_compression_overhead: true,
            allow_intent_reservation_write: true,
            source_stores: vec![
                authority("synthetic-source"),
                authority("synthetic-training"),
            ],
            target_store: authority("synthetic-source"),
        };
        let source_archive = ArchiveStore::from_config(&source).await.unwrap();
        let target_archive = ArchiveStore::from_config(&target).await.unwrap();
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://synthetic@127.0.0.1:1/never")
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let scope = super::super::tests::scope();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            prepare_verified(
                &scope,
                b"scope",
                b"plan",
                &auth,
                &pool,
                &pool,
                &source_archive,
                &target_archive,
                &dir.path().join("none"),
                &source,
                &target,
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            result.unwrap_err().to_string(),
            "SOURCE_TARGET_PHYSICAL_BUCKET_OVERLAP"
        );
        assert_eq!(puts.load(Ordering::SeqCst), 0);
        server.abort();
    }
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
            allow_bounded_compression_overhead: true,
            allow_intent_reservation_write: true,
            source_stores: vec![],
            target_store: StoreAuthority {
                normalized_endpoint: "http://127.0.0.1:1".into(),
                bucket: "target".into(),
                physical_store_id: "synthetic".into(),
                sole_owner_credential_scope_receipt_sha256: "a".repeat(64),
            },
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
    source_config: &Config,
    target_config: &Config,
) {
    use object_store::ObjectStoreExt;
    fn authority(config: &Config) -> StoreAuthority {
        StoreAuthority {
            normalized_endpoint: normalized_endpoint(config.s3_endpoint.as_deref().unwrap())
                .unwrap(),
            bucket: config.s3_bucket.clone().unwrap(),
            physical_store_id: "synthetic-rustfs-test-instance".into(),
            sole_owner_credential_scope_receipt_sha256: "a".repeat(64),
        }
    }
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
            allow_bounded_compression_overhead: true,
            allow_intent_reservation_write: true,
            source_stores: vec![authority(source_config)],
            target_store: authority(target_config),
        };
        let output = directory.path().join(if complete {
            "complete.json"
        } else {
            "partial.json"
        });
        let before = source_metadata(source, &selected, &selected.requests[0])
            .await
            .unwrap();
        // Include a training backend so a different aggregate config fingerprint
        // cannot disguise a target equal to the source primary physical bucket.
        let mut overlap_auth: Authorization =
            serde_json::from_value(serde_json::to_value(&auth).unwrap()).unwrap();
        overlap_auth.source_stores.push(authority(target_config));
        overlap_auth.target_store = authority(source_config);
        let mut source_with_training = source_config.clone();
        source_with_training.training_s3=Some(serde_json::from_value(serde_json::json!({"endpoint":target_config.s3_endpoint,"bucket":target_config.s3_bucket,"region":target_config.s3_region,"access_key":target_config.s3_access_key,"secret_key":target_config.s3_secret_key,"allow_http":true})).unwrap());
        assert!(
            validate_store_authorities(&overlap_auth, &source_with_training, source_config)
                .is_err()
        );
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
            source_config,
            target_config,
        )
        .await;
        if !complete {
            assert!(result.is_err());
            assert!(!output.exists());
            assert!(
                reservation_store(target_config)
                    .unwrap()
                    .head(&object_store::path::Path::from(format!(
                        "tenants/{}/exact-import-intents/{}.json",
                        scope.tenant_id, auth.intent_id
                    )))
                    .await
                    .is_err()
            );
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
        // Changing the local output cannot obtain a second remote reservation.
        let different_output = directory.path().join("different-output.json");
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
                &different_output,
                source_config,
                target_config
            )
            .await
            .is_err()
        );
        assert!(!different_output.exists());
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
                &output,
                source_config,
                target_config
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
