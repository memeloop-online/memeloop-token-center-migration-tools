//! Read-only exact cross-catalog intent. No import, claim, migration or publisher runs here.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    system_identifier: String,
    database: String,
    schema_version: i64,
    object_identity_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exact {
    request_id: Uuid,
    created_at: i64,
    revision: u64,
    projection_version: u32,
    leaf: String,
    manifest: memeloop_token_center::archive::CasArchiveObject,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    format_version: u32,
    source: Catalog,
    target: Catalog,
    tenant_id: Uuid,
    key_id: Uuid,
    principal_id: Uuid,
    requests: Vec<Exact>,
    allowed_source_locators: Vec<String>,
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
async fn catalog(pool: &PgPool, expected: &Catalog) -> Result<serde_json::Value> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='3s'")
        .execute(&mut *tx)
        .await?;
    // Failure to read a real instance identifier is a blocked precondition, never a URL substitute.
    let row=sqlx::query("SELECT current_database() AS database, (SELECT system_identifier::text FROM pg_control_system()) AS instance, (SELECT CAST(MAX(version) AS BIGINT) FROM schema_migrations) AS version").fetch_one(&mut *tx).await?;
    let database: String = row.try_get("database")?;
    let instance: String = row.try_get("instance")?;
    let version: i64 = row.try_get("version")?;
    if database != expected.database
        || instance != expected.system_identifier
        || version != expected.schema_version
    {
        return Err("exact import catalog identity changed".into());
    }
    tx.commit().await?;
    Ok(
        serde_json::json!({"system_identifier":instance,"database":database,"schema_version":version,"object_identity_sha256":expected.object_identity_sha256}),
    )
}
fn authorize_reference(
    scope: &Scope,
    reference: &memeloop_token_center::archive::CasArchiveObject,
) -> Result<()> {
    if !scope
        .allowed_source_locators
        .contains(&reference.object_locator)
    {
        return Err("SOURCE_LOCATOR_NOT_AUTHORIZED".into());
    }
    let key = if let Some(rest) = reference.object_locator.strip_prefix("stores/training/") {
        let (backend, key) = rest.split_once('/').ok_or("invalid qualified source")?;
        if backend.len() != 64 || !backend.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid source backend identity".into());
        }
        key
    } else if reference.object_locator.starts_with("stores/") {
        return Err("unsupported source backend".into());
    } else {
        reference.object_locator.as_str()
    };
    if reference.blake3_digest.len() != 64
        || !reference
            .blake3_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid source content digest".into());
    }
    let expected = format!(
        "tenants/{}/cas/v1/blake3/{}/{}",
        scope.tenant_id,
        &reference.blake3_digest[..2],
        reference.blake3_digest
    );
    if key != expected && key != format!("{expected}.mtcz1") {
        return Err("SOURCE_TENANT_OR_CONTENT_IDENTITY_MISMATCH".into());
    }
    Ok(())
}
async fn original(
    scope: &Scope,
    archive: &ArchiveStore,
    reference: &memeloop_token_center::archive::CasArchiveObject,
) -> Result<serde_json::Value> {
    authorize_reference(scope, reference)?;
    let mut opened = archive
        .open_stream(&reference.object_locator, None)
        .await
        .map_err(|error| at_stage("exact_import_original_read", error))?;
    let mut sha256 = Sha256::new();
    let mut blake = blake3::Hasher::new();
    let mut bytes = 0_u64;
    while let Some(chunk) = opened.stream.next().await {
        let chunk = chunk?;
        bytes = bytes
            .checked_add(chunk.len() as u64)
            .ok_or("source length overflow")?;
        sha256.update(&chunk);
        blake.update(&chunk);
    }
    let digest = blake.finalize().to_hex().to_string();
    if bytes != reference.size_bytes || digest != reference.blake3_digest {
        return Err("exact import original content mismatch".into());
    }
    Ok(
        serde_json::json!({"locator":reference.object_locator,"decoded_bytes":bytes,"decoded_sha256":format!("{:x}",sha256.finalize()),"decoded_blake3":digest}),
    )
}
async fn mapping(pool: &PgPool, scope: &Scope) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='3s'")
        .execute(&mut *tx)
        .await?;
    let present:i64=sqlx::query_scalar("SELECT COUNT(*) FROM key_records k JOIN principals p ON p.id=k.principal_id AND p.tenant_id=k.tenant_id WHERE k.id=$1 AND k.tenant_id=$2 AND k.principal_id=$3").bind(scope.key_id.to_string()).bind(scope.tenant_id.to_string()).bind(scope.principal_id.to_string()).fetch_one(&mut *tx).await?;
    if present != 1 {
        return Err("exact import same-identity principal mapping missing".into());
    }
    tx.commit().await?;
    Ok(())
}
async fn source_metadata(pool: &PgPool, scope: &Scope, exact: &Exact) -> Result<serde_json::Value> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='3s'")
        .execute(&mut *tx)
        .await?;
    let value:serde_json::Value=sqlx::query_scalar("SELECT jsonb_build_object('leaf',o.leaf_node_hash,'snapshot',p.semantic_snapshot_json,'request_locator',r.request_object,'response_locator',r.response_object,'statistics',(SELECT to_jsonb(f) FROM request_stats_facts f WHERE f.request_id=r.id AND f.tenant_id=r.tenant_id AND f.key_id=r.key_id),'settlement',(SELECT to_jsonb(u)||jsonb_build_object('currency',a.currency) FROM usage_reservations u JOIN credit_accounts a ON a.id=u.account_id AND a.tenant_id=r.tenant_id WHERE u.id=r.reservation_id AND u.key_id=r.key_id),'usage_ledger',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM ledger_entries e WHERE e.source=r.reservation_id AND e.kind='usage'),'request_completed_at',r.completed_at,'request_status_code',r.status_code,'request_usage',jsonb_build_object('input_tokens',r.input_tokens,'output_tokens',r.output_tokens,'currency',r.currency)) FROM request_record_locators l JOIN request_records r ON r.id=l.id AND r.created_at=l.created_at AND r.tenant_id=l.tenant_id AND r.key_id=l.key_id JOIN conversation_observations o ON o.request_id=r.id AND o.key_id=r.key_id LEFT JOIN conversation_projection_outbox p ON p.request_id=r.id AND p.tenant_id=r.tenant_id AND p.key_id=r.key_id WHERE l.id=$1 AND l.tenant_id=$2 AND l.key_id=$3 AND l.created_at=$4").bind(exact.request_id.to_string()).bind(scope.tenant_id.to_string()).bind(scope.key_id.to_string()).bind(exact.created_at).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(value)
}
async fn target_classification(
    pool: &PgPool,
    scope: &Scope,
    exact: &Exact,
) -> Result<&'static str> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='3s'")
        .execute(&mut *tx)
        .await?;
    let row=sqlx::query("SELECT l.tenant_id,l.key_id,l.created_at,o.leaf_node_hash FROM request_record_locators l LEFT JOIN conversation_observations o ON o.request_id=l.id AND o.key_id=l.key_id WHERE l.id=$1").bind(exact.request_id.to_string()).fetch_optional(&mut *tx).await?;
    let result = match row {
        None => "absent",
        Some(row) => {
            let tenant: String = row.try_get("tenant_id")?;
            let key: String = row.try_get("key_id")?;
            let created: i64 = row.try_get("created_at")?;
            let leaf: Option<String> = row.try_get("leaf_node_hash")?;
            if tenant != scope.tenant_id.to_string()
                || key != scope.key_id.to_string()
                || created != exact.created_at
                || leaf.as_deref() != Some(exact.leaf.as_str())
            {
                "conflict"
            } else {
                "metadata_match_content_unproven"
            }
        }
    };
    tx.commit().await?;
    Ok(result)
}
fn financial_authority(value: &serde_json::Value, key: Uuid) -> bool {
    let reservation = &value["settlement"];
    let Some(rows) = value["usage_ledger"].as_array() else {
        return false;
    };
    if reservation["status"] != "settled"
        || reservation["key_id"] != key.to_string()
        || rows.len() != 1
    {
        return false;
    }
    let ledger = &rows[0];
    let Some(actual) = reservation["actual_micros"].as_i64() else {
        return false;
    };
    let Some(amount) = actual.checked_neg() else {
        return false;
    };
    ledger["source"] == reservation["id"]
        && ledger["account_id"] == reservation["account_id"]
        && ledger["key_id"] == reservation["key_id"]
        && ledger["currency"] == reservation["currency"]
        && ledger["amount_micros"].as_i64() == Some(amount)
        && ledger["idempotency_key"].as_str()
            == reservation["id"]
                .as_str()
                .map(|id| format!("metered-usage:{id}"))
                .as_deref()
}
fn validate_scope(scope: &Scope) -> Result<()> {
    let mut unique = std::collections::BTreeSet::new();
    if scope.format_version != 1
        || scope.requests.is_empty()
        || scope.requests.iter().any(|r| {
            !unique.insert(r.request_id)
                || r.revision == 0
                || r.projection_version == 0
                || r.leaf.len() != 64
                || !r.leaf.bytes().all(|b| b.is_ascii_hexdigit())
                || !scope
                    .allowed_source_locators
                    .contains(&r.manifest.object_locator)
                || r.manifest.blake3_digest.len() != 64
                || !r
                    .manifest
                    .blake3_digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
        })
    {
        return Err("invalid exact import ordered scope".into());
    }
    if scope.source.system_identifier == scope.target.system_identifier
        && scope.source.database == scope.target.database
    {
        return Err("exact import requires independent catalogs".into());
    }
    for catalog in [&scope.source, &scope.target] {
        if catalog.system_identifier.is_empty()
            || !catalog
                .system_identifier
                .bytes()
                .all(|b| b.is_ascii_digit())
            || catalog.database.is_empty()
            || catalog.schema_version <= 0
            || catalog.object_identity_sha256.len() != 64
            || !catalog
                .object_identity_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err("exact import catalog pin missing".into());
        }
    }
    Ok(())
}
pub(super) async fn run(scope_path: &std::path::Path, output: &std::path::Path) -> Result<()> {
    let bytes = std::fs::read(scope_path)?;
    let scope: Scope = serde_json::from_slice(&bytes)?;
    validate_scope(&scope)?;
    if std::env::var("MTC_EXACT_IMPORT_PROFILE").as_deref() != Ok("stage-synthetic-readonly")
        || std::env::var("MTC_EXACT_IMPORT_STAGE_SCOPE_SHA256")
            .ok()
            .as_deref()
            != Some(sha(&bytes).as_str())
    {
        return Err("REVIEWED_STAGE_READONLY_SCOPE_REQUIRED".into());
    }
    let config = Config::from_env()?;
    if config.archive_backend != memeloop_token_center::config::ArchiveBackend::S3 {
        return Err("READONLY_STAGE_S3_PROFILE_REQUIRED".into());
    }
    if scope.source.object_identity_sha256 == scope.target.object_identity_sha256 {
        return Err("independent object backends required".into());
    }
    let training = config
        .training_s3
        .as_ref()
        .map(|t| (&t.endpoint, &t.bucket, &t.region));
    let identity = sha(&serde_json::to_vec(&(
        "stage-s3-readonly-v1",
        &config.s3_endpoint,
        &config.s3_bucket,
        &config.s3_region,
        training,
    ))?);
    if identity != scope.source.object_identity_sha256 {
        return Err("source object authority mismatch".into());
    }
    // Target identity is independently configured; no source credentials are copied to the target.
    if std::env::var("MTC_EXACT_IMPORT_TARGET_OBJECT_IDENTITY_SHA256")?
        != scope.target.object_identity_sha256
    {
        return Err("target object authority mismatch".into());
    }
    let source = PgPoolOptions::new()
        .max_connections(1)
        .connect(&config.database_url)
        .await?;
    let target = PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("MTC_EXACT_IMPORT_TARGET_DATABASE_URL")?)
        .await?;
    let source_catalog = catalog(&source, &scope.source).await?;
    let target_catalog = catalog(&target, &scope.target).await?;
    mapping(&source, &scope).await?;
    mapping(&target, &scope).await?;
    for exact in &scope.requests {
        authorize_reference(&scope, &exact.manifest)?;
    }
    let archive = ArchiveStore::from_config(&config).await?;
    let mut items = Vec::new();
    for exact in &scope.requests {
        let before = source_metadata(&source, &scope, exact).await?;
        if before["leaf"].as_str() != Some(exact.leaf.as_str()) {
            return Err("source exact leaf changed".into());
        }
        let sql_request = before["request_locator"]
            .as_str()
            .ok_or("request locator missing")?;
        let sql_response = before["response_locator"].as_str();
        let expected = memeloop_token_center::archive::SemanticPublication {
            format_version: 2,
            tenant_id: scope.tenant_id,
            request_id: exact.request_id,
            projection_version: exact.projection_version,
            revision: exact.revision,
            manifest: exact.manifest.clone(),
        };
        let (authority, manifest) = archive
            .semantic_archive_authority_at_publication(&expected, &exact.leaf)
            .await?;
        if authority.publication.revision != exact.revision
            || authority.publication.projection_version != exact.projection_version
        {
            return Err("source publication revision changed".into());
        }
        let raw = manifest
            .raw_sources
            .as_ref()
            .ok_or("source original provenance missing")?;
        let request = original(&scope, &archive, &raw.request).await?;
        let response = match &raw.response {
            Some(reference) => Some(original(&scope, &archive, reference).await?),
            None => None,
        };
        let manifest_content = original(&scope, &archive, &authority.publication.manifest).await?;
        let coverage = serde_json::to_value(&authority.coverage)?;
        let complete = coverage["projection_state"] == "complete"
            && coverage["observed_terminal"] == true
            && coverage["gaps"].as_array().is_some_and(Vec::is_empty)
            && coverage["omissions"].as_array().is_some_and(Vec::is_empty)
            && response.is_some();
        if sql_request != raw.request.object_locator
            || sql_response != raw.response.as_ref().map(|r| r.object_locator.as_str())
        {
            return Err("SOURCE_SQL_PROVENANCE_CONFLICT_CLASSIFIER_REQUIRED".into());
        }
        let after = source_metadata(&source, &scope, exact).await?;
        let (fresh_authority, _) = archive
            .semantic_archive_authority_at_publication(&expected, &exact.leaf)
            .await?;
        if before != after
            || serde_json::to_value(&authority)? != serde_json::to_value(&fresh_authority)?
        {
            return Err("SOURCE_CHANGED_DURING_PLAN".into());
        }
        let classification = target_classification(&target, &scope, exact).await?;
        let settlement = &before["settlement"];
        let ledger = &before["usage_ledger"];
        let financial_verified = financial_authority(&before, scope.key_id);
        items.push(serde_json::json!({"request_id":exact.request_id,"created_at":exact.created_at,"revision":exact.revision,"projection_version":exact.projection_version,"leaf":exact.leaf,"coverage":coverage,"source_complete":complete,"selection_current":"UNPROVEN_PINNED_REVISION_ONLY","source_business_terminal":before["request_completed_at"].is_number()&&before["request_status_code"].is_number(),"source_snapshot_present":before["snapshot"].is_string(),"source_snapshot_sha256":before["snapshot"].as_str().map(|v|sha(v.as_bytes())),"source_metadata_sha256":sha(&serde_json::to_vec(&before)?),"sql_request_locator":sql_request,"sql_response_locator":sql_response,"request":request,"response":response,"manifest_content":manifest_content,"manifest_semantic_sha256":sha(&serde_json::to_vec(&manifest)?),"statistics_projection_sha256":if before["statistics"].is_object(){Some(sha(&serde_json::to_vec(&before["statistics"])?))}else{None},"financial_authority":if financial_verified{"settled_reservation_and_single_usage_ledger"}else{"FINANCIAL_AUTHORITY_UNVERIFIED"},"token_authority":"REQUEST_RECORD_METADATA_NOT_FINANCIAL_RECEIPT","financial_provenance_sha256":if financial_verified{Some(sha(&serde_json::to_vec(&(settlement,ledger,&before["request_usage"]))?))}else{None},"target_existing_identity_classification":classification,"clickhouse_verification":"NOT_IN_SCOPE"}));
    }
    let plan = serde_json::json!({"format_version":1,"kind":"exact_import_readonly_plan","scope_sha256":sha(&bytes),"source":source_catalog,"target":target_catalog,"tenant_id":scope.tenant_id,"key_id":scope.key_id,"principal_id":scope.principal_id,"ordered_items":items,"apply_supported":false,"blocking":["CANONICAL_EXPECTED_AUTHORITY_IMPORTER_MISSING","TARGET_OBJECT_AUTHORITY_INDEPENDENT_VERIFICATION_REQUIRED"],"financial_replay":false,"clickhouse_verification":"NOT_IN_SCOPE"});
    let mut file = tempfile::NamedTempFile::new_in(
        output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new(".")),
    )?;
    file.write_all(&serde_json::to_vec_pretty(&plan)?)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(output)?;
    source.close().await;
    target.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        serde_json::from_value(serde_json::json!({"format_version":1,"source":{"system_identifier":"123","database":"source","schema_version":166,"object_identity_sha256":"a".repeat(64)},"target":{"system_identifier":"123","database":"target","schema_version":166,"object_identity_sha256":"b".repeat(64)},"tenant_id":Uuid::now_v7(),"key_id":Uuid::now_v7(),"principal_id":Uuid::now_v7(),"allowed_source_locators":["synthetic-manifest"],"requests":[{"request_id":Uuid::now_v7(),"created_at":1,"revision":1,"projection_version":2,"leaf":"c".repeat(64),"manifest":{"object_locator":"synthetic-manifest","blake3_digest":"d".repeat(64),"size_bytes":100}}]})).unwrap()
    }
    #[test]
    fn exact_import_scope_preserves_order_and_rejects_duplicate_or_same_catalog() {
        let mut value = scope();
        validate_scope(&value).unwrap();
        value.target.database = value.source.database.clone();
        assert!(validate_scope(&value).is_err());
        value.target.database = "target".into();
        let duplicate = serde_json::to_value(&value.requests[0].request_id).unwrap();
        let mut raw=serde_json::to_value(serde_json::json!({"request_id":duplicate,"created_at":1,"revision":1,"projection_version":2,"leaf":"c".repeat(64),"manifest":{"object_locator":"synthetic-manifest","blake3_digest":"d".repeat(64),"size_bytes":100}})).unwrap();
        value
            .requests
            .push(serde_json::from_value(raw.take()).unwrap());
        assert!(validate_scope(&value).is_err());
    }
    #[test]
    fn statistics_does_not_substitute_for_settlement_authority() {
        let key = Uuid::now_v7();
        let reservation = Uuid::now_v7().to_string();
        let mut value = serde_json::json!({"statistics":{"cost_micros":7},"settlement":{"id":reservation,"status":"settled","key_id":key.to_string(),"account_id":"synthetic","actual_micros":7,"currency":"USD"},"usage_ledger":[{"source":reservation,"key_id":key.to_string(),"account_id":"synthetic","currency":"USD","amount_micros":-7,"idempotency_key":format!("metered-usage:{reservation}")}]});
        assert!(financial_authority(&value, key));
        value["usage_ledger"][0]["amount_micros"] = (-8).into();
        assert!(!financial_authority(&value, key));
        value["usage_ledger"] = serde_json::Value::Null;
        assert!(!financial_authority(&value, key));
    }
}
