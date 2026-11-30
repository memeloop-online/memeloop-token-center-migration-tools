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
async fn original(
    archive: &ArchiveStore,
    reference: &memeloop_token_center::archive::CasArchiveObject,
) -> Result<serde_json::Value> {
    let mut opened = archive.open_stream(&reference.object_locator, None).await?;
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
fn validate_scope(scope: &Scope) -> Result<()> {
    let mut unique = std::collections::BTreeSet::new();
    if scope.format_version != 1
        || scope.requests.is_empty()
        || scope.requests.iter().any(|r| {
            !unique.insert(r.request_id)
                || r.revision == 0
                || r.projection_version == 0
                || r.leaf.len() != 64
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
    let config = Config::from_env()?;
    let identity = sha(&serde_json::to_vec(&(
        &config.archive_backend,
        &config.archive_path,
        &config.s3_endpoint,
        &config.s3_bucket,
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
    let archive = ArchiveStore::from_config(&config).await?;
    let mut items = Vec::new();
    for exact in &scope.requests {
        let mut tx = source.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL statement_timeout='3s'")
            .execute(&mut *tx)
            .await?;
        let row=sqlx::query("SELECT o.leaf_node_hash, r.request_object, r.response_object, (SELECT to_jsonb(f) FROM request_stats_facts f WHERE f.request_id=r.id AND f.tenant_id=r.tenant_id AND f.key_id=r.key_id) AS financial_fact FROM request_record_locators l JOIN request_records r ON r.id=l.id AND r.created_at=l.created_at AND r.tenant_id=l.tenant_id AND r.key_id=l.key_id JOIN conversation_observations o ON o.request_id=r.id AND o.key_id=r.key_id WHERE l.id=$1 AND l.tenant_id=$2 AND l.key_id=$3 AND l.created_at=$4").bind(exact.request_id.to_string()).bind(scope.tenant_id.to_string()).bind(scope.key_id.to_string()).bind(exact.created_at).fetch_one(&mut *tx).await?;
        let leaf: Option<String> = row.try_get("leaf_node_hash")?;
        if leaf.as_deref() != Some(exact.leaf.as_str()) {
            return Err("source exact leaf changed".into());
        }
        let fact: Option<serde_json::Value> = row.try_get("financial_fact")?;
        let sql_request: String = row.try_get("request_object")?;
        let sql_response: Option<String> = row.try_get("response_object")?;
        tx.commit().await?;
        let authority = archive
            .semantic_archive_authority(scope.tenant_id, exact.request_id, &exact.leaf)
            .await?
            .ok_or("source publication authority missing")?;
        if authority.publication.revision != exact.revision
            || authority.publication.projection_version != exact.projection_version
        {
            return Err("source publication revision changed".into());
        }
        let manifest = archive
            .get_semantic_manifest_streamed(scope.tenant_id, &authority.publication.manifest)
            .await?;
        let raw = manifest
            .raw_sources
            .as_ref()
            .ok_or("source original provenance missing")?;
        let request = original(&archive, &raw.request).await?;
        let response = match &raw.response {
            Some(reference) => Some(original(&archive, reference).await?),
            None => None,
        };
        let manifest_content = original(&archive, &authority.publication.manifest).await?;
        let coverage = serde_json::to_value(&authority.coverage)?;
        let complete = coverage["projection_state"] == "complete"
            && coverage["observed_terminal"] == true
            && coverage["gaps"].as_array().is_some_and(Vec::is_empty)
            && coverage["omissions"].as_array().is_some_and(Vec::is_empty)
            && response.is_some();
        items.push(serde_json::json!({"request_id":exact.request_id,"created_at":exact.created_at,"revision":exact.revision,"projection_version":exact.projection_version,"leaf":exact.leaf,"coverage":coverage,"source_complete":complete,"sql_request_locator":sql_request,"sql_response_locator":sql_response,"request":request,"response":response,"manifest_content":manifest_content,"manifest_semantic_sha256":sha(&serde_json::to_vec(&manifest)?),"financial_fact_sha256":fact.as_ref().map(|f|serde_json::to_vec(f).map(|b|sha(&b))).transpose()?,"financial_fact_present":fact.is_some()}));
    }
    let plan = serde_json::json!({"format_version":1,"kind":"exact_import_readonly_plan","scope_sha256":sha(&bytes),"source":source_catalog,"target":target_catalog,"tenant_id":scope.tenant_id,"key_id":scope.key_id,"principal_id":scope.principal_id,"ordered_items":items,"apply_supported":false,"blocking":["CANONICAL_EXPECTED_AUTHORITY_IMPORTER_MISSING","TARGET_OBJECT_AUTHORITY_INDEPENDENT_VERIFICATION_REQUIRED"],"financial_replay":false});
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
        serde_json::from_value(serde_json::json!({"format_version":1,"source":{"system_identifier":"123","database":"source","schema_version":166,"object_identity_sha256":"a".repeat(64)},"target":{"system_identifier":"123","database":"target","schema_version":166,"object_identity_sha256":"b".repeat(64)},"tenant_id":Uuid::now_v7(),"key_id":Uuid::now_v7(),"principal_id":Uuid::now_v7(),"requests":[{"request_id":Uuid::now_v7(),"created_at":1,"revision":1,"projection_version":2,"leaf":"c".repeat(64)}]})).unwrap()
    }
    #[test]
    fn exact_import_scope_preserves_order_and_rejects_duplicate_or_same_catalog() {
        let mut value = scope();
        validate_scope(&value).unwrap();
        value.target.database = value.source.database.clone();
        assert!(validate_scope(&value).is_err());
        value.target.database = "target".into();
        let duplicate = serde_json::to_value(&value.requests[0].request_id).unwrap();
        let mut raw=serde_json::to_value(serde_json::json!({"request_id":duplicate,"created_at":1,"revision":1,"projection_version":2,"leaf":"c".repeat(64)})).unwrap();
        value
            .requests
            .push(serde_json::from_value(raw.take()).unwrap());
        assert!(validate_scope(&value).is_err());
    }
}
