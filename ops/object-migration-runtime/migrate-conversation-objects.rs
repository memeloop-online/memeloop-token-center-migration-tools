use std::{fs::OpenOptions, io::Write, path::PathBuf, process::ExitCode};

use bytes::Bytes;
use clap::{Parser, ValueEnum};
use futures_util::StreamExt;
use memeloop_token_center::{
    archive::{ArchiveStore, ConversationBodyReference},
    config::Config,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use uuid::Uuid;

type Failure = Box<dyn std::error::Error + Send + Sync>;
type Result<Value> = std::result::Result<Value, Failure>;

enum SourceObservation {
    Present(ConversationBodyReference, String),
    Missing,
    ExternalReference,
}
impl SourceObservation {
    fn into_parts(self) -> (Option<(ConversationBodyReference, String)>, bool) {
        match self {
            Self::Present(reference, md5) => (Some((reference, md5)), false),
            Self::Missing => (None, false),
            Self::ExternalReference => (None, true),
        }
    }
}

#[derive(Debug)]
struct MigrationFailure {
    stage: &'static str,
    cause: Failure,
}

impl std::fmt::Display for MigrationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "migration stage {}", self.stage)
    }
}

impl std::error::Error for MigrationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

fn at_stage(stage: &'static str, cause: impl Into<Failure>) -> Failure {
    Box::new(MigrationFailure {
        stage,
        cause: cause.into(),
    })
}

fn safe_failure(error: &(dyn std::error::Error + 'static)) -> serde_json::Value {
    let mut stages = Vec::new();
    let mut category = "validation";
    let mut diagnostic = None;
    let mut current = Some(error);
    while let Some(cause) = current {
        if let Some(context) = cause.downcast_ref::<MigrationFailure>() {
            stages.push(context.stage);
        }
        if let Some(error) = cause.downcast_ref::<memeloop_token_center::error::AppError>() {
            use memeloop_token_center::error::AppError as E;
            let facts = match error {
                E::Storage { code, facts } | E::Internal { code, facts }
                | E::Capacity { code, facts } | E::Upstream { code, facts } => {
                    diagnostic = Some(*code);
                    Some(facts)
                }
                E::DatabaseUnavailable(failure) => {
                    diagnostic = Some(failure.code());
                    None
                }
                E::NotFound => { diagnostic = Some("not_found"); None }
                E::Conflict(_) => { diagnostic = Some("conflict"); None }
                E::BadRequest(_) => { diagnostic = Some("invalid_request"); None }
                _ => { diagnostic = Some("unclassified_application_error"); None }
            };
            if let Some(facts) = facts {
                if let Some(stage) = facts.stage { stages.push(stage); }
                if let Some(kind) = facts.kind { stages.push(kind); }
                if let Some(phase) = facts.phase { stages.push(phase); }
            }
        }
        if let Some(error) = cause.downcast_ref::<memeloop_token_center::config::ConfigError>() {
            use memeloop_token_center::config::ConfigError as E;
            diagnostic = Some(match error {
                E::InvalidProxyMemoryBudget => "invalid_proxy_memory_budget",
                E::InvalidResponsesRequestSpool => "invalid_request_spool_path",
                E::InvalidS3Timeouts => "invalid_s3_timeouts",
                E::Missing(name) => name,
                E::WeakKeyPepper => "weak_key_pepper",
                E::ServiceTokenTooShort => "service_token_too_short",
                E::InvalidServiceTokenCharacters => "invalid_service_token_characters",
                E::SecretTooShort(name, _) | E::InvalidSecretCharacters(name) => name,
                E::InvalidArchiveBackend(_) => "invalid_archive_backend",
                E::InvalidInteger(name, _) => name,
                E::InvalidUpstreamHealthConfig(_) => "invalid_upstream_health_config",
                E::InvalidPricingSourceUrl(name) => name,
            });
        }
        if let Some(error) = cause.downcast_ref::<memeloop_token_center::InitializationError>() {
            diagnostic = Some(match error {
                memeloop_token_center::InitializationError::Database(
                    memeloop_token_center::error::AppError::Storage { code, .. },
                ) => code,
                memeloop_token_center::InitializationError::Database(_) => {
                    "database_initialization"
                }
                memeloop_token_center::InitializationError::Archive => "archive_initialization",
                memeloop_token_center::InitializationError::Plugin => "plugin_initialization",
                memeloop_token_center::InitializationError::HttpClient => {
                    "http_client_initialization"
                }
                memeloop_token_center::InitializationError::ProxyMemoryBudget => {
                    "proxy_memory_budget"
                }
                memeloop_token_center::InitializationError::TransportProxyGroups => {
                    "transport_proxy_groups"
                }
            });
        }
        if cause.is::<sqlx::Error>() {
            category = "database";
        } else if cause.is::<std::io::Error>() {
            category = "filesystem_or_transport";
        } else if cause.is::<serde_json::Error>() {
            category = "json_format";
        } else if cause.is::<memeloop_token_center::error::AppError>() {
            category = "archive";
        }
        current = cause.source();
    }
    // Never serialize error Display/Debug: SQL, URLs and object-store errors
    // can contain credentials or source payload. Stages are static literals.
    serde_json::json!({"event":"migration_failed","stages":stages,"category":category,"diagnostic":diagnostic})
}

#[path = "conversation-object-modules/durable_roots.rs"]
mod durable_roots;
#[path = "conversation-object-modules/inventory.rs"]
mod inventory;
#[path = "conversation-object-modules/locators.rs"]
mod locators;
#[path = "conversation-object-modules/payloads.rs"]
mod payloads;
#[path = "conversation-object-modules/raw_request_refs.rs"]
mod raw_request_refs;
#[path = "conversation-object-modules/reconstruction.rs"]
mod reconstruction;
#[path = "conversation-object-modules/spools.rs"]
mod spools;

#[path = "conversation-object-modules/exact_recovery.rs"]
mod exact_recovery;
#[path = "conversation-object-modules/exact_import_plan.rs"]
mod exact_import_plan;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Phase {
    Inventory,
    Copy,
    Verify,
    CutoverTest,
    CutoverLocatorsTest,
    CopyDurableRoots,
    VerifyDurableRoots,
    CopyLocators,
    VerifyLocators,
    CopySpools,
    VerifySpools,
    CopyPayloads,
    VerifyPayloads,
    Reconstruct,
    VerifyReconstruction,
    VerifyAll,
    SemanticPayloadReferences,
    SemanticReferenceReadback,
    RawRequestReference,
    CopyRawRequestTarget,
    RecoverExactConversation,
    PlanExactImport,
    PrepareExactImportObjects,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OnlineField {
    SemanticPayload,
}

#[derive(Parser)]
#[command(
    about = "Checkpointed conversation object transfer and receipt-backed semantic payload references"
)]
struct Args {
    #[arg(long, value_enum, default_value = "inventory")]
    phase: Phase,
    #[arg(long)]
    checkpoint: PathBuf,
    #[arg(long)]
    writers_quiesced: bool,
    /// Copy payload snapshots with live writers; never verifies or cuts over the source.
    #[arg(long, conflicts_with = "writers_quiesced")]
    online_copy: bool,
    /// Restrict migration scheduling to semantic payloads in a distinct checkpoint.
    #[arg(long, value_enum)]
    online_field: Option<OnlineField>,
    /// Partition every online payload field by the stable tenant/request hash.
    #[arg(long, default_value_t = 1)]
    online_shards: i32,
    #[arg(long, default_value_t = 0)]
    online_shard: i32,
    /// Read-only previous online receipt directory; source and target identity must match.
    #[arg(long)]
    import_online_ledger: Option<PathBuf>,
    /// Existing committed online-copy receipt directories, read without modifying them.
    #[arg(long)]
    receipt_ledger: Vec<PathBuf>,
    /// Operational scheduling batch, not a request/payload limit.
    #[arg(long, default_value_t = 32)]
    reference_batch: usize,
    /// Apply semantic v2 references only after compatible readers are deployed.
    #[arg(long)]
    apply_references: bool,
    /// One completed request/root and its already-present qualified raw target.
    #[arg(long)]
    raw_reference_plan: Option<PathBuf>,
    /// Exact, independently verified source identities; only this request is rebuilt.
    #[arg(long)]
    exact_recovery_plan: Option<PathBuf>,
    /// Read-only independently scoped cross-catalog import intent; never applies data.
    #[arg(long)]
    exact_import_scope: Option<PathBuf>,
    #[arg(long)]
    exact_import_reviewed_plan: Option<PathBuf>,
    #[arg(long)]
    exact_import_object_authorization: Option<PathBuf>,
    /// Inspect one exact recovery without claiming or running its writer.
    #[arg(long)]
    exact_recovery_inspect: bool,
    /// Original recovery receipt read without modification during inspection.
    #[arg(long)]
    exact_recovery_prior_receipt: Option<PathBuf>,
    /// Explicit independently reviewed inspection; never adopts a changed owner.
    #[arg(long)]
    exact_recovery_reviewed_handover: Option<PathBuf>,
    /// Committed semantic-reference audit directories; read only.
    #[arg(long)]
    reference_audit_dir: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Cursor {
    tenant_id: String,
    content_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    format_version: u32,
    identity: String,
    cursor: Cursor,
    source_md5: String,
    reference: ConversationBodyReference,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    format_version: u32,
    identity: String,
    cursor: Cursor,
    copied_rows: u64,
    copied_bytes: u64,
    ordered_digest: String,
    expected_rows: u64,
    copied: bool,
    verified_rows: u64,
    verified_context_nodes: u64,
    verified: bool,
    #[serde(default)]
    cutover_started: bool,
    cutover_cursor: Cursor,
    cutover_rows: u64,
    cutover_complete: bool,
}

struct Runner {
    pool: PgPool,
    source: Option<ArchiveStore>,
    target: ArchiveStore,
    checkpoint: PathBuf,
    identity: String,
}

fn transfer_key(identity: &str, cursor: &Cursor) -> Result<String> {
    let tenant = Uuid::parse_str(&cursor.tenant_id)?;
    if cursor.content_hash.len() != 64
        || !cursor
            .content_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("invalid content identity".into());
    }
    Ok(format!(
        "migration-receipts/conversation-v1/{identity}/atoms/{tenant}/{}.json",
        cursor.content_hash
    ))
}

fn save_checkpoint<Value: Serialize>(path: &std::path::Path, checkpoint: &Value) -> Result<()> {
    let directory = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(temporary.as_file_mut(), checkpoint)?;
    temporary.as_file_mut().write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    std::fs::File::open(directory)?.sync_all()?;
    Ok(())
}

fn ordered_digest(
    previous: &str,
    cursor: &Cursor,
    reference: &ConversationBodyReference,
) -> String {
    let mut digest = blake3::Hasher::new();
    for value in [
        previous,
        &cursor.tenant_id,
        &cursor.content_hash,
        &reference.conversation_body_v1.blake3_digest,
    ] {
        digest.update(&(value.len() as u64).to_le_bytes());
        digest.update(value.as_bytes());
    }
    digest.update(&reference.conversation_body_v1.size_bytes.to_le_bytes());
    digest.update(&reference.chars.to_le_bytes());
    digest.finalize().to_hex().to_string()
}

// Historical TEST uses the same database name as production. Its namespace
// comes from the Pod downward API and its endpoint must name the TEST CNPG
// service explicitly; a namespace assertion alone cannot authorize writes.
fn test_source_is_explicit(database: &str, source: &str, namespace: Option<&str>) -> bool {
    let Ok(source) = url::Url::parse(source) else {
        return false;
    };
    if source.path().trim_start_matches('/') != database {
        return false;
    }
    if database.ends_with("_test") || database.starts_with("mtc_test_") {
        return true;
    }
    database == "memeloop_token_center"
        && namespace == Some("memeloop-token-center-test")
        && matches!(
            source.host_str(),
            Some(
                "memeloop-token-center-test-pg-rw"
                    | "memeloop-token-center-test-pg-rw.memeloop-token-center-test"
                    | "memeloop-token-center-test-pg-rw.memeloop-token-center-test.svc"
                    | "memeloop-token-center-test-pg-rw.memeloop-token-center-test.svc.cluster.local"
            )
        )
}

#[test]
fn test_source_guard_rejects_production_with_the_same_database_name() {
    let test = "postgres://fixture:fixture@memeloop-token-center-test-pg-rw/memeloop_token_center";
    let prod = "postgres://fixture:fixture@memeloop-token-center-pg-rw/memeloop_token_center";
    assert!(test_source_is_explicit(
        "memeloop_token_center",
        test,
        Some("memeloop-token-center-test")
    ));
    assert!(!test_source_is_explicit(
        "memeloop_token_center",
        test,
        None
    ));
    assert!(!test_source_is_explicit(
        "memeloop_token_center",
        test,
        Some("memeloop-token-center")
    ));
    assert!(!test_source_is_explicit(
        "memeloop_token_center",
        prod,
        Some("memeloop-token-center-test")
    ));
    assert!(!test_source_is_explicit(
        "wrong_database",
        test,
        Some("memeloop-token-center-test")
    ));
    assert!(test_source_is_explicit(
        "fixture_test",
        "postgres://fixture@localhost/fixture_test",
        None
    ));
}

impl Runner {
    fn load_checkpoint(&self) -> Result<Checkpoint> {
        match std::fs::File::open(&self.checkpoint) {
            Ok(file) => {
                let checkpoint: Checkpoint = serde_json::from_reader(file)?;
                if checkpoint.format_version != 1 || checkpoint.identity != self.identity {
                    return Err("checkpoint source/target identity mismatch".into());
                }
                Ok(checkpoint)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Checkpoint {
                format_version: 1,
                identity: self.identity.clone(),
                ..Default::default()
            }),
            Err(error) => Err(error.into()),
        }
    }

    async fn next_atom(&self, after: &Cursor) -> Result<Option<Cursor>> {
        let row = sqlx::query(
            "SELECT tenant_id, content_hash FROM semantic_atoms WHERE (tenant_id, content_hash) > ($1, $2) ORDER BY tenant_id, content_hash LIMIT 1",
        )
        .bind(&after.tenant_id)
        .bind(&after.content_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(Cursor {
                tenant_id: row.try_get("tenant_id")?,
                content_hash: row.try_get("content_hash")?,
            })
        })
        .transpose()
    }

    async fn source_reference(
        &self,
        cursor: &Cursor,
        copy: bool,
    ) -> Result<(ConversationBodyReference, String)> {
        self.source_field_reference(cursor, payloads::SourceField::Atom, copy)
            .await
    }

    async fn transfer_existing_body_reference(
        &self,
        tenant: Uuid,
        reference: &ConversationBodyReference,
        copy: bool,
    ) -> Result<ConversationBodyReference> {
        let source = self
            .source
            .as_ref()
            .ok_or("existing atom CAS requires explicit source object storage configuration")?;
        let mut stream = source
            .open_tenant_content(tenant, &reference.conversation_body_v1)
            .await?
            .stream;
        let staging = format!(
            "migration-staging/conversation-v1/{}/{}",
            self.identity,
            Uuid::now_v7()
        );
        let mut writer = if !copy {
            None
        } else if reference
            .conversation_body_v1
            .object_locator
            .ends_with(".mtcz1")
        {
            Some(self.target.start_compressed_writer(&staging).await?)
        } else {
            Some(self.target.start_writer(&staging).await?)
        };
        let mut digest = blake3::Hasher::new();
        let mut bytes = 0_u64;
        let mut chars = 0_u64;
        let mut pending = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            bytes = bytes
                .checked_add(chunk.len() as u64)
                .ok_or("atom body byte count overflow")?;
            digest.update(&chunk);
            for part in chunk.chunks(65536) {
                pending.extend_from_slice(part);
                let valid = match std::str::from_utf8(&pending) {
                    Ok(text) => text.len(),
                    Err(error) if error.error_len().is_none() => error.valid_up_to(),
                    Err(_) => return Err("source atom body is not UTF-8".into()),
                };
                chars = chars
                    .checked_add(std::str::from_utf8(&pending[..valid])?.chars().count() as u64)
                    .ok_or("atom character count overflow")?;
                pending.drain(..valid);
            }
            if let Some(writer) = &mut writer {
                writer.write(chunk).await?;
            }
        }
        let digest = digest.finalize().to_hex().to_string();
        if !pending.is_empty()
            || chars != reference.chars
            || bytes != reference.conversation_body_v1.size_bytes
            || digest != reference.conversation_body_v1.blake3_digest
        {
            return Err("source atom body reference count/hash/characters mismatch".into());
        }
        let object = if let Some(writer) = writer {
            let staged = writer.finish_staged().await?;
            if staged.size_bytes != bytes || staged.blake3_digest != digest {
                return Err("atom CAS transfer hash mismatch".into());
            }
            let object = self
                .target
                .promote_staged_text_to_cas(tenant, &staged)
                .await?;
            self.target.delete(&staged.object_locator).await?;
            object
        } else {
            reference.conversation_body_v1.clone()
        };
        if object != reference.conversation_body_v1 {
            return Err("existing atom CAS locator identity changed".into());
        }
        self.target.verify_tenant_content(tenant, &object).await?;
        Ok(ConversationBodyReference {
            conversation_body_v1: object,
            chars,
        })
    }

    async fn source_field_reference(
        &self,
        cursor: &Cursor,
        field: payloads::SourceField,
        copy: bool,
    ) -> Result<(ConversationBodyReference, String)> {
        match self.observe_source_field(cursor, field, copy).await? {
            SourceObservation::Present(reference, md5) => Ok((reference, md5)),
            SourceObservation::Missing => Err("source field missing or null".into()),
            SourceObservation::ExternalReference => Err("external semantic reference requires reference-aware final verification; source remains unverified".into()),
        }
    }

    async fn source_field_reference_if_present(
        &self,
        cursor: &Cursor,
        field: payloads::SourceField,
        copy: bool,
    ) -> Result<Option<(ConversationBodyReference, String)>> {
        Ok(self
            .observe_source_field(cursor, field, copy)
            .await?
            .into_parts()
            .0)
    }

    async fn observe_source_field(
        &self,
        cursor: &Cursor,
        field: payloads::SourceField,
        copy: bool,
    ) -> Result<SourceObservation> {
        let (table, id, column) = field.columns();
        let tenant = Uuid::parse_str(&cursor.tenant_id)?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *transaction)
            .await?;
        if field == payloads::SourceField::SemanticPayload {
            let version = sqlx::query("SELECT format_version::bigint AS format_version, encoded_bytes, CASE WHEN format_version = 2 THEN left(request_json, 16385) END AS reference FROM conversation_semantic_payloads WHERE tenant_id=$1 AND request_id=$2")
                .bind(&cursor.tenant_id).bind(&cursor.content_hash)
                .fetch_optional(&mut *transaction).await?;
            if let Some(version) = version {
                match version.try_get::<i64, _>("format_version")? {
                    1 => {}
                    2 => {
                        let encoded: String = version.try_get("reference")?;
                        if encoded.len() > 16384 {
                            return Err("semantic external reference is too large".into());
                        }
                        let reference: ConversationBodyReference = serde_json::from_str(&encoded)?;
                        let object = &reference.conversation_body_v1;
                        let digest = &object.blake3_digest;
                        let locator = object
                            .object_locator
                            .strip_prefix("stores/training/")
                            .ok_or("semantic external reference backend unsupported")?;
                        let (identity, key) = locator
                            .split_once('/')
                            .ok_or("semantic external reference identity missing")?;
                        let hex = |value: &str| {
                            value.len() == 64
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        };
                        if !hex(identity)
                            || !hex(digest)
                            || key
                                != format!(
                                    "tenants/{tenant}/cas/v1/blake3/{}/{}",
                                    &digest[..2],
                                    digest
                                )
                            || u64::try_from(version.try_get::<i64, _>("encoded_bytes")?).ok()
                                != Some(object.size_bytes)
                            || reference.chars > object.size_bytes
                        {
                            return Err("semantic external reference metadata mismatch".into());
                        }
                        // Already external: retain it as a reference, never copy its JSON
                        // as a new body or count this as verified target content.
                        transaction.commit().await?;
                        return Ok(SourceObservation::ExternalReference);
                    }
                    _ => return Err("semantic payload format unsupported".into()),
                }
            }
        }
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT CAST(length({column}) AS BIGINT) AS chars, CAST(octet_length({column}) AS BIGINT) AS bytes, md5({column}) AS digest, left({column}, 4096) AS prefix FROM {table} WHERE tenant_id = $1 AND {id} = $2 AND {column} IS NOT NULL"
        )))
        .bind(&cursor.tenant_id).bind(&cursor.content_hash)
        .fetch_optional(&mut *transaction).await.map_err(|e| at_stage("source_field_metadata", e))?;
        let Some(row) = row else {
            transaction.commit().await?;
            return Ok(SourceObservation::Missing);
        };
        let chars = u64::try_from(row.try_get::<i64, _>("chars")?)?;
        let expected_bytes = u64::try_from(row.try_get::<i64, _>("bytes")?)?;
        let source_md5: String = row.try_get("digest")?;
        let prefix: String = row.try_get("prefix")?;
        if field == payloads::SourceField::Atom
            && expected_bytes <= 4096
            && let Ok(reference) = serde_json::from_str::<ConversationBodyReference>(&prefix)
        {
            transaction.commit().await?;
            let reference = self
                .transfer_existing_body_reference(tenant, &reference, copy)
                .await?;
            return Ok(SourceObservation::Present(reference, source_md5));
        }
        let staging = format!(
            "migration-staging/conversation-v1/{}/{}",
            self.identity,
            Uuid::now_v7()
        );
        let mut writer = if copy {
            Some(
                self.target
                    .start_writer(&staging)
                    .await
                    .map_err(|e| at_stage("target_writer_start", e))?,
            )
        } else {
            None
        };
        let mut digest = blake3::Hasher::new();
        let mut offset = 0_u64;
        let mut bytes = 0_u64;
        while offset < chars {
            let chunk: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT substring({column} FROM $3 FOR 65536) FROM {table} WHERE tenant_id = $1 AND {id} = $2"
            )))
            .bind(&cursor.tenant_id).bind(&cursor.content_hash)
            .bind(i32::try_from(offset.checked_add(1).ok_or("character offset overflow")?)?)
            .fetch_one(&mut *transaction).await.map_err(|e| at_stage("source_field_chunk", e))?;
            if chunk.is_empty() {
                return Err("source ended before its declared character count".into());
            }
            offset += chunk.chars().count() as u64;
            bytes += chunk.len() as u64;
            digest.update(chunk.as_bytes());
            if let Some(writer) = &mut writer {
                writer
                    .write(Bytes::from(chunk))
                    .await
                    .map_err(|e| at_stage("target_chunk_write", e))?;
            }
        }
        transaction.commit().await?;
        if bytes != expected_bytes || offset != chars {
            return Err("source byte/character count mismatch".into());
        }
        let blake3_digest = digest.finalize().to_hex().to_string();
        let object = if let Some(writer) = writer {
            let staged = writer
                .finish_staged()
                .await
                .map_err(|e| at_stage("target_upload_finish", e))?;
            if staged.blake3_digest != blake3_digest || staged.size_bytes != expected_bytes {
                return Err("streamed transfer digest mismatch".into());
            }
            let object = self
                .target
                .promote_staged_text_to_cas(tenant, &staged)
                .await
                .map_err(|e| at_stage("target_cas_promote", e))?;
            self.target
                .delete(&staged.object_locator)
                .await
                .map_err(|e| at_stage("target_staging_remove", e))?;
            object
        } else {
            memeloop_token_center::archive::CasArchiveObject {
                object_locator: format!(
                    "tenants/{tenant}/cas/v1/blake3/{}/{blake3_digest}",
                    &blake3_digest[..2]
                ),
                blake3_digest,
                size_bytes: expected_bytes,
            }
        };
        Ok(SourceObservation::Present(
            ConversationBodyReference {
                conversation_body_v1: object,
                chars,
            },
            source_md5,
        ))
    }

    async fn transfer(&self, cursor: &Cursor) -> Result<Transfer> {
        let bytes = self
            .target
            .get_bounded(&transfer_key(&self.identity, cursor)?, 16384)
            .await?;
        let transfer: Transfer = serde_json::from_slice(&bytes)?;
        if transfer.format_version != 1
            || transfer.identity != self.identity
            || transfer.cursor != *cursor
        {
            return Err("transfer receipt identity mismatch".into());
        }
        Ok(transfer)
    }

    async fn copy(&self) -> Result<Checkpoint> {
        let mut checkpoint = self
            .load_checkpoint()
            .map_err(|e| at_stage("checkpoint_load", e))?;
        if checkpoint.copied {
            return Ok(checkpoint);
        }
        if checkpoint.copied_rows == 0 {
            checkpoint.expected_rows = u64::try_from(
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM semantic_atoms")
                    .fetch_one(&self.pool)
                    .await?,
            )?;
            save_checkpoint(&self.checkpoint, &checkpoint)?;
        }
        while let Some(cursor) = self
            .next_atom(&checkpoint.cursor)
            .await
            .map_err(|e| at_stage("atom_cursor", e))?
        {
            let (reference, source_md5) = self
                .source_reference(&cursor, true)
                .await
                .map_err(|e| at_stage("atom_source_transfer", e))?;
            let transfer = Transfer {
                format_version: 1,
                identity: self.identity.clone(),
                cursor: cursor.clone(),
                source_md5,
                reference,
            };
            let key = transfer_key(&self.identity, &cursor)?;
            self.target
                .put(&key, Bytes::from(serde_json::to_vec(&transfer)?))
                .await
                .map_err(|e| at_stage("atom_receipt_write", e))?;
            let checked = self
                .transfer(&cursor)
                .await
                .map_err(|e| at_stage("atom_receipt_read", e))?;
            if serde_json::to_vec(&checked)? != serde_json::to_vec(&transfer)? {
                return Err("transfer receipt readback mismatch".into());
            }
            checkpoint.copied_rows += 1;
            checkpoint.copied_bytes += transfer.reference.conversation_body_v1.size_bytes;
            checkpoint.ordered_digest =
                ordered_digest(&checkpoint.ordered_digest, &cursor, &transfer.reference);
            checkpoint.cursor = cursor;
            save_checkpoint(&self.checkpoint, &checkpoint)?;
        }
        if checkpoint.copied_rows != checkpoint.expected_rows {
            return Err(
                "source count changed; quiesce writers before restarting the inventory".into(),
            );
        }
        checkpoint.copied = true;
        save_checkpoint(&self.checkpoint, &checkpoint)?;
        Ok(checkpoint)
    }

    async fn verify(&self) -> Result<Checkpoint> {
        let mut checkpoint = self.load_checkpoint()?;
        if !checkpoint.copied || checkpoint.cutover_rows != 0 {
            return Err("verify requires a completed copy before cutover".into());
        }
        checkpoint.verified = false;
        checkpoint.verified_rows = 0;
        save_checkpoint(&self.checkpoint, &checkpoint)?;
        let mut cursor = Cursor::default();
        let mut count = 0_u64;
        let mut bytes = 0_u64;
        let mut digest = String::new();
        while let Some(next) = self.next_atom(&cursor).await? {
            let transfer = self.transfer(&next).await?;
            let (source, source_md5) = self.source_reference(&next, false).await?;
            if source_md5 != transfer.source_md5
                || serde_json::to_vec(&source)? != serde_json::to_vec(&transfer.reference)?
            {
                return Err("source differs from copied transfer".into());
            }
            self.target
                .verify_tenant_content(
                    Uuid::parse_str(&next.tenant_id)?,
                    &source.conversation_body_v1,
                )
                .await?;
            digest = ordered_digest(&digest, &next, &source);
            count += 1;
            bytes += source.conversation_body_v1.size_bytes;
            cursor = next;
        }
        if count != checkpoint.expected_rows
            || bytes != checkpoint.copied_bytes
            || digest != checkpoint.ordered_digest
        {
            return Err("full-copy count, byte or ordered hash mismatch".into());
        }
        checkpoint.verified_context_nodes = self.verify_context_nodes().await?;
        checkpoint.verified_rows = count;
        checkpoint.verified = true;
        save_checkpoint(&self.checkpoint, &checkpoint)?;
        Ok(checkpoint)
    }

    async fn verify_context_nodes(&self) -> Result<u64> {
        let mut tenant = String::new();
        let mut node = String::new();
        let mut count = 0_u64;
        loop {
            let row = sqlx::query(
                "SELECT n.tenant_id, n.node_hash, n.parent_hash, n.atom_hash, n.depth, p.depth AS parent_depth FROM context_nodes n LEFT JOIN context_nodes p ON p.tenant_id = n.tenant_id AND p.node_hash = n.parent_hash WHERE (n.tenant_id, n.node_hash) > ($1, $2) ORDER BY n.tenant_id, n.node_hash LIMIT 1",
            )
            .bind(&tenant).bind(&node).fetch_optional(&self.pool).await?;
            let Some(row) = row else { break };
            tenant = row.try_get("tenant_id")?;
            node = row.try_get("node_hash")?;
            let parent: Option<String> = row.try_get("parent_hash")?;
            let atom: String = row.try_get("atom_hash")?;
            let depth: i64 = row.try_get("depth")?;
            let parent_depth: Option<i64> = row.try_get("parent_depth")?;
            if depth <= 0
                || memeloop_token_center::conversation::digest_parts(parent.as_deref(), &atom)
                    != node
                || if parent.is_some() {
                    parent_depth.and_then(|depth| depth.checked_add(1)) != Some(depth)
                } else {
                    depth != 1
                }
            {
                return Err("conversation parent/order/hash reconstruction failed".into());
            }
            let transfer = self
                .transfer(&Cursor {
                    tenant_id: tenant.clone(),
                    content_hash: atom,
                })
                .await?;
            self.target
                .verify_tenant_content(
                    Uuid::parse_str(&tenant)?,
                    &transfer.reference.conversation_body_v1,
                )
                .await?;
            count += 1;
        }
        Ok(count)
    }

    fn verification_inputs(&self) -> Result<serde_json::Value> {
        let atoms = self.load_checkpoint()?;
        let mut inputs = serde_json::json!({
            "atoms": {"verified": atoms.verified, "rows": atoms.expected_rows,
                "bytes": atoms.copied_bytes, "digest": atoms.ordered_digest},
        });
        for extension in [
            "roots.json",
            "locators.json",
            "spools.json",
            "payloads.json",
            "reconstruction.json",
        ] {
            let bytes = std::fs::read(self.checkpoint.with_extension(extension))?;
            inputs[extension] = serde_json::json!(blake3::hash(&bytes).to_hex().to_string());
        }
        Ok(inputs)
    }

    fn require_all_verification(&self) -> Result<()> {
        let receipt: serde_json::Value = serde_json::from_reader(std::fs::File::open(
            self.checkpoint.with_extension("all.json"),
        )?)?;
        if receipt["format_version"] != 1
            || receipt["identity"] != self.identity
            || receipt["verified"] != true
            || receipt["inputs"] != self.verification_inputs()?
        {
            return Err("fresh all-source verification receipt required".into());
        }
        Ok(())
    }

    async fn verify_all_from(
        &self,
        source: &ArchiveStore,
        source_identity: &str,
        pepper: &[u8],
    ) -> Result<serde_json::Value> {
        let path = self.checkpoint.with_extension("all.json");
        let mut receipt = serde_json::json!({
            "format_version":1, "identity":self.identity, "verified":false,
            "complete_training_fidelity_certified":false,
        });
        // Invalidate the aggregate before any I/O. A failed rerun must never
        // leave an older green receipt authorizing source mutation.
        save_checkpoint(&path, &receipt)?;
        let before = inventory::inventory(&self.pool).await?;
        receipt["source_inventory"] = before.clone();
        save_checkpoint(&path, &receipt)?;
        inventory::require_complete(&before)?;
        receipt["durable_roots"] = serde_json::to_value(
            self.transfer_durable_roots(source, source_identity, true)
                .await?,
        )?;
        receipt["atoms"] = serde_json::to_value(self.verify().await?)?;
        receipt["locators"] = serde_json::to_value(
            self.transfer_locators_from(source, source_identity, true)
                .await?,
        )?;
        receipt["spools"] = serde_json::to_value(self.transfer_spools(pepper, true).await?)?;
        receipt["payloads"] = serde_json::to_value(self.transfer_payloads(true).await?)?;
        receipt["reconstruction"] = serde_json::to_value(self.reconstruct_dialogues(true).await?)?;
        let after = inventory::inventory(&self.pool).await?;
        inventory::require_complete(&after)?;
        if before != after {
            return Err("source inventory changed during all-source verification".into());
        }
        receipt["source_inventory"] = after;
        receipt["inputs"] = self.verification_inputs()?;
        receipt["verified"] = serde_json::json!(true);
        save_checkpoint(&path, &receipt)?;
        Ok(receipt)
    }

    async fn require_test_database(&self) -> Result<()> {
        let database: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&self.pool)
            .await?;
        if !(database.ends_with("_test") || database.starts_with("mtc_test_"))
            && !test_source_is_explicit(
                &database,
                &std::env::var("MTC_DATABASE_URL").unwrap_or_default(),
                std::env::var("MTC_OBJECT_MIGRATION_TEST_NAMESPACE")
                    .ok()
                    .as_deref(),
            )
        {
            return Err(
                "source mutation is restricted to an explicitly named TEST database".into(),
            );
        }
        Ok(())
    }

    async fn cutover_test(&self) -> Result<Checkpoint> {
        self.require_test_database().await?;
        let mut checkpoint = self.load_checkpoint()?;
        if !checkpoint.verified || checkpoint.verified_rows != checkpoint.expected_rows {
            return Err("cutover requires full count/hash/context verification".into());
        }
        self.require_reconstruction_receipt()?;
        self.require_all_verification()?;
        if !checkpoint.cutover_started && checkpoint.cutover_rows == 0 {
            self.verify().await?;
            self.reconstruct_dialogues(true).await?;
        }
        // Persist the transition before the first SQL commit. A lost commit
        // acknowledgement must resume the idempotent row updates, not verify
        // the already-replaced source as if no cutover had begun.
        if !checkpoint.cutover_started {
            checkpoint.cutover_started = true;
            save_checkpoint(&self.checkpoint, &checkpoint)?;
        }
        while let Some(cursor) = self.next_atom(&checkpoint.cutover_cursor).await? {
            let transfer = self.transfer(&cursor).await?;
            self.target
                .verify_tenant_content(
                    Uuid::parse_str(&cursor.tenant_id)?,
                    &transfer.reference.conversation_body_v1,
                )
                .await?;
            let encoded = serde_json::to_string(&transfer.reference)?;
            let changed = sqlx::query(
                "UPDATE semantic_atoms SET content_json = $3 WHERE tenant_id = $1 AND content_hash = $2 AND (md5(content_json) = $4 OR content_json = $3)",
            )
            .bind(&cursor.tenant_id).bind(&cursor.content_hash).bind(encoded).bind(&transfer.source_md5)
            .execute(&self.pool).await?;
            if changed.rows_affected() != 1 {
                return Err("source changed after verification; source retained".into());
            }
            checkpoint.cutover_rows += 1;
            checkpoint.cutover_cursor = cursor;
            save_checkpoint(&self.checkpoint, &checkpoint)?;
        }
        if checkpoint.cutover_rows != checkpoint.expected_rows {
            return Err("cutover count mismatch".into());
        }
        checkpoint.cutover_complete = true;
        save_checkpoint(&self.checkpoint, &checkpoint)?;
        Ok(checkpoint)
    }
}

async fn run(args: Args) -> Result<()> {
    if args.phase == Phase::PrepareExactImportObjects {
        return exact_import_plan::prepare_objects(args.exact_import_scope.as_deref().ok_or("exact import scope required")?, args.exact_import_reviewed_plan.as_deref().ok_or("reviewed plan required")?, args.exact_import_object_authorization.as_deref().ok_or("object authorization required")?, &args.checkpoint).await;
    }
    if args.exact_import_reviewed_plan.is_some() || args.exact_import_object_authorization.is_some() { return Err("object preparation inputs require prepare-exact-import-objects".into()); }
    if args.phase == Phase::PlanExactImport {
        return exact_import_plan::run(args.exact_import_scope.as_deref().ok_or("exact import scope required")?, &args.checkpoint).await;
    }
    if args.exact_import_scope.is_some() { return Err("exact-import-scope requires plan-exact-import".into()); }
    if args.phase == Phase::RecoverExactConversation {
        let plan = args
            .exact_recovery_plan
            .as_deref()
            .ok_or("exact recovery plan required")?;
        if let Some(handover) = args.exact_recovery_reviewed_handover.as_deref() {
            if args.exact_recovery_inspect {
                return Err("inspection and reviewed resume are exclusive".into());
            }
            let prior = args
                .exact_recovery_prior_receipt
                .as_deref()
                .ok_or("reviewed resume requires original receipt")?;
            return exact_recovery::resume_reviewed(plan, prior, handover, &args.checkpoint).await;
        }
        if args.exact_recovery_inspect {
            let prior = args.exact_recovery_prior_receipt.as_deref()
                .ok_or("inspection requires original recovery receipt")?;
            return exact_recovery::inspect(plan, prior, &args.checkpoint).await;
        }
        if args.exact_recovery_prior_receipt.is_some() {
            return Err("prior receipt is only accepted by read-only inspection".into());
        }
        return exact_recovery::run(plan, &args.checkpoint).await;
    }
    if args.exact_recovery_plan.is_some() || args.exact_recovery_inspect
        || args.exact_recovery_prior_receipt.is_some() || args.exact_recovery_reviewed_handover.is_some() {
        return Err("exact-recovery-plan requires recover-exact-conversation".into());
    }
    if args.online_copy && args.phase != Phase::CopyPayloads {
        return Err("--online-copy is only supported for --phase copy-payloads".into());
    }
    if args.online_field.is_some() && !args.online_copy {
        return Err("--online-field requires --online-copy".into());
    }
    let raw_copy = args.phase == Phase::CopyRawRequestTarget;
    let raw_reference = matches!(
        args.phase,
        Phase::RawRequestReference | Phase::CopyRawRequestTarget
    );
    if raw_copy && args.apply_references {
        return Err("copy-raw-request-target cannot apply references".into());
    }
    if raw_reference != args.raw_reference_plan.is_some() {
        return Err("raw-request-reference requires its dedicated raw-reference-plan".into());
    }
    if raw_reference && !args.receipt_ledger.is_empty() {
        return Err(
            "raw references create their own verified immutable proof, not semantic receipts"
                .into(),
        );
    }
    let references = args.phase == Phase::SemanticPayloadReferences;
    let readback = args.phase == Phase::SemanticReferenceReadback;
    if readback
        && (args.receipt_ledger.is_empty()
            || args.reference_audit_dir.is_empty()
            || args.reference_batch == 0
            || args.apply_references)
    {
        return Err(
            "semantic readback requires receipt/audit directories, a nonzero batch and no apply"
                .into(),
        );
    }
    if !readback && !args.reference_audit_dir.is_empty() {
        return Err("reference-audit-dir requires semantic-reference-readback".into());
    }
    if references && (args.receipt_ledger.is_empty() || args.reference_batch == 0) {
        return Err(
            "semantic references require receipt ledgers and a nonzero operational batch".into(),
        );
    }
    if !references
        && !readback
        && !raw_reference
        && (!args.receipt_ledger.is_empty() || args.apply_references)
    {
        return Err("receipt/apply arguments require semantic-payload-references".into());
    }
    if args.phase != Phase::Inventory
        && !args.writers_quiesced
        && !args.online_copy
        && !references
        && !readback
        && !raw_reference
    {
        return Err("copy/verify/cutover require --writers-quiesced; no concurrent legacy writer is supported".into());
    }
    let plan = payloads::OnlinePlan::new(args.online_shards, args.online_shard)?;
    if !args.online_copy
        && (args.online_shards != 1
            || args.online_shard != 0
            || args.import_online_ledger.is_some())
    {
        return Err("online partition/import arguments require --online-copy".into());
    }
    let config = Config::from_env()?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&config.database_url)
        .await?;
    if args.phase == Phase::Inventory {
        let value = inventory::inventory(&pool).await?;
        println!("{value}");
        return inventory::require_complete(&value);
    }
    let mut source = url::Url::parse(&config.database_url)?;
    source
        .set_password(None)
        .map_err(|_| "invalid database URL")?;
    source
        .set_username("")
        .map_err(|_| "invalid database URL")?;
    let target_identity = serde_json::to_vec(&(
        &config.archive_backend,
        &config.archive_path,
        &config.s3_endpoint,
        &config.s3_bucket,
    ))?;
    let identity = blake3::hash(&[source.as_str().as_bytes(), &target_identity].concat())
        .to_hex()
        .to_string();
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(args.checkpoint.with_extension("lock"))?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    let mut advisory = pool.acquire().await?;
    if references || readback || raw_reference {
        let source: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock_shared(70720261029)")
            .fetch_one(&mut *advisory)
            .await?;
        let apply: bool = if references || raw_reference {
            sqlx::query_scalar("SELECT pg_try_advisory_lock(70720261031)")
                .fetch_one(&mut *advisory)
                .await?
        } else {
            true
        };
        if !source || !apply {
            advisory.close().await?;
            return Err(
                "another incompatible migration or semantic reference worker is active".into(),
            );
        }
    } else if args.online_copy && plan.shards > 1 {
        if let Err(error) = payloads::lock_online_shard(&mut advisory, plan, &identity).await {
            advisory.close().await?;
            return Err(error);
        }
    } else {
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(70720261029)")
            .fetch_one(&mut *advisory)
            .await?;
        if !acquired {
            return Err("another conversation migration holds the source lock".into());
        }
    }
    let object_source = if std::env::var_os("MTC_SOURCE_S3_ENDPOINT").is_some() {
        Some(ArchiveStore::from_config(&locators::source_config(&config)?).await?)
    } else {
        None
    };
    let runner = Runner {
        pool: pool.clone(),
        source: object_source,
        target: ArchiveStore::from_config(&config).await?,
        checkpoint: args.checkpoint,
        identity,
    };
    if raw_reference {
        let plan = serde_json::from_reader(std::fs::File::open(
            args.raw_reference_plan
                .as_ref()
                .ok_or("raw reference plan missing")?,
        )?)?;
        let result = runner
            .raw_plan_input(&config, plan, raw_copy, args.apply_references)
            .await;
        advisory.close().await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if readback {
        let result = runner
            .readback_semantic_references(
                &config,
                &args.receipt_ledger,
                &args.reference_audit_dir,
                args.reference_batch,
            )
            .await;
        advisory.close().await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if references {
        let result = runner
            .externalize_semantic_payloads(
                &config,
                &args.receipt_ledger,
                args.reference_batch,
                args.apply_references,
            )
            .await;
        advisory.close().await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if args.phase == Phase::VerifyAll {
        let source_config = locators::source_config(&config)?;
        let source_identity = blake3::hash(&serde_json::to_vec(&(
            &runner.identity,
            &source_config.s3_endpoint,
            &source_config.s3_bucket,
        ))?)
        .to_hex()
        .to_string();
        let source = ArchiveStore::from_config(&source_config).await?;
        let result = runner
            .verify_all_from(&source, &source_identity, config.key_pepper.as_bytes())
            .await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if matches!(
        args.phase,
        Phase::CopyDurableRoots | Phase::VerifyDurableRoots
    ) {
        let source_config = locators::source_config(&config)?;
        let source_identity = blake3::hash(&serde_json::to_vec(&(
            &runner.identity,
            &source_config.s3_endpoint,
            &source_config.s3_bucket,
        ))?)
        .to_hex()
        .to_string();
        let source = ArchiveStore::from_config(&source_config).await?;
        let result = runner
            .transfer_durable_roots(
                &source,
                &source_identity,
                args.phase == Phase::VerifyDurableRoots,
            )
            .await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if args.phase == Phase::CutoverLocatorsTest {
        let result = runner.cutover_locators_test().await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if matches!(args.phase, Phase::Reconstruct | Phase::VerifyReconstruction) {
        let result = runner
            .reconstruct_dialogues(args.phase == Phase::VerifyReconstruction)
            .await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if matches!(args.phase, Phase::CopyPayloads | Phase::VerifyPayloads) {
        if args.online_copy {
            let result = runner
                .copy_payloads_online_partition_filtered(
                    plan,
                    args.import_online_ledger.as_deref(),
                    matches!(args.online_field, Some(OnlineField::SemanticPayload)),
                )
                .await;
            // Close the session, releasing every layout/shard/source lock even
            // when the copy failed. Never return a session-locked connection to the pool.
            advisory.close().await?;
            println!("{}", serde_json::to_string(&result?)?);
            return Ok(());
        }
        let result = runner
            .transfer_payloads(args.phase == Phase::VerifyPayloads)
            .await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if matches!(args.phase, Phase::CopySpools | Phase::VerifySpools) {
        let result = runner
            .transfer_spools(
                config.key_pepper.as_bytes(),
                args.phase == Phase::VerifySpools,
            )
            .await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    if matches!(args.phase, Phase::CopyLocators | Phase::VerifyLocators) {
        let result = runner
            .transfer_locators(&config, args.phase == Phase::VerifyLocators)
            .await;
        sqlx::query("SELECT pg_advisory_unlock(70720261029)")
            .execute(&mut *advisory)
            .await?;
        println!("{}", serde_json::to_string(&result?)?);
        return Ok(());
    }
    let result = match args.phase {
        Phase::Copy => runner.copy().await,
        Phase::Verify => runner.verify().await,
        Phase::CutoverTest => runner.cutover_test().await,
        Phase::Inventory => unreachable!(),
        Phase::CopyDurableRoots
        | Phase::VerifyDurableRoots
        | Phase::CopyLocators
        | Phase::CutoverLocatorsTest
        | Phase::VerifyLocators
        | Phase::CopySpools
        | Phase::VerifySpools
        | Phase::CopyPayloads
        | Phase::VerifyPayloads
        | Phase::Reconstruct
        | Phase::VerifyReconstruction
        | Phase::VerifyAll
        | Phase::SemanticPayloadReferences
        | Phase::SemanticReferenceReadback
        | Phase::RawRequestReference
        | Phase::CopyRawRequestTarget
        | Phase::RecoverExactConversation
        | Phase::PlanExactImport
        | Phase::PrepareExactImportObjects => {
            unreachable!()
        }
    };
    sqlx::query("SELECT pg_advisory_unlock(70720261029)")
        .execute(&mut *advisory)
        .await?;
    println!("{}", serde_json::to_string(&result?)?);
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", safe_failure(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "conversation_object_migration_tests.rs"]
mod tests;

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[test]
    fn reports_internal_code_and_redacts_conflict_details() {
        let error = at_stage("exact_canonical_writer", memeloop_token_center::error::AppError::Internal { code: "exact_project_failed", facts: Default::default() });
        assert_eq!(safe_failure(error.as_ref())["diagnostic"], "exact_project_failed");
        let error = at_stage("exact_canonical_writer", memeloop_token_center::error::AppError::Conflict("private-source-and-credentials".into()));
        let report = safe_failure(error.as_ref());
        assert_eq!(report["diagnostic"], "conflict");
        assert!(!report.to_string().contains("private-source"));
    }

    #[test]
    fn reports_static_stages_without_error_payload_or_credentials() {
        let error = at_stage(
            "atom_source_transfer",
            at_stage(
                "source_field_chunk",
                std::io::Error::other("https://user:password@host/private-source-body"),
            ),
        );
        let report = safe_failure(error.as_ref());
        assert_eq!(
            report["stages"],
            serde_json::json!(["atom_source_transfer", "source_field_chunk"])
        );
        assert_eq!(report["category"], "filesystem_or_transport");
        assert!(!report.to_string().contains("password"));
        assert!(!report.to_string().contains("private-source-body"));
    }
}
