//! SeaORM-based PostgreSQL backend for yauth.
//!
//! Self-contained — entities and repo implementations live here, not in `seaorm_common`.
//! Shared helpers (`sea_err`, `to_tz`, etc.) are imported from `seaorm_common`.

use std::sync::Arc;

use sea_orm::DatabaseConnection;

use crate::repo::{DatabaseBackend, Repositories};

// Local entities (PG-specific)
pub mod entities;

// Shared helpers from seaorm_common
use crate::backends::seaorm_common::{opt_to_tz, sea_conflict, sea_err, to_tz};

/// Create `entity`'s table unless it already resolves on the connection's
/// `search_path`.
///
/// The ephemeral tables (rate limits, challenges, revocations) are created on
/// first use. A bare `CREATE TABLE IF NOT EXISTS` is not enough for that:
/// Postgres checks CREATE on the target schema *before* it looks for the
/// table, so a deployment whose migrations already made these tables, and
/// which connects as a rows-only role (no DDL), is refused on every first use.
/// Probing with `to_regclass` first needs no privilege at all, and the DDL
/// still runs, unchanged, wherever the table is genuinely missing.
pub(super) async fn ensure_table<E: sea_orm::EntityTrait>(
    db: &DatabaseConnection,
    entity: E,
) -> Result<(), crate::repo::RepoError> {
    use sea_orm::{ConnectionTrait, Schema, Statement};

    let backend = db.get_database_backend();
    let name = match entity.schema_name() {
        Some(schema) => format!("{schema}.{}", entity.table_name()),
        None => entity.table_name().to_string(),
    };
    let present = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT to_regclass($1) IS NOT NULL AS present",
            [name.into()],
        ))
        .await
        .map_err(sea_err)?
        .map(|row| row.try_get::<bool>("", "present"))
        .transpose()
        .map_err(sea_err)?
        .unwrap_or(false);
    if present {
        return Ok(());
    }
    let stmt = Schema::new(backend)
        .create_table_from_entity(entity)
        .if_not_exists()
        .to_owned();
    db.execute_unprepared(&backend.build(&stmt).to_string())
        .await
        .map_err(sea_err)?;
    Ok(())
}

// Core repo modules (always compiled)
mod audit_repo;
mod challenge_repo;
mod rate_limit_repo;
mod revocation_repo;
mod session_ops_repo;
mod user_repo;

// Feature-gated repo modules
#[cfg(feature = "account-lockout")]
mod account_lockout_repo;
#[cfg(feature = "api-key")]
mod api_key_repo;
#[cfg(feature = "bearer")]
mod bearer_repo;
#[cfg(feature = "organizations")]
mod invitation_repo;
#[cfg(feature = "magic-link")]
mod magic_link_repo;
#[cfg(feature = "organizations")]
mod membership_repo;
#[cfg(feature = "mfa")]
mod mfa_repo;
#[cfg(feature = "oauth2-server")]
mod oauth2_server_repo;
#[cfg(feature = "oauth")]
mod oauth_repo;
#[cfg(feature = "organizations")]
mod organization_repo;
#[cfg(feature = "passkey")]
mod passkey_repo;
#[cfg(feature = "email-password")]
mod password_repo;
#[cfg(feature = "webhooks")]
mod webhooks_repo;

// Re-export repo structs for build_repositories()
use audit_repo::*;
use challenge_repo::*;
use rate_limit_repo::*;
use revocation_repo::*;
use session_ops_repo::*;
use user_repo::*;

#[cfg(feature = "account-lockout")]
use account_lockout_repo::*;
#[cfg(feature = "api-key")]
use api_key_repo::*;
#[cfg(feature = "bearer")]
use bearer_repo::*;
#[cfg(feature = "organizations")]
use invitation_repo::*;
#[cfg(feature = "magic-link")]
use magic_link_repo::*;
#[cfg(feature = "organizations")]
use membership_repo::*;
#[cfg(feature = "mfa")]
use mfa_repo::*;
#[cfg(feature = "oauth")]
use oauth_repo::*;
#[cfg(feature = "oauth2-server")]
use oauth2_server_repo::*;
#[cfg(feature = "organizations")]
use organization_repo::*;
#[cfg(feature = "passkey")]
use passkey_repo::*;
#[cfg(feature = "email-password")]
use password_repo::*;
#[cfg(feature = "webhooks")]
use webhooks_repo::*;

/// SeaORM-based PostgreSQL backend.
pub struct SeaOrmPgBackend {
    db: DatabaseConnection,
}

impl SeaOrmPgBackend {
    /// Create from an existing `DatabaseConnection`.
    pub fn from_connection(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Get a reference to the underlying connection.
    pub fn connection(&self) -> &DatabaseConnection {
        &self.db
    }
}

impl DatabaseBackend for SeaOrmPgBackend {
    fn repositories(&self) -> Repositories {
        build_repositories(&self.db)
    }
}

/// Build the `Repositories` struct from a `DatabaseConnection`.
fn build_repositories(db: &DatabaseConnection) -> Repositories {
    Repositories {
        users: Arc::new(SeaOrmUserRepo::new(db.clone())),
        sessions: Arc::new(SeaOrmSessionRepo::new(db.clone())),
        audit: Arc::new(SeaOrmAuditLogRepo::new(db.clone())),
        session_ops: Arc::new(SeaOrmSessionOpsRepo::new(db.clone())),
        challenges: Arc::new(SeaOrmChallengeRepo::new(db.clone())),
        rate_limits: Arc::new(SeaOrmRateLimitRepo::new(db.clone())),
        revocations: Arc::new(SeaOrmRevocationRepo::new(db.clone())),

        #[cfg(feature = "email-password")]
        passwords: Arc::new(SeaOrmPasswordRepo::new(db.clone())),
        #[cfg(feature = "email-password")]
        email_verifications: Arc::new(SeaOrmEmailVerificationRepo::new(db.clone())),
        #[cfg(feature = "email-password")]
        password_resets: Arc::new(SeaOrmPasswordResetRepo::new(db.clone())),

        #[cfg(feature = "passkey")]
        passkeys: Arc::new(SeaOrmPasskeyRepo::new(db.clone())),

        #[cfg(feature = "mfa")]
        totp: Arc::new(SeaOrmTotpRepo::new(db.clone())),
        #[cfg(feature = "mfa")]
        backup_codes: Arc::new(SeaOrmBackupCodeRepo::new(db.clone())),

        #[cfg(feature = "oauth")]
        oauth_accounts: Arc::new(SeaOrmOauthAccountRepo::new(db.clone())),
        #[cfg(feature = "oauth")]
        oauth_states: Arc::new(SeaOrmOauthStateRepo::new(db.clone())),

        #[cfg(feature = "api-key")]
        api_keys: Arc::new(SeaOrmApiKeyRepo::new(db.clone())),

        #[cfg(feature = "bearer")]
        refresh_tokens: Arc::new(SeaOrmRefreshTokenRepo::new(db.clone())),

        #[cfg(feature = "magic-link")]
        magic_links: Arc::new(SeaOrmMagicLinkRepo::new(db.clone())),

        #[cfg(feature = "oauth2-server")]
        oauth2_clients: Arc::new(SeaOrmOauth2ClientRepo::new(db.clone())),
        #[cfg(feature = "oauth2-server")]
        authorization_codes: Arc::new(SeaOrmAuthorizationCodeRepo::new(db.clone())),
        #[cfg(feature = "oauth2-server")]
        consents: Arc::new(SeaOrmConsentRepo::new(db.clone())),
        #[cfg(feature = "oauth2-server")]
        device_codes: Arc::new(SeaOrmDeviceCodeRepo::new(db.clone())),

        #[cfg(feature = "account-lockout")]
        account_locks: Arc::new(SeaOrmAccountLockRepo::new(db.clone())),
        #[cfg(feature = "account-lockout")]
        unlock_tokens: Arc::new(SeaOrmUnlockTokenRepo::new(db.clone())),

        #[cfg(feature = "webhooks")]
        webhooks_repo: Arc::new(SeaOrmWebhookRepo::new(db.clone())),
        #[cfg(feature = "webhooks")]
        webhook_deliveries: Arc::new(SeaOrmWebhookDeliveryRepo::new(db.clone())),

        // Organizations primitive (issue #87) — concrete impl deferred.
        #[cfg(feature = "organizations")]
        organizations: Arc::new(SeaOrmOrganizationRepo::new(db.clone())),
        #[cfg(feature = "organizations")]
        memberships: Arc::new(SeaOrmMembershipRepo::new(db.clone())),
        #[cfg(feature = "organizations")]
        invitations: Arc::new(SeaOrmInvitationRepo::new(db.clone())),
        #[cfg(feature = "organizations")]
        organization_domains: Arc::new(crate::repo::StubOrganizationDomainRepo::new("seaorm-pg")),
        #[cfg(feature = "organizations")]
        organization_policies: Arc::new(crate::repo::StubOrganizationPolicyRepo::new("seaorm-pg")),
        // Issue #93 SSO connection + external identity repos land as follow-up; stub for now.
        #[cfg(feature = "organizations")]
        sso_connections: Arc::new(crate::repo::StubSsoConnectionRepo::new("seaorm-pg")),
        #[cfg(feature = "organizations")]
        external_identities: Arc::new(crate::repo::StubExternalIdentityRepo::new("seaorm-pg")),
        #[cfg(feature = "organizations")]
        sso_login_states: Arc::new(crate::repo::StubSsoLoginStateRepo::new("seaorm-pg")),
        #[cfg(feature = "audit-export")]
        audit_export_destinations: Arc::new(crate::repo::StubAuditExportDestinationRepo::new(
            "seaorm-pg",
        )),
        #[cfg(feature = "audit-export")]
        audit_outbox: Arc::new(crate::repo::StubAuditOutboxRepo::new("seaorm-pg")),
    }
}

#[cfg(test)]
mod ensure_table_tests {
    //! The ephemeral tables must be usable by a role that holds rows only.
    //!
    //! Live: runs against `SEAORM_PG_DATABASE_URL` (or `DATABASE_URL`) and
    //! self-skips without one, like `challenge_repo`'s claim tests. The
    //! connection must be able to create schemas and roles.

    use sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    use super::challenge_repo::SeaOrmChallengeRepo;
    use super::rate_limit_repo::SeaOrmRateLimitRepo;
    use super::revocation_repo::SeaOrmRevocationRepo;
    use crate::repo::{ChallengeRepository, RateLimitRepository, RevocationRepository};

    async fn single_connection() -> Option<DatabaseConnection> {
        let url = std::env::var("SEAORM_PG_DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .ok()?;
        // One connection, so the session's `SET ROLE` and `search_path` hold
        // for every statement the repositories run.
        let mut opts = ConnectOptions::new(url);
        opts.max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        match Database::connect(opts).await {
            Ok(db) => Some(db),
            Err(e) => {
                eprintln!("seaorm-pg connection failed: {e}, skipping");
                None
            }
        }
    }

    #[tokio::test]
    async fn a_rows_only_role_uses_tables_that_already_exist() {
        let Some(db) = single_connection().await else {
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let schema = format!("yauth_rows_only_{nanos}");
        let role = format!("yauth_rows_only_{nanos}");
        let run = |sql: String| {
            let db = db.clone();
            async move { db.execute_unprepared(&sql).await }
        };

        // As the owner: a scratch schema holding the three tables, made the
        // way a first use (or a migration) makes them.
        run(format!("CREATE SCHEMA {schema}")).await.unwrap();
        run(format!("SET search_path TO {schema}")).await.unwrap();
        for result in [
            super::ensure_table(&db, super::entities::rate_limits::Entity).await,
            super::ensure_table(&db, super::entities::revocations::Entity).await,
            super::ensure_table(&db, super::entities::challenges::Entity).await,
        ] {
            result.unwrap();
        }
        run(format!(
            "CREATE ROLE {role} NOLOGIN;
             GRANT USAGE ON SCHEMA {schema} TO {role};
             GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO {role};"
        ))
        .await
        .unwrap();

        // As the rows-only role: no CREATE on the schema.
        run(format!("SET ROLE {role}")).await.unwrap();
        let (task_db, task_schema) = (db.clone(), schema.clone());
        let outcome = tokio::spawn(async move {
            let db = task_db;
            let schema = task_schema;
            let run = |sql: String| {
                let db = db.clone();
                async move { db.execute_unprepared(&sql).await }
            };
            // The test bites: the bare DDL the repositories used to run is refused.
            let bare = run(format!(
                "CREATE TABLE IF NOT EXISTS {schema}.yauth_rate_limits (key text PRIMARY KEY)"
            ))
            .await
            .expect_err("a rows-only role must not pass CREATE TABLE IF NOT EXISTS");
            assert!(bare.to_string().contains("permission denied"), "{bare}");

            let limits = SeaOrmRateLimitRepo::new(db.clone());
            let result = limits.check_rate_limit("rows-only", 5, 60).await.unwrap();
            assert!(result.allowed);

            let revocations = SeaOrmRevocationRepo::new(db.clone());
            revocations
                .revoke_token("rows-only-jti", std::time::Duration::from_secs(60))
                .await
                .unwrap();
            assert!(revocations.is_token_revoked("rows-only-jti").await.unwrap());

            let challenges = SeaOrmChallengeRepo::new(db.clone());
            challenges
                .set_challenge("rows-only", serde_json::json!({"n": 1}), 60)
                .await
                .unwrap();
            assert_eq!(
                challenges.get_challenge("rows-only").await.unwrap(),
                Some(serde_json::json!({"n": 1}))
            );
        })
        .await;
        // Clean up whatever the assertions above decided.
        run("RESET ROLE".into()).await.unwrap();
        run(format!("DROP SCHEMA {schema} CASCADE; DROP ROLE {role}"))
            .await
            .unwrap();
        if let Err(failed) = outcome {
            std::panic::resume_unwind(failed.into_panic());
        }
    }
}
