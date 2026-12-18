use crate::auth::email::EmailService;
use crate::config::YAuthConfig;
use crate::plugin::{AuthEvent, EventResponse, PluginContext, YAuthPlugin};
use crate::repo::Repositories;
use std::sync::Arc;
use uuid::Uuid;

#[cfg(feature = "diesel-pg-backend")]
pub type DbPool =
    diesel_async_crate::pooled_connection::deadpool::Pool<diesel_async_crate::AsyncPgConnection>;

#[derive(Clone)]
pub struct YAuthState {
    pub repos: Repositories,
    pub config: Arc<YAuthConfig>,
    pub dummy_hash: String,
    pub email_service: Option<EmailService>,
    pub plugins: Arc<Vec<Box<dyn YAuthPlugin>>>,
    #[cfg(feature = "email-password")]
    pub email_password_config: crate::config::EmailPasswordConfig,
    #[cfg(feature = "bearer")]
    pub bearer_config: crate::config::BearerConfig,
    /// Pre-parsed asymmetric signing material. `None` when `signing_algorithm`
    /// is HS256 or the `asymmetric-jwt` feature is disabled. Populated once
    /// at `YAuthBuilder::build()` time so PEMs are not re-parsed per request.
    #[cfg(feature = "asymmetric-jwt")]
    pub signing_keys: Option<Arc<crate::auth::signing::SigningKeys>>,
    #[cfg(feature = "mfa")]
    pub mfa_config: crate::config::MfaConfig,
    #[cfg(feature = "oauth")]
    pub oauth_config: crate::config::OAuthConfig,
    /// Whether OAuth callback may auto-link a new `(provider, sub)` onto an
    /// existing user by verified email when that user has no prior link for
    /// `provider` (security audit ADMIN-3). Defaults to `true`; disable via
    /// [`crate::YAuthBuilder::with_oauth_email_linking(false)`] on strict
    /// sub-only deployments.
    #[cfg(feature = "oauth")]
    pub oauth_allow_email_linking: bool,
    /// OAuth provider names whose omitted (`None`) `email_verified` claim is
    /// treated as verified (e.g. Microsoft Entra ID). Explicit `Some(false)` is
    /// never treated as verified, and unlisted providers fail closed when
    /// `email_verified` is absent. Configured via
    /// [`crate::YAuthBuilder::with_oauth_trusted_email_providers`].
    #[cfg(feature = "oauth")]
    pub oauth_trusted_email_providers: std::collections::HashSet<String>,
    /// Whether all OAuth logins (including brand-new user creation and
    /// returning-subject logins) require a verified email address (ADM-02).
    /// Defaults to `false` for backward compatibility; enable via
    /// [`crate::YAuthBuilder::with_oauth_require_verified_email(true)`].
    #[cfg(feature = "oauth")]
    pub oauth_require_verified_email: bool,
    #[cfg(feature = "magic-link")]
    pub magic_link_config: crate::config::MagicLinkConfig,
    #[cfg(feature = "oauth2-server")]
    pub oauth2_server_config: crate::config::OAuth2ServerConfig,
    #[cfg(feature = "account-lockout")]
    pub account_lockout_config: crate::config::AccountLockoutConfig,
    #[cfg(feature = "oidc")]
    pub oidc_config: crate::config::OidcConfig,
    #[cfg(feature = "admin")]
    pub admin_config: crate::config::AdminConfig,
}

impl YAuthState {
    pub fn emit_event(&self, event: &AuthEvent) -> EventResponse {
        let ctx = PluginContext::new(self);
        for plugin in self.plugins.iter() {
            let response = plugin.on_event(event, &ctx);
            match response {
                EventResponse::Continue => continue,
                other => return other,
            }
        }
        EventResponse::Continue
    }

    pub async fn should_auto_admin(&self) -> bool {
        if !self.config.auto_admin_first_user {
            return false;
        }
        match self.repos.users.any_exists().await {
            Ok(exists) => !exists,
            Err(_) => false,
        }
    }

    pub async fn write_audit_log(
        &self,
        user_id: Option<Uuid>,
        event_type: &str,
        metadata: Option<serde_json::Value>,
        ip_address: Option<String>,
    ) {
        self.write_audit_log_scoped(user_id, None, event_type, metadata, ip_address)
            .await
    }

    /// Insert an audit row AND fan-out to the audit-export outbox.
    ///
    /// Ordering: audit.create FIRST, then enqueue_for_audit. If the audit
    /// insert fails, no outbox row is enqueued — this satisfies the
    /// pentest case 7 ("outbox transactional"). The memory backend uses a
    /// single mutex inside enqueue_for_audit so per-org routing is
    /// consistent under concurrent inserts.
    ///
    /// `organization_id`, when `Some`, scopes the audit to a specific org —
    /// per-org destinations match only on identical `organization_id` per
    /// the cross-org leakage pentest.
    pub async fn write_audit_log_scoped(
        &self,
        user_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        event_type: &str,
        metadata: Option<serde_json::Value>,
        ip_address: Option<String>,
    ) {
        let audit_id = Uuid::now_v7();
        let new_log = crate::domain::NewAuditLog {
            id: audit_id,
            user_id,
            event_type: event_type.to_string(),
            metadata,
            ip_address,
            created_at: chrono::Utc::now().naive_utc(),
        };
        if let Err(e) = self.repos.audit.create(new_log).await {
            crate::otel::record_error("audit_log_write_failed", &e);
            // Audit insert failed — DO NOT enqueue outbox. Pentest 7.
            return;
        }

        #[cfg(feature = "audit-export")]
        {
            // Enqueue outbox rows for each matching destination. Failures
            // here log but never roll back — the audit row is the source
            // of truth, and operators can use the replay endpoint to
            // re-enqueue if the outbox transiently failed.
            if let Err(e) = self
                .repos
                .audit_outbox
                .enqueue_for_audit(audit_id, organization_id)
                .await
            {
                crate::otel::record_error("audit_outbox_enqueue_failed", &e);
            }
        }
        // Silence unused-var when audit-export is off.
        #[cfg(not(feature = "audit-export"))]
        let _ = organization_id;
    }
}
