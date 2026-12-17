pub mod auth;
pub mod backends;
pub mod config;
pub mod domain;
pub mod error;
pub mod middleware;
pub mod plugin;
pub mod repo;
pub mod state;

pub(crate) mod otel;

pub mod plugins;

/// Root-level OAuth discovery helper for MCP servers (RFC 9728 + RFC 8414).
#[cfg(feature = "oauth2-server")]
pub mod mcpauth;

#[cfg(feature = "openapi")]
pub mod routes_meta;

#[cfg(feature = "telemetry")]
pub mod telemetry;

/// Validate a PostgreSQL schema name to prevent SQL injection.
/// PostgreSQL unquoted identifiers: `[a-z_][a-z0-9_$]*`, max 63 chars.
#[cfg(feature = "diesel-pg-backend")]
pub(crate) fn validate_schema_name(
    name: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if name.is_empty() || name.len() > 63 {
        return Err(format!("Invalid schema name '{}': must be 1-63 characters", name).into());
    }
    let first = name.as_bytes()[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(format!("Invalid schema name '{}': must start with a-z or _", name).into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(format!(
            "Invalid schema name '{}': only lowercase letters, digits, and underscores allowed",
            name
        )
        .into());
    }
    Ok(())
}

pub mod prelude {
    pub use crate::YAuthBuilder;
    pub use crate::config::*;
    pub use crate::error::{ApiError, api_err};
    pub use crate::plugin::{AuthEvent, EventResponse, PluginContext, YAuthPlugin};
    pub use crate::state::YAuthState;
    pub use std::time::Duration;
}

use axum::Router;
use config::YAuthConfig;
use plugin::YAuthPlugin;
use repo::{DatabaseBackend, RepoError};
use state::YAuthState;

pub struct YAuth {
    state: YAuthState,
}

impl YAuth {
    pub fn router(&self) -> Router<YAuthState> {
        let ctx = plugin::PluginContext::new(&self.state);
        let mut public_router = Router::new();
        let mut protected_router = Router::new();

        // Public core routes (config endpoint — no auth required)
        public_router = public_router.merge(crate::plugins::core_public_routes());

        // Core routes (session + logout) require authentication
        protected_router = protected_router.merge(crate::plugins::core_routes(&ctx));

        // Mount plugin routes — public and protected separately
        for plugin in self.state.plugins.iter() {
            if let Some(public) = plugin.public_routes(&ctx) {
                public_router = public_router.merge(public);
            }
            if let Some(protected) = plugin.protected_routes(&ctx) {
                protected_router = protected_router.merge(protected);
            }
        }

        // Apply auth middleware to all protected routes
        let protected_router = protected_router.layer(axum::middleware::from_fn_with_state(
            self.state.clone(),
            middleware::auth_middleware,
        ));

        public_router
            .merge(protected_router)
            .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)) // 1 MB
    }

    pub fn state(&self) -> &YAuthState {
        &self.state
    }

    pub fn into_state(self) -> YAuthState {
        self.state
    }
}

pub struct YAuthBuilder {
    backend: Box<dyn DatabaseBackend>,
    config: YAuthConfig,
    plugins: Vec<Box<dyn YAuthPlugin>>,
    #[cfg(feature = "email-password")]
    email_password_config: Option<config::EmailPasswordConfig>,
    #[cfg(feature = "passkey")]
    passkey_config: Option<config::PasskeyConfig>,
    #[cfg(feature = "mfa")]
    mfa_config: Option<config::MfaConfig>,
    #[cfg(feature = "oauth")]
    oauth_config: Option<config::OAuthConfig>,
    #[cfg(feature = "oauth")]
    oauth_allow_email_linking: bool,
    #[cfg(feature = "oauth")]
    oauth_trusted_email_providers: std::collections::HashSet<String>,
    #[cfg(feature = "oauth")]
    oauth_require_verified_email: bool,
    #[cfg(feature = "bearer")]
    bearer_config: Option<config::BearerConfig>,
    #[cfg(feature = "magic-link")]
    magic_link_config: Option<config::MagicLinkConfig>,
    #[cfg(feature = "oauth2-server")]
    oauth2_server_config: Option<config::OAuth2ServerConfig>,
    #[cfg(feature = "account-lockout")]
    account_lockout_config: Option<config::AccountLockoutConfig>,
    #[cfg(feature = "webhooks")]
    webhook_config: Option<config::WebhookConfig>,
    #[cfg(feature = "audit-export")]
    audit_export_config: Option<config::AuditExportConfig>,
    #[cfg(feature = "oidc")]
    oidc_config: Option<config::OidcConfig>,
    #[cfg(feature = "admin")]
    admin_config: Option<config::AdminConfig>,
    #[cfg(feature = "redis")]
    redis: Option<(redis::aio::ConnectionManager, String)>,
    /// Optional pre-built SMTP transport (F4). When set **and** `config.smtp`
    /// is `Some`, `build()` constructs the email service from this shared
    /// transport instead of building its own from the config credentials, so
    /// the host can build one `AsyncSmtpTransport<Tokio1Executor>` at boot and
    /// share its connection pool across every consumer. `None` (the default)
    /// keeps the original config-built path — the seam is purely additive.
    injected_email_transport: Option<lettre::AsyncSmtpTransport<lettre::Tokio1Executor>>,
    injected_email_templates: Option<std::sync::Arc<dyn auth::email::AuthEmailTemplates>>,
}

impl YAuthBuilder {
    pub fn new(backend: impl DatabaseBackend + 'static, config: YAuthConfig) -> Self {
        Self {
            backend: Box::new(backend),
            config,
            plugins: Vec::new(),
            #[cfg(feature = "email-password")]
            email_password_config: None,
            #[cfg(feature = "passkey")]
            passkey_config: None,
            #[cfg(feature = "mfa")]
            mfa_config: None,
            #[cfg(feature = "oauth")]
            oauth_config: None,
            #[cfg(feature = "oauth")]
            oauth_allow_email_linking: true,
            #[cfg(feature = "oauth")]
            oauth_trusted_email_providers: std::collections::HashSet::new(),
            #[cfg(feature = "oauth")]
            oauth_require_verified_email: false,
            #[cfg(feature = "bearer")]
            bearer_config: None,
            #[cfg(feature = "magic-link")]
            magic_link_config: None,
            #[cfg(feature = "oauth2-server")]
            oauth2_server_config: None,
            #[cfg(feature = "account-lockout")]
            account_lockout_config: None,
            #[cfg(feature = "webhooks")]
            webhook_config: None,
            #[cfg(feature = "audit-export")]
            audit_export_config: None,
            #[cfg(feature = "oidc")]
            oidc_config: None,
            #[cfg(feature = "admin")]
            admin_config: None,
            #[cfg(feature = "redis")]
            redis: None,
            // F4: no shared transport by default — `build()` keeps the
            // config-built email service path until `with_email_transport`.
            injected_email_transport: None,
            // No host templates by default — the built-in unbranded link mails
            // stay in use until `with_email_templates`.
            injected_email_templates: None,
        }
    }

    /// Install host-supplied branded templates for the four link mails the
    /// email service sends (verification, magic link, password reset, unlock).
    ///
    /// Additive like [`Self::with_email_transport`]: only takes effect when
    /// `config.smtp` is also `Some`, and the built-in templates remain the
    /// default for any consumer that never calls this.
    pub fn with_email_templates(
        mut self,
        templates: std::sync::Arc<dyn auth::email::AuthEmailTemplates>,
    ) -> Self {
        self.injected_email_templates = Some(templates);
        self
    }

    /// Inject a pre-built SMTP transport to back the email service (F4).
    ///
    /// `AsyncSmtpTransport<Tokio1Executor>` is cheaply [`Clone`] (it shares one
    /// underlying connection pool); building it once at boot and cloning it
    /// into both this instance and any other mailer means all of them share a
    /// single pool. Additive and backward-compatible: this only takes effect
    /// when `config.smtp` is also `Some`; otherwise (and when never called)
    /// `build()` behaves exactly as before.
    pub fn with_email_transport(
        mut self,
        transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    ) -> Self {
        self.injected_email_transport = Some(transport);
        self
    }

    /// Enable Redis caching with the default `"yauth"` key prefix.
    ///
    /// Wraps the session, challenge, rate-limit, and revocation repos with
    /// Redis caching decorators. The database remains the source of truth.
    #[cfg(feature = "redis")]
    pub fn with_redis(self, conn: redis::aio::ConnectionManager) -> Self {
        self.with_redis_prefixed(conn, "yauth")
    }

    /// Enable Redis caching with a custom key prefix.
    #[cfg(feature = "redis")]
    pub fn with_redis_prefixed(
        mut self,
        conn: redis::aio::ConnectionManager,
        prefix: impl Into<String>,
    ) -> Self {
        self.redis = Some((conn, prefix.into()));
        self
    }

    #[cfg(feature = "email-password")]
    pub fn with_email_password(mut self, config: config::EmailPasswordConfig) -> Self {
        self.email_password_config = Some(config);
        self
    }

    #[cfg(feature = "passkey")]
    pub fn with_passkey(mut self, config: config::PasskeyConfig) -> Self {
        self.passkey_config = Some(config);
        self
    }

    #[cfg(feature = "mfa")]
    pub fn with_mfa(mut self, config: config::MfaConfig) -> Self {
        self.mfa_config = Some(config);
        self
    }

    #[cfg(feature = "bearer")]
    pub fn with_bearer(mut self, config: config::BearerConfig) -> Self {
        self.bearer_config = Some(config);
        self
    }

    #[cfg(feature = "oauth")]
    pub fn with_oauth(mut self, config: config::OAuthConfig) -> Self {
        self.oauth_config = Some(config);
        self
    }

    /// Control whether OAuth callbacks may auto-link an unknown `(provider, sub)`
    /// onto an existing user row by verified email when no prior link exists for
    /// that provider (security audit ADMIN-3). Defaults to `true`.
    #[cfg(feature = "oauth")]
    pub fn with_oauth_email_linking(mut self, allow: bool) -> Self {
        self.oauth_allow_email_linking = allow;
        self
    }

    /// Mark OAuth provider names whose omitted (`None`) `email_verified` claim
    /// is treated as verified (e.g. Microsoft Entra ID, which omits
    /// `email_verified` from userinfo).
    ///
    /// Explicit `email_verified: false` is never treated as verified, and
    /// unlisted providers fail closed when the claim is omitted.
    #[cfg(feature = "oauth")]
    pub fn with_oauth_trusted_email_providers<I, S>(mut self, providers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.oauth_trusted_email_providers = providers.into_iter().map(Into::into).collect();
        self
    }

    /// Require a verified email address for all OAuth logins, including
    /// brand-new user creation and returning-subject sign-ins (ADM-02).
    /// Defaults to `false`.
    ///
    /// When `true`, an OAuth callback whose provider reports
    /// `email_verified: false` — or omits `email_verified` on a provider not
    /// listed in [`Self::with_oauth_trusted_email_providers`] — is rejected
    /// with `403 Forbidden` before looking up or creating a user row.
    #[cfg(feature = "oauth")]
    pub fn with_oauth_require_verified_email(mut self, require: bool) -> Self {
        self.oauth_require_verified_email = require;
        self
    }

    #[cfg(feature = "magic-link")]
    pub fn with_magic_link(mut self, config: config::MagicLinkConfig) -> Self {
        self.magic_link_config = Some(config);
        self
    }

    #[cfg(feature = "oauth2-server")]
    pub fn with_oauth2_server(mut self, config: config::OAuth2ServerConfig) -> Self {
        self.oauth2_server_config = Some(config);
        self
    }

    #[cfg(feature = "account-lockout")]
    pub fn with_account_lockout(mut self, config: config::AccountLockoutConfig) -> Self {
        self.account_lockout_config = Some(config);
        self
    }

    #[cfg(feature = "webhooks")]
    pub fn with_webhooks(mut self, config: config::WebhookConfig) -> Self {
        self.webhook_config = Some(config);
        self
    }

    /// Enable the audit-export plugin (issue #96). No-op if no destinations
    /// are configured at runtime — the drain worker stays idle.
    #[cfg(feature = "audit-export")]
    pub fn with_audit_export(mut self, config: config::AuditExportConfig) -> Self {
        self.audit_export_config = Some(config);
        self
    }

    #[cfg(feature = "oidc")]
    pub fn with_oidc(mut self, config: config::OidcConfig) -> Self {
        self.oidc_config = Some(config);
        self
    }

    #[cfg(feature = "api-key")]
    pub fn with_api_key(mut self) -> Self {
        self.plugins.push(Box::new(plugins::api_key::ApiKeyPlugin));
        self
    }

    #[cfg(feature = "admin")]
    pub fn with_admin(mut self) -> Self {
        self.plugins.push(Box::new(plugins::admin::AdminPlugin));
        self
    }

    /// Set admin plugin configuration. Use alongside [`with_admin`] to
    /// opt into machine-caller access on admin routes.
    #[cfg(feature = "admin")]
    pub fn with_admin_config(mut self, config: config::AdminConfig) -> Self {
        self.admin_config = Some(config);
        self
    }

    #[cfg(feature = "status")]
    pub fn with_status(mut self) -> Self {
        self.plugins.push(Box::new(plugins::status::StatusPlugin));
        self
    }

    /// Mount the organizations primitive routes (issue #87). No-op unless the
    /// `organizations` feature is on. The feature is opt-in precisely so
    /// flipping it does not change any single-tenant behavior.
    #[cfg(feature = "organizations")]
    pub fn with_organizations(mut self) -> Self {
        self.plugins
            .push(Box::new(plugins::organizations::OrganizationsPlugin));
        self
    }

    /// Mount the SCIM 2.0 provisioning endpoints (issue #95). No-op
    /// unless the `scim` feature is on (which also requires
    /// `organizations` + `api-key`).
    ///
    /// SCIM endpoints sit at `/api/scim/v2/organizations/{org_id}/...`
    /// and authenticate via an org-scoped bearer API key (issue #91).
    /// See `docs/scim/README.md`.
    #[cfg(feature = "scim")]
    pub fn with_scim(mut self) -> Self {
        self.plugins.push(Box::new(plugins::scim::ScimPlugin));
        self
    }

    pub fn with_plugin(mut self, plugin: Box<dyn YAuthPlugin>) -> Self {
        self.plugins.push(plugin);
        self
    }

    #[allow(unused_mut)]
    pub async fn build(mut self) -> Result<YAuth, RepoError> {
        // Build repositories from the backend — now includes all ephemeral stores
        let mut repos = self.backend.repositories();

        // Wrap repos with Redis caching decorators if configured
        #[cfg(feature = "redis")]
        if let Some((redis_conn, prefix)) = self.redis.take() {
            use backends::redis::{
                RedisCachedChallenges, RedisCachedRateLimits, RedisCachedRevocations,
                RedisCachedSessionOps,
            };
            repos.session_ops = std::sync::Arc::new(RedisCachedSessionOps::new(
                repos.session_ops,
                redis_conn.clone(),
                prefix.clone(),
            ));
            repos.challenges = std::sync::Arc::new(RedisCachedChallenges::new(
                repos.challenges,
                redis_conn.clone(),
                prefix.clone(),
            ));
            repos.rate_limits = std::sync::Arc::new(RedisCachedRateLimits::new(
                repos.rate_limits,
                redis_conn.clone(),
                prefix.clone(),
            ));
            repos.revocations = std::sync::Arc::new(RedisCachedRevocations::new(
                repos.revocations,
                redis_conn,
                prefix,
            ));
        }

        // Build dummy hash for timing-safe login
        let dummy_hash = auth::password::hash_password_sync("dummy-password-for-timing")
            .expect("Failed to generate dummy hash");

        // Build email service. F4: when a shared transport was injected via
        // `with_email_transport` AND `[smtp]` is configured, wrap that shared
        // transport (one connection pool across every consumer). Otherwise
        // keep the original config-built path unchanged — this is the
        // backward-compatible default for any consumer that never injects one.
        let injected_transport = self.injected_email_transport.take();
        let injected_templates = self.injected_email_templates.take();
        let email_service = self
            .config
            .smtp
            .as_ref()
            .map(|smtp| {
                let service = match injected_transport {
                    Some(transport) => auth::email::EmailService::with_transport(
                        transport,
                        smtp.from.clone(),
                        self.config.base_url.clone(),
                    ),
                    None => auth::email::EmailService::new(
                        smtp.host.clone(),
                        smtp.port,
                        smtp.from.clone(),
                        self.config.base_url.clone(),
                        smtp.username.clone(),
                        smtp.password.clone(),
                    ),
                };
                // Message hygiene: the sender identity (`From` display name,
                // `Reply-To`) rides `[smtp]` so every path sends the same one.
                service
                    .with_from_name(smtp.from_name.clone())
                    .with_reply_to(smtp.reply_to.clone())
            })
            .map(|service| match injected_templates {
                // Host-branded link mails (additive; built-ins otherwise).
                Some(templates) => service.with_templates(templates),
                None => service,
            });

        // Build the plugins list before constructing state.
        // Account lockout must be registered BEFORE email-password so it
        // intercepts LoginSucceeded/LoginFailed events first.
        #[cfg(feature = "account-lockout")]
        if self.account_lockout_config.is_some() {
            self.plugins
                .insert(0, Box::new(plugins::account_lockout::AccountLockoutPlugin));
        }

        #[cfg(feature = "email-password")]
        if let Some(ref ep_config) = self.email_password_config {
            self.plugins.insert(
                0,
                Box::new(plugins::email_password::EmailPasswordPlugin::new(
                    ep_config.clone(),
                )),
            );
        }

        // Passkey needs state for WebAuthn init, but we need a temporary state ref.
        // Build a partial state first, then construct passkey plugin.
        let state = YAuthState {
            repos,
            config: std::sync::Arc::new(self.config),
            dummy_hash,
            email_service,
            plugins: std::sync::Arc::new(Vec::new()), // placeholder, replaced below
            #[cfg(feature = "email-password")]
            email_password_config: self.email_password_config.clone().unwrap_or_default(),
            #[cfg(feature = "bearer")]
            bearer_config: {
                let cfg = self
                    .bearer_config
                    .clone()
                    .expect("Bearer feature requires .with_bearer(config)");
                if cfg.jwt_secret.is_empty() {
                    panic!(
                        "BearerConfig.jwt_secret must not be empty — tokens would be trivially forgeable"
                    );
                }
                cfg
            },
            #[cfg(feature = "mfa")]
            mfa_config: self.mfa_config.clone().unwrap_or_default(),
            #[cfg(feature = "oauth")]
            oauth_config: self
                .oauth_config
                .clone()
                .unwrap_or_else(|| config::OAuthConfig {
                    providers: Vec::new(),
                }),
            #[cfg(feature = "oauth")]
            oauth_allow_email_linking: self.oauth_allow_email_linking,
            #[cfg(feature = "oauth")]
            oauth_trusted_email_providers: self.oauth_trusted_email_providers,
            #[cfg(feature = "oauth")]
            oauth_require_verified_email: self.oauth_require_verified_email,
            #[cfg(feature = "magic-link")]
            magic_link_config: self.magic_link_config.clone().unwrap_or_default(),
            #[cfg(feature = "oauth2-server")]
            oauth2_server_config: self.oauth2_server_config.clone().unwrap_or_default(),
            #[cfg(feature = "account-lockout")]
            account_lockout_config: self.account_lockout_config.clone().unwrap_or_default(),
            #[cfg(feature = "oidc")]
            oidc_config: self.oidc_config.clone().unwrap_or_default(),
            #[cfg(feature = "admin")]
            admin_config: self.admin_config.clone().unwrap_or_default(),
            #[cfg(feature = "asymmetric-jwt")]
            signing_keys: {
                let cfg = self
                    .bearer_config
                    .as_ref()
                    .expect("Bearer feature requires .with_bearer(config)");
                match crate::auth::signing::SigningKeys::from_config(cfg) {
                    Ok(Some(keys)) => Some(std::sync::Arc::new(keys)),
                    Ok(None) => None,
                    Err(e) => {
                        return Err(crate::repo::RepoError::Internal(Box::from(format!(
                            "Failed to load asymmetric signing key: {e}"
                        ))));
                    }
                }
            },
        };

        #[cfg(feature = "passkey")]
        if let Some(pk_config) = self.passkey_config {
            let insert_pos = self
                .plugins
                .iter()
                .position(|p| p.name() != "email-password")
                .unwrap_or(self.plugins.len());
            self.plugins.insert(
                insert_pos,
                Box::new(plugins::passkey::PasskeyPlugin::new(pk_config, &state)),
            );
        }

        #[cfg(feature = "mfa")]
        if let Some(mfa_config) = self.mfa_config {
            self.plugins
                .push(Box::new(plugins::mfa::MfaPlugin::new(mfa_config)));
        }

        #[cfg(feature = "oauth")]
        if self.oauth_config.is_some() {
            self.plugins.push(Box::new(plugins::oauth::OAuthPlugin));
        }

        #[cfg(feature = "bearer")]
        if let Some(bearer_config) = self.bearer_config {
            self.plugins
                .push(Box::new(plugins::bearer::BearerPlugin::new(bearer_config)));
        }

        #[cfg(feature = "magic-link")]
        if let Some(ml_config) = self.magic_link_config {
            self.plugins
                .push(Box::new(plugins::magic_link::MagicLinkPlugin::new(
                    ml_config,
                )));
        }

        #[cfg(feature = "oauth2-server")]
        if let Some(o2s_config) = self.oauth2_server_config {
            // OIDC Back-Channel Logout emitter: fan out signed logout_tokens to
            // the user's RPs on offboarding. Requires `oidc` (the spec is OIDC
            // BCL 1.0); only registered when an OIDC provider is configured.
            #[cfg(feature = "oidc")]
            if self.oidc_config.is_some() {
                self.plugins.push(Box::new(
                    plugins::backchannel_logout_emitter::BackchannelLogoutEmitterPlugin::new(
                        o2s_config.issuer.clone(),
                        o2s_config.backchannel_logout_timeout,
                    ),
                ));
            }
            // Opt-in background sweep of stale dynamically-registered clients.
            // Spawned here (not from the plugin) so it owns a state handle; gated
            // on a configured TTL > 0. Interval defaults to 24h.
            if let Some(ttl) = o2s_config.dcr_stale_client_ttl.map(|d| d.0)
                && !ttl.is_zero()
            {
                let interval = o2s_config
                    .dcr_stale_sweep_interval
                    .map(|d| d.0)
                    .unwrap_or_default();
                plugins::oauth2_server::spawn_stale_dcr_sweep(state.clone(), ttl, interval);
            }
            self.plugins
                .push(Box::new(plugins::oauth2_server::OAuth2ServerPlugin::new(
                    o2s_config,
                )));
        }

        #[cfg(feature = "webhooks")]
        if let Some(wh_config) = self.webhook_config {
            self.plugins
                .push(Box::new(plugins::webhooks::WebhookPlugin::new(wh_config)));
        }

        #[cfg(feature = "audit-export")]
        if let Some(ae_config) = self.audit_export_config {
            self.plugins
                .push(Box::new(plugins::audit_export::AuditExportPlugin::new(
                    ae_config,
                )));
        }

        #[cfg(feature = "oidc")]
        if let Some(oidc_config) = self.oidc_config {
            self.plugins
                .push(Box::new(plugins::oidc::OidcPlugin::new(oidc_config)));
        }

        // Now set the real plugins on state
        let mut state = state;
        state.plugins = std::sync::Arc::new(self.plugins);

        Ok(YAuth { state })
    }
}
