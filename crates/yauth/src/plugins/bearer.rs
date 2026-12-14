#[cfg(feature = "asymmetric-jwt")]
use axum::routing::get;
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{crypto, password};
use crate::config::BearerConfig;
use crate::error::{ApiError, api_err};
use crate::middleware::{AuthMethod, AuthUser};
use crate::plugin::{PluginContext, YAuthPlugin};
use crate::state::YAuthState;

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------

pub struct BearerPlugin;

impl BearerPlugin {
    pub fn new(_config: BearerConfig) -> Self {
        Self
    }
}

impl YAuthPlugin for BearerPlugin {
    fn name(&self) -> &'static str {
        "bearer"
    }

    fn public_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        #[allow(unused_mut)]
        let mut router = Router::new()
            .route("/token", post(create_token))
            .route("/token/refresh", post(refresh_token));

        // JWKS is published when asymmetric signing is configured. OIDC
        // yields this route to us under the same feature gate so the two
        // plugins never both register it.
        #[cfg(feature = "asymmetric-jwt")]
        {
            router = router.route("/.well-known/jwks.json", get(jwks_endpoint));
        }

        Some(router)
    }

    fn protected_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        Some(Router::new().route("/token/revoke", post(revoke_token)))
    }
}

#[cfg(feature = "asymmetric-jwt")]
async fn jwks_endpoint(State(state): State<YAuthState>) -> Json<serde_json::Value> {
    let jwks = crate::auth::jwks::generate_jwks(&state);
    Json(serde_json::to_value(jwks).unwrap_or_else(|_| serde_json::json!({"keys": []})))
}

// ---------------------------------------------------------------------------
// JWT Claims
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    email: String,
    role: String,
    exp: usize,
    iat: usize,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    // ── Issue #89 — active organization claims ───────────────────────────
    // Optional on both sides of the wire: older clients ignore them, and
    // the server emits them only when the `organizations` feature is on
    // AND the user has at least one membership. Decoding without these
    // claims must continue to work (backwards compatibility).
    /// Active organization id in this token. `None` for users with no
    /// memberships or when the feature is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    org: Option<String>,
    /// Caller's role in `org`. Always paired with `org`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    org_role: Option<String>,
    /// All organizations the user is a member of. Useful for client-side
    /// org-switcher UI without a follow-up API call. Empty when the
    /// feature is off; absent on the wire when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    orgs: Vec<String>,
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TokenRequest {
    pub email: String,
    pub password: String,
    /// Optional space-separated OAuth2 scopes (e.g. "read:runs write:runs").
    #[serde(default)]
    pub scope: Option<String>,
    /// Optional organization ID to mint a JWT scoped to a specific org
    /// (issue #118). When supplied the caller must be an active member of
    /// that org; otherwise 403 is returned. When omitted the existing
    /// auto-selection behaviour is preserved.
    #[serde(default)]
    pub org: Option<Uuid>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RevokeRequest {
    pub refresh_token: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// JWT user info struct used for cross-backend JWT creation
pub struct JwtUser {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    /// Active organization to stamp into the token (issue #89).
    pub active_org_id: Option<Uuid>,
    /// Caller's role in `active_org_id`.
    pub org_role: Option<String>,
    /// All orgs the user is a member of. Surfaced as the `orgs` claim.
    pub all_orgs: Vec<Uuid>,
}

impl JwtUser {
    /// Construct from raw identity, with no org context (single-tenant /
    /// `organizations` feature off path).
    pub fn new(id: Uuid, email: String, role: String) -> Self {
        Self {
            id,
            email,
            role,
            active_org_id: None,
            org_role: None,
            all_orgs: Vec::new(),
        }
    }

    /// Resolve membership context for the JWT (issue #89). When the
    /// `organizations` feature is off this is a no-op and `self` is
    /// returned unchanged. Best-effort — repo errors are swallowed and
    /// surfaced as missing org claims, never as a token failure.
    #[allow(unused_mut)]
    pub async fn with_active_org_for(mut self, state: &YAuthState) -> Self {
        #[cfg(feature = "organizations")]
        {
            use yauth_entity::MembershipStatus;
            if let Ok(memberships) = state.repos.memberships.list_by_user(self.id).await {
                let active: Vec<_> = memberships
                    .into_iter()
                    .filter(|m| m.status == MembershipStatus::Active)
                    .collect();
                self.all_orgs = active.iter().map(|m| m.organization_id).collect();

                // Same selection rules as session creation.
                let chosen = if active.is_empty() {
                    None
                } else if active.len() == 1 {
                    Some(&active[0])
                } else {
                    let mut by_age = active.iter().collect::<Vec<_>>();
                    by_age.sort_by_key(|m| m.created_at);
                    by_age.into_iter().next()
                };
                if let Some(m) = chosen {
                    self.active_org_id = Some(m.organization_id);
                    self.org_role = Some(m.role.clone());
                }
            }
        }
        let _ = state;
        self
    }
}

/// Resolve the `iss` claim for tokens issued by this YAuth instance.
///
/// Prefers the OAuth2 authorization-server issuer when the `oauth2-server`
/// feature is enabled (so RFC 9068 access tokens carry the same issuer that
/// `/.well-known/openid-configuration` advertises). Falls back to
/// `YAuthConfig::base_url` for standalone bearer deployments.
#[cfg(feature = "oauth2-server")]
pub(crate) fn issuer_for(state: &YAuthState) -> String {
    state.oauth2_server_config.issuer.clone()
}

#[cfg(not(feature = "oauth2-server"))]
pub(crate) fn issuer_for(state: &YAuthState) -> String {
    state.config.base_url.clone()
}

/// Create a user JWT. Routes through [`crate::auth::signing::sign_jwt`] so
/// the configured signing algorithm (HS256 by default, RS256/ES256 when
/// `asymmetric-jwt` is enabled) applies uniformly.
pub fn create_jwt(
    user: &JwtUser,
    state: &YAuthState,
    scope: Option<&str>,
) -> Result<(String, String), ApiError> {
    let ttl = state.bearer_config.access_token_ttl;
    create_jwt_with_ttl(user, state, scope, ttl)
}

/// Like [`create_jwt`] but with an explicit access-token lifetime. The OAuth2
/// token endpoint uses this so a configured `oauth2_server.access_ttl` controls
/// the JWT `exp` (not just the advertised `expires_in`) for every grant type.
pub fn create_jwt_with_ttl(
    user: &JwtUser,
    state: &YAuthState,
    scope: Option<&str>,
    ttl: std::time::Duration,
) -> Result<(String, String), ApiError> {
    let config = &state.bearer_config;
    let now = Utc::now();
    let jti = Uuid::now_v7().to_string();
    let exp = (now + ttl).timestamp() as usize;
    let iat = now.timestamp() as usize;

    let claims = Claims {
        iss: issuer_for(state),
        sub: user.id.to_string(),
        email: user.email.clone(),
        role: user.role.clone(),
        exp,
        iat,
        jti: jti.clone(),
        aud: config.audience.clone(),
        scope: scope.map(|s| s.to_string()),
        // Issue #89: omit when no active org so older clients see the
        // same shape they always did. `serde(skip_serializing_if = "Option::is_none")`
        // suppresses the field at the JSON level.
        org: user.active_org_id.map(|id| id.to_string()),
        org_role: user.org_role.clone(),
        orgs: user.all_orgs.iter().map(|id| id.to_string()).collect(),
    };

    let token = crate::auth::signing::sign_jwt(&claims, state).map_err(|e| {
        crate::otel::record_error("jwt_encoding_error", &e);
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;

    Ok((token, jti))
}

async fn create_refresh_token_repo(
    state: &YAuthState,
    user_id: Uuid,
    family_id: Uuid,
    ttl: std::time::Duration,
) -> Result<String, ApiError> {
    let raw_token = crypto::generate_token();
    let token_hash = crypto::hash_token(&raw_token);
    let expires_at = (Utc::now()
        + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::days(7)))
    .naive_utc();

    let new_token = crate::domain::NewRefreshToken {
        id: Uuid::now_v7(),
        user_id,
        token_hash,
        family_id,
        expires_at,
        revoked: false,
        created_at: Utc::now().naive_utc(),
    };

    state
        .repos
        .refresh_tokens
        .create(new_token)
        .await
        .map_err(|e| {
            crate::otel::record_error("refresh_token_create_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    Ok(raw_token)
}

// ---------------------------------------------------------------------------
// POST /token
// ---------------------------------------------------------------------------

async fn create_token(
    State(state): State<YAuthState>,
    Json(input): Json<TokenRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let email = input.email.trim().to_lowercase();

    if !state
        .repos
        .rate_limits
        .check_rate_limit(&format!("bearer_login:{}", email), 10, 60)
        .await
        .map(|r| r.allowed)
        .unwrap_or(true)
    {
        crate::otel::add_event(
            "bearer_login_rate_limited",
            #[cfg(feature = "telemetry")]
            vec![opentelemetry::KeyValue::new("user.email", email.clone())],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Err(api_err(StatusCode::TOO_MANY_REQUESTS, "Too many requests"));
    }

    let (user_opt, hash) = {
        let user = state.repos.users.find_by_email(&email).await.map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

        match user {
            Some(u) => {
                let pwd_hash = state
                    .repos
                    .refresh_tokens
                    .find_password_hash_by_user_id(u.id)
                    .await
                    .map_err(|e| {
                        crate::otel::record_error("db_error", &e);
                        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                    })?;
                let h = pwd_hash.unwrap_or_else(|| state.dummy_hash.clone());
                (Some(u), h)
            }
            None => (None, state.dummy_hash.clone()),
        }
    };

    let valid = password::verify_password(&input.password, &hash)
        .await
        .unwrap_or(false);

    match (user_opt, valid) {
        (Some(u), true) => {
            if u.banned {
                crate::otel::add_event(
                    "bearer_login_banned_user",
                    #[cfg(feature = "telemetry")]
                    vec![opentelemetry::KeyValue::new("user.email", u.email.clone())],
                    #[cfg(not(feature = "telemetry"))]
                    vec![],
                );
                return Err(api_err(StatusCode::FORBIDDEN, "Account suspended"));
            }
            if !u.email_verified {
                crate::otel::add_event(
                    "bearer_login_email_not_verified",
                    #[cfg(feature = "telemetry")]
                    vec![opentelemetry::KeyValue::new("user.email", u.email.clone())],
                    #[cfg(not(feature = "telemetry"))]
                    vec![],
                );
                return Err(api_err(
                    StatusCode::FORBIDDEN,
                    "Email not verified. Please check your inbox or request a new verification email.",
                ));
            }

            let config = &state.bearer_config;
            let scope_str = input.scope.as_deref();

            // Issue #118: when the caller requests a specific org, verify
            // active membership and build the JWT user explicitly. When
            // `org` is omitted the existing auto-selection path is
            // preserved verbatim.
            #[cfg(feature = "organizations")]
            let jwt_user = if let Some(org_id) = input.org {
                use yauth_entity::MembershipStatus;
                let memberships =
                    state
                        .repos
                        .memberships
                        .list_by_user(u.id)
                        .await
                        .map_err(|e| {
                            crate::otel::record_error("db_error", &e);
                            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                        })?;
                let active: Vec<_> = memberships
                    .into_iter()
                    .filter(|m| m.status == MembershipStatus::Active)
                    .collect();
                let chosen = active
                    .iter()
                    .find(|m| m.organization_id == org_id)
                    .ok_or_else(|| {
                        api_err(StatusCode::FORBIDDEN, "Not a member of this organization")
                    })?;
                let all_orgs: Vec<Uuid> = active.iter().map(|m| m.organization_id).collect();
                JwtUser {
                    id: u.id,
                    email: u.email.clone(),
                    role: u.role.clone(),
                    active_org_id: Some(org_id),
                    org_role: Some(chosen.role.clone()),
                    all_orgs,
                }
            } else {
                JwtUser::new(u.id, u.email.clone(), u.role.clone())
                    .with_active_org_for(&state)
                    .await
            };

            #[cfg(not(feature = "organizations"))]
            let jwt_user = JwtUser::new(u.id, u.email.clone(), u.role.clone())
                .with_active_org_for(&state)
                .await;

            let (access_token, _jti) = create_jwt(&jwt_user, &state, scope_str)?;

            let family_id = Uuid::now_v7();

            let refresh_token =
                create_refresh_token_repo(&state, u.id, family_id, config.refresh_token_ttl)
                    .await?;

            let expires_in = config.access_token_ttl.as_secs();

            crate::otel::add_event(
                "bearer_login_succeeded",
                #[cfg(feature = "telemetry")]
                vec![
                    opentelemetry::KeyValue::new("user.email", u.email.clone()),
                    opentelemetry::KeyValue::new("user.id", u.id.to_string()),
                ],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );

            state
                .write_audit_log(
                    Some(u.id),
                    "login_succeeded",
                    Some(serde_json::json!({ "method": "bearer" })),
                    None,
                )
                .await;

            Ok(Json(TokenResponse {
                access_token,
                refresh_token,
                token_type: "Bearer".to_string(),
                expires_in,
            }))
        }
        _ => {
            crate::otel::add_event(
                "bearer_login_failed",
                #[cfg(feature = "telemetry")]
                vec![opentelemetry::KeyValue::new("user.email", email.clone())],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );
            state.write_audit_log(
                None, "login_failed",
                Some(serde_json::json!({ "email": email, "method": "bearer", "reason": "invalid_credentials" })),
                None,
            ).await;
            Err(api_err(
                StatusCode::UNAUTHORIZED,
                "Invalid email or password",
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// POST /token/refresh
// ---------------------------------------------------------------------------

async fn refresh_token(
    State(state): State<YAuthState>,
    Json(input): Json<RefreshRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let raw_token = input.refresh_token.trim();
    if raw_token.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Refresh token is required",
        ));
    }

    let token_hash = crypto::hash_token(raw_token);

    let stored = state
        .repos
        .refresh_tokens
        .find_by_token_hash(&token_hash)
        .await
        .map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let stored = match stored {
        Some(t) => t,
        None => {
            crate::otel::add_event("bearer_refresh_token_not_found", vec![]);
            return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid refresh token"));
        }
    };

    if stored.revoked {
        crate::otel::add_event(
            "bearer_refresh_token_reuse_detected",
            #[cfg(feature = "telemetry")]
            vec![
                opentelemetry::KeyValue::new("token.family_id", stored.family_id.to_string()),
                opentelemetry::KeyValue::new("user.id", stored.user_id.to_string()),
            ],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        let _ = state
            .repos
            .refresh_tokens
            .revoke_family(stored.family_id)
            .await;
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "Refresh token has been revoked",
        ));
    }

    let now_naive = Utc::now().naive_utc();
    if stored.expires_at < now_naive {
        crate::otel::add_event(
            "bearer_refresh_token_expired",
            #[cfg(feature = "telemetry")]
            vec![opentelemetry::KeyValue::new(
                "user.id",
                stored.user_id.to_string(),
            )],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "Refresh token has expired",
        ));
    }

    let family_id = stored.family_id;
    let user_id = stored.user_id;

    // Revoke old token
    state
        .repos
        .refresh_tokens
        .revoke(stored.id)
        .await
        .map_err(|e| {
            crate::otel::record_error("refresh_token_revoke_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    // Look up user
    let user = state
        .repos
        .users
        .find_by_id(user_id)
        .await
        .map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| api_err(StatusCode::UNAUTHORIZED, "User not found"))?;

    if user.banned {
        crate::otel::add_event(
            "bearer_refresh_banned_user",
            #[cfg(feature = "telemetry")]
            vec![opentelemetry::KeyValue::new("user.id", user.id.to_string())],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Err(api_err(StatusCode::FORBIDDEN, "Account suspended"));
    }

    let config = &state.bearer_config;
    // Issue #89: refresh re-runs the active-org selection so a freshly
    // joined org appears on the next JWT without forcing the user back
    // through login.
    let jwt_user = JwtUser::new(user.id, user.email, user.role)
        .with_active_org_for(&state)
        .await;
    let (access_token, _jti) = create_jwt(&jwt_user, &state, None)?;

    let new_refresh =
        create_refresh_token_repo(&state, jwt_user.id, family_id, config.refresh_token_ttl).await?;

    let expires_in = config.access_token_ttl.as_secs();

    crate::otel::add_event(
        "bearer_refresh_token_rotated",
        #[cfg(feature = "telemetry")]
        vec![
            opentelemetry::KeyValue::new("user.id", jwt_user.id.to_string()),
            opentelemetry::KeyValue::new("token.family_id", family_id.to_string()),
        ],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );

    Ok(Json(TokenResponse {
        access_token,
        refresh_token: new_refresh,
        token_type: "Bearer".to_string(),
        expires_in,
    }))
}

// ---------------------------------------------------------------------------
// POST /token/revoke
// ---------------------------------------------------------------------------

async fn revoke_token(
    State(state): State<YAuthState>,
    headers: HeaderMap,
    Extension(auth_user): Extension<AuthUser>,
    Json(input): Json<RevokeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let raw_token = input.refresh_token.trim();
    if raw_token.is_empty() {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Refresh token is required",
        ));
    }

    let token_hash = crypto::hash_token(raw_token);

    let stored_opt = state
        .repos
        .refresh_tokens
        .find_by_token_hash(&token_hash)
        .await
        .map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let stored = match stored_opt {
        Some(t) => t,
        None => return Ok(Json(serde_json::json!({ "success": true }))),
    };

    if stored.user_id != auth_user.id && auth_user.role != "admin" {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Cannot revoke another user's token",
        ));
    }

    if !stored.revoked {
        state
            .repos
            .refresh_tokens
            .revoke(stored.id)
            .await
            .map_err(|e| {
                crate::otel::record_error("refresh_token_revoke_failed", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;
    }

    // Revoke the caller's access token JTI so it cannot be used for the
    // remainder of its TTL.  We extract the JTI from the Authorization
    // header that was used to authenticate this request.
    if let Some(jti) = extract_jti_from_auth_header(&headers, &state) {
        let ttl = state.bearer_config.access_token_ttl;
        if let Err(e) = state.repos.revocations.revoke_token(&jti, ttl).await {
            crate::otel::record_error("bearer_jti_revoke_failed", &e);
        }
    }

    crate::otel::add_event(
        "bearer_token_revoked",
        #[cfg(feature = "telemetry")]
        vec![opentelemetry::KeyValue::new(
            "user.id",
            auth_user.id.to_string(),
        )],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );
    state
        .write_audit_log(Some(auth_user.id), "bearer_token_revoked", None, None)
        .await;

    Ok(Json(serde_json::json!({ "success": true })))
}

// ---------------------------------------------------------------------------
// JTI extraction helper
// ---------------------------------------------------------------------------

/// Extract the `jti` claim from the Bearer token in the Authorization header.
/// Returns `None` if the header is absent, malformed, or the JWT cannot be decoded.
fn extract_jti_from_auth_header(headers: &HeaderMap, state: &YAuthState) -> Option<String> {
    let auth_header = headers.get("authorization")?;
    let header_str = auth_header.to_str().ok()?;
    let token = header_str.strip_prefix("Bearer ")?;
    let token_data = crate::auth::signing::decode_jwt::<Claims>(token, state, &[]).ok()?;
    Some(token_data.claims.jti)
}

// ---------------------------------------------------------------------------
// JWT validation — called from auth middleware
// ---------------------------------------------------------------------------

pub async fn validate_jwt(token: &str, state: &YAuthState) -> Result<AuthUser, String> {
    validate_jwt_checked(token, state)
        .await
        .map_err(|e| e.to_string())
}

/// Validate a user Bearer JWT while distinguishing credential rejection from
/// repository/database faults (`#952 L5-4`).
pub async fn validate_jwt_checked(
    token: &str,
    state: &YAuthState,
) -> Result<AuthUser, crate::middleware::CredentialValidationError> {
    use crate::middleware::CredentialValidationError;

    let token_data = crate::auth::signing::decode_jwt::<Claims>(token, state, &[])
        .map_err(CredentialValidationError::Invalid)?;
    let claims = token_data.claims;

    // Check JTI revocation before accepting the token; fail with Db error on
    // backend outage so auth_middleware returns 503 instead of failing open or 401.
    if state
        .repos
        .revocations
        .is_token_revoked(&claims.jti)
        .await
        .map_err(CredentialValidationError::Db)?
    {
        return Err(CredentialValidationError::Invalid(
            "Token has been revoked".to_string(),
        ));
    }

    let user_id: Uuid = claims
        .sub
        .parse()
        .map_err(|_| CredentialValidationError::Invalid("Invalid user ID in JWT".to_string()))?;

    let scopes = claims
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(String::from).collect());

    let user = state
        .repos
        .users
        .find_by_id(user_id)
        .await
        .map_err(CredentialValidationError::Db)?
        .ok_or_else(|| CredentialValidationError::Invalid("User not found".to_string()))?;

    // Per-request access-token gate (mirrors yauth-go bearer resolver): a
    // banned, globally suspended, or staged user cannot authenticate — even
    // with an otherwise-valid, unexpired access token. Access tokens are not
    // revoked by the lifecycle kill switch (only refresh tokens are), so this
    // re-check on every request is the instant-termination path for bearer auth.
    if !user.can_authenticate(chrono::Utc::now().naive_utc()) {
        return Err(CredentialValidationError::Invalid(
            "Account is not active".to_string(),
        ));
    }

    // Issue #89: lift the active-org claims off the JWT into AuthUser. We
    // trust the signed token's contents (sig + exp already validated). If
    // membership has been revoked since the JWT was issued, we still
    // surface the historical claim — callers re-checking authorization
    // against current membership rows will simply 403, which is the
    // correct end-state.
    let active_org_id = claims.org.as_deref().and_then(|s| s.parse::<Uuid>().ok());
    let org_role = claims.org_role.clone();
    let all_orgs = claims
        .orgs
        .iter()
        .filter_map(|s| s.parse::<Uuid>().ok())
        .map(|id| crate::middleware::OrgMembership {
            organization_id: id,
            // JWT does not carry per-org role for every org (would blow up
            // the token size). The active org's role lives in `org_role`;
            // for non-active orgs callers can re-fetch via the switcher
            // endpoint if they need to render anything role-aware.
            role: String::new(),
        })
        .collect();

    Ok(AuthUser {
        id: user.id,
        email: user.email,
        display_name: user.display_name,
        email_verified: user.email_verified,
        role: user.role,
        banned: user.banned,
        auth_method: AuthMethod::Bearer,
        scopes,
        active_org_id,
        org_role,
        all_orgs,
    })
}

// ---------------------------------------------------------------------------
// Client Credentials JWT validation — RFC 6749 §4.4
// ---------------------------------------------------------------------------

/// Peek at a Bearer JWT's payload WITHOUT signature verification to decide
/// whether it's a human token (carries `email`) or a machine token (carries
/// `client_id` and no `email`). A false positive is safe: the selected
/// validator re-decodes with the correct schema and rejects anything that
/// doesn't match — a mis-dispatched token simply 401s.
pub fn is_machine_token(token: &str) -> bool {
    #[cfg(not(feature = "oauth2-server"))]
    {
        let _ = token;
        false
    }
    #[cfg(feature = "oauth2-server")]
    {
        let mut parts = token.splitn(3, '.');
        let Some(_header) = parts.next() else {
            return false;
        };
        let Some(payload_b64) = parts.next() else {
            return false;
        };
        let Some(_sig) = parts.next() else {
            return false;
        };
        use base64::Engine;
        let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)
        else {
            return false;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&decoded) else {
            return false;
        };
        val.get("client_id").is_some() && val.get("email").is_none()
    }
}

#[cfg(feature = "oauth2-server")]
#[derive(Debug, Deserialize)]
#[allow(dead_code)] // exp/iat are validated by jsonwebtoken at decode time.
pub(crate) struct ClientCredentialsClaims {
    pub sub: String,
    pub exp: usize,
    pub iat: usize,
    pub jti: String,
    #[serde(default)]
    pub aud: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    pub client_id: String,
    /// Non-reserved claims forwarded from the token endpoint's allow-list.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[cfg(feature = "oauth2-server")]
pub async fn validate_jwt_as_client(
    token: &str,
    state: &YAuthState,
) -> Result<crate::middleware::MachineCaller, String> {
    validate_jwt_as_client_checked(token, state)
        .await
        .map_err(|e| e.to_string())
}

/// Validate a Client Credentials Bearer JWT while distinguishing credential
/// rejection from repository/database faults (`#952 L5-4`).
#[cfg(feature = "oauth2-server")]
pub async fn validate_jwt_as_client_checked(
    token: &str,
    state: &YAuthState,
) -> Result<crate::middleware::MachineCaller, crate::middleware::CredentialValidationError> {
    use crate::middleware::CredentialValidationError;

    let token_data = crate::auth::signing::decode_jwt::<ClientCredentialsClaims>(
        token,
        state,
        &["exp", "sub", "jti"],
    )
    .map_err(CredentialValidationError::Invalid)?;
    let claims = token_data.claims;

    // sub and client_id must match — defense against sub/client_id split.
    if claims.client_id.is_empty() || claims.client_id != claims.sub {
        return Err(CredentialValidationError::Invalid(
            "Invalid client JWT: sub/client_id mismatch".to_string(),
        ));
    }

    // JTI revocation — same mechanism as user JWTs.
    if state
        .repos
        .revocations
        .is_token_revoked(&claims.jti)
        .await
        .map_err(CredentialValidationError::Db)?
    {
        return Err(CredentialValidationError::Invalid(
            "Token has been revoked".to_string(),
        ));
    }

    // Lookup the client to confirm it still exists. Deleted clients cannot
    // authenticate even with an unexpired token.
    let client = state
        .repos
        .oauth2_clients
        .find_by_client_id(&claims.client_id)
        .await
        .map_err(CredentialValidationError::Db)?
        .ok_or_else(|| CredentialValidationError::Invalid("Client not found".to_string()))?;

    // A client whose grants were revoked post-issuance should not retain access.
    let allows_client_credentials = client
        .grant_types
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .any(|s| s == crate::middleware::GRANT_TYPE_CLIENT_CREDENTIALS)
        })
        .unwrap_or(false);
    if !allows_client_credentials {
        return Err(CredentialValidationError::Invalid(
            "Client is not authorized for client_credentials".to_string(),
        ));
    }

    // M4 kill switch rejects outstanding tokens, not just future issuance —
    // otherwise a compromised credential keeps working for its full TTL.
    #[cfg(all(feature = "admin", feature = "oauth2-server"))]
    if client.banned_at.is_some() {
        return Err(CredentialValidationError::Invalid(
            "Client is suspended".to_string(),
        ));
    }

    let scopes: Vec<String> = claims
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default();

    Ok(crate::middleware::MachineCaller {
        client_id: claims.client_id,
        scopes,
        audience: claims.aud,
        jti: claims.jti,
        auth_method: crate::middleware::MachineAuthMethod::ClientCredentials,
        custom_claims: claims.extra,
    })
}
