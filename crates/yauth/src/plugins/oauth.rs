use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use axum_extra::extract::cookie::CookieJar;
use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointNotSet, EndpointSet,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::client_ip::rate_limit_ip_key;
use crate::auth::session::session_set_cookie;
use crate::auth::{crypto, session};
use crate::config::OAuthProviderConfig;
use crate::error::{ApiError, api_err};
use crate::middleware::AuthUser;
use crate::plugin::{AuthEvent, EventResponse, PluginContext, YAuthPlugin};
use crate::state::YAuthState;

const STATE_EXPIRY_MINUTES: i64 = 10;
const OAUTH_STATE_COOKIE: &str = "yauth_oauth_state";
const OAUTH_AUTHORIZE_RATE_LIMIT_MAX: u32 = 30;
const OAUTH_AUTHORIZE_RATE_LIMIT_WINDOW_SECS: u64 = 60;

pub struct OAuthPlugin;

impl YAuthPlugin for OAuthPlugin {
    fn name(&self) -> &'static str {
        "oauth"
    }

    fn public_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        Some(
            Router::new()
                .route("/oauth/{provider}/authorize", get(authorize))
                .route("/oauth/{provider}/callback", get(callback_get))
                .route("/oauth/{provider}/callback", post(callback_post)),
        )
    }

    fn protected_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        Some(
            Router::new()
                .route("/oauth/accounts", get(list_accounts))
                .route("/oauth/{provider}", delete(unlink_provider))
                .route("/oauth/{provider}/link", post(start_link)),
        )
    }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthorizeQuery {
    pub redirect_url: Option<String>,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CallbackBody {
    pub code: String,
    pub state: String,
}

/// Common userinfo fields parsed from the provider's response.
#[derive(Debug, Deserialize)]
struct ProviderUserInfo {
    id: String,
    email: Option<String>,
    email_verified: Option<bool>,
    name: Option<String>,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OAuthAccountResponse {
    pub id: String,
    pub provider: String,
    pub provider_user_id: String,
    pub created_at: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListOAuthAccountsQuery {
    pub page: Option<u64>,
    pub per_page: Option<u64>,
}

/// Paginated response for `GET /oauth/accounts`. Mirrors yauth-go's
/// `OauthListAccountsResponse`.
#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListOAuthAccountsResponse {
    pub items: Vec<OAuthAccountResponse>,
    pub page: u64,
    pub per_page: u64,
    pub total: u64,
}

/// Envelope returned by `POST|GET /oauth/{provider}/callback` after a
/// successful exchange. Matches yauth-go's `OauthCallbackResponse`.
#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OAuthAuthResponse {
    pub user: crate::middleware::AuthUser,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthorizeResponse {
    pub auth_url: String,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn find_provider_config<'a>(
    state: &'a YAuthState,
    provider: &str,
) -> Result<&'a OAuthProviderConfig, ApiError> {
    state
        .oauth_config
        .providers
        .iter()
        .find(|p| p.name == provider)
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Unknown OAuth provider"))
}

fn build_oauth_client(
    provider_config: &OAuthProviderConfig,
    redirect_uri: &str,
) -> Result<
    BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>,
    ApiError,
> {
    let client = BasicClient::new(ClientId::new(provider_config.client_id.clone()))
        .set_client_secret(ClientSecret::new(provider_config.client_secret.clone()))
        .set_auth_uri(AuthUrl::new(provider_config.auth_url.clone()).map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Invalid auth URL: {}", e),
            )
        })?)
        .set_token_uri(
            TokenUrl::new(provider_config.token_url.clone()).map_err(|e| {
                api_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Invalid token URL: {}", e),
                )
            })?,
        )
        .set_redirect_uri(RedirectUrl::new(redirect_uri.to_string()).map_err(|e| {
            api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Invalid redirect URL: {}", e),
            )
        })?);
    Ok(client)
}

fn oauth_pkce_key(state_token: &str) -> String {
    format!("oauth_pkce:{state_token}")
}

/// Build the HttpOnly cookie that binds an OAuth `state` parameter to the
/// initiating browser (security audit ADMIN-16: Login CSRF defense).
fn oauth_state_set_cookie(state: &YAuthState, state_token: &str) -> String {
    let mut parts = vec![
        format!("{OAUTH_STATE_COOKIE}={state_token}"),
        "HttpOnly".to_string(),
        "SameSite=Lax".to_string(),
        "Path=/".to_string(),
        format!("Max-Age={}", STATE_EXPIRY_MINUTES * 60),
    ];
    if state.config.secure_cookies {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = session::sanitized_cookie_domain(state) {
        parts.push(format!("Domain={domain}"));
    }
    parts.join("; ")
}

/// Expire the browser-bound OAuth state cookie once the callback completes.
fn clear_oauth_state_cookie(state: &YAuthState) -> String {
    let mut parts = vec![
        format!("{OAUTH_STATE_COOKIE}="),
        "HttpOnly".to_string(),
        "SameSite=Lax".to_string(),
        "Path=/".to_string(),
        "Max-Age=0".to_string(),
    ];
    if state.config.secure_cookies {
        parts.push("Secure".to_string());
    }
    if let Some(domain) = session::sanitized_cookie_domain(state) {
        parts.push(format!("Domain={domain}"));
    }
    parts.join("; ")
}

/// Verify the callback browser holds the `HttpOnly` state cookie minted on
/// `/authorize` or `/link` before consuming server-side state
/// (security audit ADMIN-16: Login CSRF defense).
fn verify_oauth_state_cookie(jar: &CookieJar, state_param: &str) -> Result<(), ApiError> {
    let state_cookie = jar
        .get(OAUTH_STATE_COOKIE)
        .map(|c| c.value())
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Missing OAuth state cookie"))?;
    if state_cookie.is_empty()
        || !crypto::constant_time_eq(state_cookie.as_bytes(), state_param.as_bytes())
    {
        crate::otel::add_event("oauth_state_cookie_mismatch", vec![]);
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "OAuth state cookie mismatch",
        ));
    }
    Ok(())
}

/// Normalize a parsed URL to `(scheme, host, effective_port)` for exact origin
/// comparison. Rejects non-HTTP(S) schemes, userinfo (`user:pass@host`),
/// and hostless URLs.
fn normalize_parsed_origin(parsed: &oauth2::url::Url) -> Option<(String, String, u16)> {
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some((scheme, host, port))
}

fn normalize_origin(raw: &str) -> Option<(String, String, u16)> {
    let parsed = oauth2::url::Url::parse(raw).ok()?;
    normalize_parsed_origin(&parsed)
}

/// Validate that `candidate` contains no ASCII control characters and is an
/// HTTP(S) URL whose normalized origin `(scheme, host, port)` exactly matches
/// one of `trusted_origins`, returning the canonicalized `Url`
/// (security audit ADMIN-8: defeats prefix-match open redirects, `\@host`
/// parser differentials, and CRLF header issues).
pub(crate) fn validate_trusted_redirect_url(
    candidate: &str,
    trusted_origins: &[String],
) -> Option<oauth2::url::Url> {
    if candidate.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let parsed = oauth2::url::Url::parse(candidate).ok()?;
    let target = normalize_parsed_origin(&parsed)?;
    let trusted = trusted_origins
        .iter()
        .filter_map(|origin| normalize_origin(origin))
        .any(|allowed| allowed == target);
    trusted.then_some(parsed)
}

/// Store a state parameter in the database with a 10-minute expiry, purging
/// expired rows opportunistically (security audit ADMIN-13).
async fn store_state(
    state: &YAuthState,
    state_token: &str,
    provider: &str,
    redirect_url: Option<&str>,
) -> Result<(), ApiError> {
    if let Err(e) = state.repos.oauth_states.delete_expired().await {
        crate::otel::record_error("oauth_state_purge_failed", &e);
    }

    let expires_at = chrono::Utc::now() + chrono::Duration::minutes(STATE_EXPIRY_MINUTES);

    let new_state = crate::domain::NewOauthState {
        state: state_token.to_string(),
        provider: provider.to_string(),
        redirect_url: redirect_url.map(|s| s.to_string()),
        expires_at: expires_at.naive_utc(),
        created_at: chrono::Utc::now().naive_utc(),
    };

    state
        .repos
        .oauth_states
        .create(new_state)
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_state_store_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    Ok(())
}

/// Common struct for consumed state data used by both backends.
struct ConsumedState {
    provider: String,
    redirect_url: Option<String>,
    expires_at: chrono::DateTime<chrono::FixedOffset>,
}

/// Validate and consume a state parameter from the database.
/// Returns the stored state data on success, deleting it (one-time use).
async fn consume_state(
    state: &YAuthState,
    state_token: &str,
    expected_provider: &str,
) -> Result<ConsumedState, ApiError> {
    let s = state
        .repos
        .oauth_states
        .find_and_delete(state_token)
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_state_lookup_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| {
            crate::otel::add_event("oauth_state_invalid", vec![]);
            api_err(
                StatusCode::BAD_REQUEST,
                "Invalid or expired state parameter",
            )
        })?;

    use chrono::TimeZone;
    let stored = ConsumedState {
        provider: s.provider,
        redirect_url: s.redirect_url,
        expires_at: chrono::Utc.from_utc_datetime(&s.expires_at).fixed_offset(),
    };

    // Check expiry
    let now = chrono::Utc::now().fixed_offset();
    if stored.expires_at < now {
        crate::otel::add_event("oauth_state_expired", vec![]);
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "State parameter has expired. Please try again.",
        ));
    }

    // Check provider matches
    if stored.provider != expected_provider {
        crate::otel::add_event(
            "oauth_state_provider_mismatch",
            #[cfg(feature = "telemetry")]
            vec![
                opentelemetry::KeyValue::new("expected_provider", expected_provider.to_string()),
                opentelemetry::KeyValue::new("actual_provider", stored.provider.clone()),
            ],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Err(api_err(StatusCode::BAD_REQUEST, "State parameter mismatch"));
    }

    Ok(stored)
}

/// Parse the userinfo JSON response from a provider into a common struct.
fn parse_userinfo(provider: &str, json: &serde_json::Value) -> Result<ProviderUserInfo, ApiError> {
    let id = match provider {
        "github" => json
            .get("id")
            .and_then(|v| {
                if v.is_number() {
                    Some(v.to_string())
                } else {
                    v.as_str().map(|s| s.to_string())
                }
            })
            .ok_or_else(|| api_err(StatusCode::BAD_GATEWAY, "Missing id from provider"))?,
        "google" => json
            .get("sub")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| api_err(StatusCode::BAD_GATEWAY, "Missing sub from provider"))?,
        _ => json
            .get("id")
            .or_else(|| json.get("sub"))
            .and_then(|v| {
                if v.is_string() {
                    v.as_str().map(|s| s.to_string())
                } else {
                    Some(v.to_string())
                }
            })
            .ok_or_else(|| api_err(StatusCode::BAD_GATEWAY, "Missing id from provider"))?,
    };

    let email = json
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let email_verified = json
        .get("email_verified")
        .or_else(|| json.get("verified_email"))
        .and_then(|v| v.as_bool());

    let name = json
        .get("name")
        .or_else(|| json.get("login"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    Ok(ProviderUserInfo {
        id,
        email,
        email_verified,
        name,
    })
}

/// Fetch user info from the provider using the access token.
async fn fetch_userinfo(
    provider_config: &OAuthProviderConfig,
    access_token: &str,
) -> Result<serde_json::Value, ApiError> {
    let http_client = reqwest::Client::new();
    let resp = http_client
        .get(&provider_config.userinfo_url)
        .bearer_auth(access_token)
        .header("Accept", "application/json")
        .header("User-Agent", "yauth")
        .send()
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_userinfo_fetch_failed", &e);
            api_err(
                StatusCode::BAD_GATEWAY,
                "Failed to fetch user info from provider",
            )
        })?;

    if !resp.status().is_success() {
        #[cfg(feature = "telemetry")]
        let (status, body) = (resp.status(), resp.text().await.unwrap_or_default());
        crate::otel::add_event(
            "oauth_userinfo_error",
            #[cfg(feature = "telemetry")]
            vec![
                opentelemetry::KeyValue::new("http.status", status.to_string()),
                opentelemetry::KeyValue::new("response.body", body.clone()),
            ],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Err(api_err(
            StatusCode::BAD_GATEWAY,
            "Provider returned an error when fetching user info",
        ));
    }

    resp.json::<serde_json::Value>().await.map_err(|e| {
        crate::otel::record_error("oauth_userinfo_parse_failed", &e);
        api_err(StatusCode::BAD_GATEWAY, "Invalid response from provider")
    })
}

/// Fetch the user's primary verified email from a provider's emails endpoint.
async fn fetch_primary_email(emails_url: &str, access_token: &str) -> Result<String, ApiError> {
    let http_client = reqwest::Client::new();
    let resp = http_client
        .get(emails_url)
        .bearer_auth(access_token)
        .header("Accept", "application/json")
        .header("User-Agent", "yauth")
        .send()
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_emails_fetch_failed", &e);
            api_err(
                StatusCode::BAD_GATEWAY,
                "Failed to fetch emails from provider",
            )
        })?;

    if !resp.status().is_success() {
        return Err(api_err(
            StatusCode::BAD_GATEWAY,
            "Emails endpoint returned error",
        ));
    }

    let emails: Vec<serde_json::Value> = resp.json().await.map_err(|e| {
        crate::otel::record_error("oauth_emails_parse_failed", &e);
        api_err(StatusCode::BAD_GATEWAY, "Invalid emails response")
    })?;

    let primary = emails.iter().find(|e| {
        e.get("primary").and_then(|v| v.as_bool()).unwrap_or(false)
            && e.get("verified").and_then(|v| v.as_bool()).unwrap_or(false)
    });
    let verified = emails
        .iter()
        .find(|e| e.get("verified").and_then(|v| v.as_bool()).unwrap_or(false));

    primary
        .or(verified)
        .and_then(|e| {
            e.get("email")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .ok_or_else(|| api_err(StatusCode::BAD_GATEWAY, "No verified email found"))
}

/// Core callback logic shared by GET and POST handlers.
struct CallbackResult {
    user: crate::middleware::AuthUser,
    authentication: CallbackAuthentication,
    redirect_url: Option<String>,
}

enum CallbackAuthentication {
    Session(String),
    MfaRequired(Uuid),
}

/// Run the normal login event chain before handing out an OAuth session.
/// OAuth used to mint the cookie directly, bypassing the MFA plugin (and any
/// other `LoginSucceeded` blocker). Keep the resolved user in the response so
/// response middleware such as the casino's admin JIT provisioner can still
/// link the identity even when session creation is deferred to MFA verify.
async fn finish_callback_login(
    state: &YAuthState,
    provider: &str,
    user: crate::middleware::AuthUser,
    redirect_url: Option<String>,
) -> Result<CallbackResult, ApiError> {
    let authentication = match state.emit_event(&AuthEvent::LoginSucceeded {
        user_id: user.id,
        method: format!("oauth:{provider}"),
    }) {
        EventResponse::RequireMfa {
            pending_session_id, ..
        } => {
            crate::otel::add_event(
                "oauth_login_mfa_required",
                #[cfg(feature = "telemetry")]
                vec![
                    opentelemetry::KeyValue::new("user.id", user.id.to_string()),
                    opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
                ],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );
            CallbackAuthentication::MfaRequired(pending_session_id)
        }
        EventResponse::Block { status, message } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            return Err(api_err(status, &message));
        }
        EventResponse::Continue => {
            let (token, _session_id) =
                session::create_session(state, user.id, None, None, state.config.session_ttl)
                    .await
                    .map_err(|e| {
                        crate::otel::record_error("session_create_failed", &e);
                        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                    })?;
            crate::otel::add_event(
                "oauth_login_succeeded",
                #[cfg(feature = "telemetry")]
                vec![
                    opentelemetry::KeyValue::new("user.id", user.id.to_string()),
                    opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
                ],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );
            state
                .write_audit_log(
                    Some(user.id),
                    "login_succeeded",
                    Some(serde_json::json!({ "method": "oauth", "provider": provider })),
                    None,
                )
                .await;
            CallbackAuthentication::Session(token)
        }
    };

    Ok(CallbackResult {
        user,
        authentication,
        redirect_url,
    })
}

async fn handle_callback(
    state: &YAuthState,
    provider: &str,
    code: &str,
    state_param: &str,
) -> Result<CallbackResult, ApiError> {
    // 1. Validate and consume state
    let stored_state = consume_state(state, state_param, provider).await?;

    // 2. Find provider config
    let provider_config = find_provider_config(state, provider)?;

    // 3. Build redirect URI for the token exchange
    let redirect_uri = format!(
        "{}/oauth/{}/callback",
        state.config.base_url.trim_end_matches('/'),
        provider
    );

    // 4. Build OAuth client and exchange code for token (with PKCE verifier if stored)
    let client = build_oauth_client(provider_config, &redirect_uri)?;

    let pkce_key = oauth_pkce_key(state_param);
    let pkce_verifier = match state.repos.challenges.get_challenge(&pkce_key).await {
        Ok(Some(v)) => {
            let _ = state.repos.challenges.delete_challenge(&pkce_key).await;
            v.get("verifier")
                .and_then(|s| s.as_str())
                .map(|s| PkceCodeVerifier::new(s.to_string()))
        }
        Ok(None) => None,
        Err(e) => {
            crate::otel::record_error("oauth_pkce_lookup_failed", &e);
            None
        }
    };

    let http_client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| {
            crate::otel::record_error("oauth_http_client_build_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let mut exchange = client.exchange_code(AuthorizationCode::new(code.to_string()));
    if let Some(verifier) = pkce_verifier {
        exchange = exchange.set_pkce_verifier(verifier);
    }

    let token_result = exchange.request_async(&http_client).await.map_err(|e| {
        crate::otel::record_error("oauth_token_exchange_failed", &e);
        api_err(
            StatusCode::BAD_GATEWAY,
            "Failed to exchange authorization code",
        )
    })?;

    let access_token = token_result.access_token().secret().clone();
    let refresh_token = token_result.refresh_token().map(|t| t.secret().clone());
    let expires_at = token_result
        .expires_in()
        .map(|d| chrono::Utc::now() + chrono::Duration::seconds(d.as_secs() as i64));

    // 5. Fetch user info from provider
    let userinfo_json = fetch_userinfo(provider_config, &access_token).await?;
    let mut userinfo = parse_userinfo(provider, &userinfo_json)?;

    // 5b. If email is missing and an emails_url is configured, try fetching from there.
    // `fetch_primary_email` only returns emails marked `verified: true`.
    if let (None, Some(emails_url)) = (&userinfo.email, &provider_config.emails_url)
        && let Ok(verified_email) = fetch_primary_email(emails_url, &access_token).await
    {
        userinfo.email = Some(verified_email);
        userinfo.email_verified = Some(true);
    }

    // 6. Check if this is an account-linking callback
    let link_to_user_id = stored_state
        .redirect_url
        .as_deref()
        .and_then(|url| url.strip_prefix("link:"))
        .and_then(|id| Uuid::parse_str(id).ok());

    if let Some(link_user_id) = link_to_user_id {
        // Account linking flow
        let existing_link = state
            .repos
            .oauth_accounts
            .find_by_provider_and_provider_user_id(provider, &userinfo.id)
            .await
            .map_err(|e| {
                crate::otel::record_error("db_error", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

        if existing_link.is_some() {
            return Err(api_err(
                StatusCode::CONFLICT,
                "This provider account is already linked to a user",
            ));
        }

        let existing_user_link = state
            .repos
            .oauth_accounts
            .find_by_user_and_provider(link_user_id, provider)
            .await
            .map_err(|e| {
                crate::otel::record_error("db_error", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

        if existing_user_link.is_some() {
            return Err(api_err(
                StatusCode::CONFLICT,
                "This user already has a linked account for this provider",
            ));
        }

        let now = chrono::Utc::now().naive_utc();
        let new_account = crate::domain::NewOauthAccount {
            id: Uuid::now_v7(),
            user_id: link_user_id,
            provider: provider.to_string(),
            provider_user_id: userinfo.id.clone(),
            access_token_enc: Some(access_token.clone()),
            refresh_token_enc: refresh_token.clone(),
            created_at: now,
            expires_at: expires_at.map(|dt| dt.naive_utc()),
            updated_at: now,
        };

        state
            .repos
            .oauth_accounts
            .create(new_account)
            .await
            .map_err(|e| match e {
                crate::repo::RepoError::Conflict(_) => api_err(
                    StatusCode::CONFLICT,
                    "This provider account is already linked",
                ),
                other => {
                    crate::otel::record_error("oauth_account_link_failed", &other);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                }
            })?;

        let user = state
            .repos
            .users
            .find_by_id(link_user_id)
            .await
            .map_err(|e| {
                crate::otel::record_error("db_error", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?
            .ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "User not found"))?;

        crate::otel::add_event(
            "oauth_account_linked",
            #[cfg(feature = "telemetry")]
            vec![
                opentelemetry::KeyValue::new("user.id", user.id.to_string()),
                opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
            ],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        state
            .write_audit_log(
                Some(user.id),
                "oauth_linked",
                Some(serde_json::json!({ "provider": provider })),
                None,
            )
            .await;

        return finish_callback_login(
            state,
            provider,
            crate::middleware::AuthUser {
                id: user.id,
                email: user.email,
                display_name: user.display_name,
                email_verified: user.email_verified,
                role: user.role,
                banned: user.banned,
                auth_method: crate::middleware::AuthMethod::Session,
                scopes: None,
                active_org_id: None,
                org_role: None,
                all_orgs: Vec::new(),
            },
            None,
        )
        .await;
    }

    let provider_email_verified = userinfo.email_verified == Some(true)
        || (userinfo.email_verified.is_none()
            && state.oauth_trusted_email_providers.contains(provider));

    // 7. Look up existing OAuth account
    let existing_account = state
        .repos
        .oauth_accounts
        .find_by_provider_and_provider_user_id(provider, &userinfo.id)
        .await
        .map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    struct CallbackUserInfo {
        id: Uuid,
        email: String,
        display_name: Option<String>,
        email_verified: bool,
        role: String,
        banned: bool,
    }

    let user_info = if let Some(account) = existing_account {
        if state.oauth_require_verified_email && !provider_email_verified {
            return Err(api_err(
                StatusCode::FORBIDDEN,
                "A verified email address is required to sign in with this provider",
            ));
        }

        let user = state
            .repos
            .users
            .find_by_id(account.user_id)
            .await
            .map_err(|e| {
                crate::otel::record_error("db_error", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?
            .ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "User not found"))?;

        if user.banned {
            crate::otel::add_event(
                "oauth_login_banned_user",
                #[cfg(feature = "telemetry")]
                vec![
                    opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
                    opentelemetry::KeyValue::new("user.id", user.id.to_string()),
                ],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );
            return Err(api_err(StatusCode::FORBIDDEN, "Account suspended"));
        }

        // Suspended (offboarded) or staged (scheduled start) users cannot
        // complete a social login.
        if !user.can_authenticate(chrono::Utc::now().naive_utc()) {
            crate::otel::add_event(
                "oauth_login_inactive_user",
                #[cfg(feature = "telemetry")]
                vec![
                    opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
                    opentelemetry::KeyValue::new("user.id", user.id.to_string()),
                ],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );
            return Err(api_err(StatusCode::FORBIDDEN, "Account is not active"));
        }

        if state.oauth_require_verified_email && !user.email_verified {
            return Err(api_err(
                StatusCode::FORBIDDEN,
                "A verified email address is required to sign in with this provider",
            ));
        }

        // Existing OAuth account — update tokens only after account/email
        // checks succeed.
        state
            .repos
            .oauth_accounts
            .update_tokens(
                account.id,
                Some(&access_token),
                refresh_token.as_deref(),
                expires_at.map(|dt| dt.naive_utc()),
            )
            .await
            .map_err(|e| {
                crate::otel::record_error("oauth_tokens_update_failed", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

        CallbackUserInfo {
            id: user.id,
            email: user.email,
            display_name: user.display_name,
            email_verified: user.email_verified,
            role: user.role,
            banned: user.banned,
        }
    } else {
        // New user — create user and OAuth account
        let email = userinfo.email.ok_or_else(|| {
            crate::otel::add_event(
            "oauth_no_email",
            #[cfg(feature = "telemetry")]
            vec![opentelemetry::KeyValue::new("oauth.provider", provider.to_string())],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
            api_err(StatusCode::BAD_REQUEST, "Email not provided by OAuth provider. Please ensure your account has a verified email.")
        })?;
        let email = email.trim().to_lowercase();

        if state.oauth_require_verified_email && !provider_email_verified {
            return Err(api_err(
                StatusCode::FORBIDDEN,
                "A verified email address is required to sign in with this provider",
            ));
        }

        let existing_user = state.repos.users.find_by_email(&email).await.map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

        let (uid, display_name, email_verified, role, created_new_user) = if let Some(existing) =
            existing_user
        {
            // Security audit ADMIN-3: never let a mutable/unverified OIDC
            // email claim hijack an existing account or replace an already
            // bound subject for this provider.
            if existing.banned {
                return Err(api_err(StatusCode::FORBIDDEN, "Account suspended"));
            }
            if !existing.can_authenticate(chrono::Utc::now().naive_utc()) {
                return Err(api_err(StatusCode::FORBIDDEN, "Account is not active"));
            }
            if !state.oauth_allow_email_linking {
                return Err(api_err(
                    StatusCode::FORBIDDEN,
                    "Automatic account linking by email is disabled",
                ));
            }
            let existing_provider_link = state
                .repos
                .oauth_accounts
                .find_by_user_and_provider(existing.id, provider)
                .await
                .map_err(|e| {
                    crate::otel::record_error("db_error", &e);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                })?;
            if existing_provider_link.is_some() {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "An account with this email is already linked to a different identity for this provider",
                ));
            }
            if !(provider_email_verified && existing.email_verified) {
                return Err(api_err(
                    StatusCode::FORBIDDEN,
                    "A verified email address is required to link an existing account",
                ));
            }
            (
                existing.id,
                existing.display_name,
                existing.email_verified,
                existing.role,
                false,
            )
        } else {
            if !state.config.allow_signups {
                crate::otel::add_event(
                    "oauth_signup_disabled",
                    #[cfg(feature = "telemetry")]
                    vec![opentelemetry::KeyValue::new("user.email", email.clone())],
                    #[cfg(not(feature = "telemetry"))]
                    vec![],
                );
                return Err(api_err(
                    StatusCode::FORBIDDEN,
                    "Registration is currently disabled",
                ));
            }
            let user_id = Uuid::now_v7();
            let now = chrono::Utc::now().naive_utc();
            let new_user = crate::domain::NewUser {
                id: user_id,
                email: email.clone(),
                display_name: userinfo.name.clone(),
                email_verified: provider_email_verified,
                role: "user".to_string(),
                banned: false,
                banned_reason: None,
                banned_until: None,
                suspended_at: None,
                suspended_reason: None,
                activates_at: None,
                created_at: now,
                updated_at: now,
            };
            state
                .repos
                .users
                .create(new_user)
                .await
                .map_err(|e| match e {
                    crate::repo::RepoError::Conflict(_) => api_err(
                        StatusCode::CONFLICT,
                        "An account with this email already exists",
                    ),
                    other => {
                        crate::otel::record_error("user_create_failed", &other);
                        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                    }
                })?;
            (
                user_id,
                userinfo.name.clone(),
                provider_email_verified,
                "user".to_string(),
                true,
            )
        };

        let now = chrono::Utc::now().naive_utc();
        let new_account = crate::domain::NewOauthAccount {
            id: Uuid::now_v7(),
            user_id: uid,
            provider: provider.to_string(),
            provider_user_id: userinfo.id.clone(),
            access_token_enc: Some(access_token.clone()),
            refresh_token_enc: refresh_token.clone(),
            created_at: now,
            expires_at: expires_at.map(|dt| dt.naive_utc()),
            updated_at: now,
        };

        if let Err(e) = state.repos.oauth_accounts.create(new_account).await {
            if created_new_user {
                let _ = state.repos.users.delete(uid).await;
            }
            return Err(match e {
                crate::repo::RepoError::Conflict(_) => api_err(
                    StatusCode::CONFLICT,
                    "An account with this email is already linked to a different identity for this provider",
                ),
                other => {
                    crate::otel::record_error("oauth_account_create_failed", &other);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                }
            });
        }

        crate::otel::add_event(
            "oauth_user_registered",
            #[cfg(feature = "telemetry")]
            vec![
                opentelemetry::KeyValue::new("user.id", uid.to_string()),
                opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
            ],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        state
            .write_audit_log(
                Some(uid),
                "user_registered",
                Some(serde_json::json!({ "method": "oauth", "provider": provider })),
                None,
            )
            .await;

        CallbackUserInfo {
            id: uid,
            email: email.clone(),
            display_name,
            email_verified,
            role,
            banned: false,
        }
    };

    // 8. Run login policy (including optional MFA) before creating a session.
    finish_callback_login(
        state,
        provider,
        crate::middleware::AuthUser {
            id: user_info.id,
            email: user_info.email,
            display_name: user_info.display_name,
            email_verified: user_info.email_verified,
            role: user_info.role,
            banned: user_info.banned,
            auth_method: crate::middleware::AuthMethod::Session,
            scopes: None,
            active_org_id: None,
            org_role: None,
            all_orgs: Vec::new(),
        },
        stored_state.redirect_url,
    )
    .await
}

// ---------------------------------------------------------------------------
// Token refresh
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Public routes
// ---------------------------------------------------------------------------

async fn authorize(
    State(state): State<YAuthState>,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<impl IntoResponse, ApiError> {
    // Security audit ADMIN-13: throttle anonymous authorize requests per
    // client IP (/64 IPv6 aggregated) so callers cannot flood yauth_oauth_states.
    let ip_key = rate_limit_ip_key(&headers);
    if !state
        .repos
        .rate_limits
        .check_rate_limit(
            &format!("oauth_authorize:{ip_key}"),
            OAUTH_AUTHORIZE_RATE_LIMIT_MAX,
            OAUTH_AUTHORIZE_RATE_LIMIT_WINDOW_SECS,
        )
        .await
        .map(|r| r.allowed)
        .unwrap_or(true)
    {
        return Err(api_err(StatusCode::TOO_MANY_REQUESTS, "Too many requests"));
    }

    let provider_config = find_provider_config(&state, &provider)?;

    // Validate and canonicalize redirect_url against normalized trusted origins
    // to prevent open redirects and parser differentials (ADMIN-8).
    let validated_redirect = match query.redirect_url.as_deref() {
        Some(raw) => Some(
            validate_trusted_redirect_url(raw, &state.config.trusted_origins)
                .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Invalid redirect URL"))?,
        ),
        None => None,
    };

    let state_token = crypto::generate_token();
    store_state(
        &state,
        &state_token,
        &provider,
        validated_redirect.as_ref().map(oauth2::url::Url::as_str),
    )
    .await?;

    // Security audit ADMIN-16: PKCE S256 (verifier kept server-side keyed on state)
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    state
        .repos
        .challenges
        .set_challenge(
            &oauth_pkce_key(&state_token),
            serde_json::json!({ "verifier": pkce_verifier.secret() }),
            (STATE_EXPIRY_MINUTES * 60) as u64,
        )
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_pkce_store_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let redirect_uri = format!(
        "{}/oauth/{}/callback",
        state.config.base_url.trim_end_matches('/'),
        provider
    );
    let client = build_oauth_client(provider_config, &redirect_uri)?;

    let state_token_clone = state_token.clone();
    let mut auth_request = client
        .authorize_url(move || CsrfToken::new(state_token_clone))
        .set_pkce_challenge(pkce_challenge);
    for scope in &provider_config.scopes {
        auth_request = auth_request.add_scope(Scope::new(scope.clone()));
    }
    let (auth_url, _csrf_token) = auth_request.url();

    crate::otel::add_event(
        "oauth_authorize_start",
        #[cfg(feature = "telemetry")]
        vec![opentelemetry::KeyValue::new(
            "oauth.provider",
            provider.to_string(),
        )],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );
    // Bind OAuth state to an HttpOnly cookie in the initiating browser (ADMIN-16).
    Ok((
        [(SET_COOKIE, oauth_state_set_cookie(&state, &state_token))],
        Redirect::temporary(auth_url.as_str()),
    ))
}

async fn callback_get(
    State(state): State<YAuthState>,
    jar: CookieJar,
    Path(provider): Path<String>,
    Query(query): Query<CallbackQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(ref error) = query.error {
        let desc = query
            .error_description
            .as_deref()
            .unwrap_or("Unknown error");
        crate::otel::add_event(
            "oauth_callback_error",
            #[cfg(feature = "telemetry")]
            vec![
                opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
                opentelemetry::KeyValue::new("error", error.clone()),
                opentelemetry::KeyValue::new("error.description", desc.to_string()),
            ],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            &format!("OAuth error: {} - {}", error, desc),
        ));
    }

    let code = query
        .code
        .as_deref()
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Missing authorization code"))?;
    let state_param = query
        .state
        .as_deref()
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Missing state parameter"))?;

    // Security audit ADMIN-16 (Login CSRF): verify the callback browser holds
    // the HttpOnly state cookie minted on /authorize before consuming state.
    verify_oauth_state_cookie(&jar, state_param)?;

    let clear_state = clear_oauth_state_cookie(&state);
    let result = handle_callback(&state, &provider, code, state_param).await?;

    let token = match result.authentication {
        CallbackAuthentication::Session(token) => token,
        CallbackAuthentication::MfaRequired(pending_session_id) => {
            return Ok((
                AppendHeaders([(SET_COOKIE, clear_state)]),
                mfa_required_response(pending_session_id, result.user),
            )
                .into_response());
        }
    };

    let session_cookie = session_set_cookie(&state, &token, state.config.session_ttl);

    if let Some(ref url) = result.redirect_url
        && !url.starts_with("link:")
        && let Some(mut parsed) = validate_trusted_redirect_url(url, &state.config.trusted_origins)
    {
        parsed
            .query_pairs_mut()
            .append_pair("authenticated", "true");
        return Ok((
            AppendHeaders([(SET_COOKIE, session_cookie), (SET_COOKIE, clear_state)]),
            Redirect::temporary(parsed.as_str()),
        )
            .into_response());
    }

    Ok((
        AppendHeaders([(SET_COOKIE, session_cookie), (SET_COOKIE, clear_state)]),
        Json(OAuthAuthResponse { user: result.user }),
    )
        .into_response())
}

async fn callback_post(
    State(state): State<YAuthState>,
    jar: CookieJar,
    Path(provider): Path<String>,
    Json(body): Json<CallbackBody>,
) -> Result<impl IntoResponse, ApiError> {
    // Security audit ADMIN-16 (Login CSRF): enforce the same browser-bound
    // HttpOnly state cookie check on POST callbacks as on GET callbacks.
    verify_oauth_state_cookie(&jar, &body.state)?;
    let clear_state = clear_oauth_state_cookie(&state);
    let result = handle_callback(&state, &provider, &body.code, &body.state).await?;
    match result.authentication {
        CallbackAuthentication::Session(token) => Ok((
            AppendHeaders([
                (
                    SET_COOKIE,
                    session_set_cookie(&state, &token, state.config.session_ttl),
                ),
                (SET_COOKIE, clear_state),
            ]),
            Json(OAuthAuthResponse { user: result.user }),
        )
            .into_response()),
        CallbackAuthentication::MfaRequired(pending_session_id) => Ok((
            AppendHeaders([(SET_COOKIE, clear_state)]),
            mfa_required_response(pending_session_id, result.user),
        )
            .into_response()),
    }
}

/// MFA-pending callbacks deliberately carry the resolved user for response
/// layers such as admin JIT provisioning, but never a session cookie.
fn mfa_required_response(pending_session_id: Uuid, user: AuthUser) -> Response {
    Json(serde_json::json!({
        "mfa_required": true,
        "pending_session_id": pending_session_id,
        "user": user,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Protected routes
// ---------------------------------------------------------------------------

async fn list_accounts(
    State(state): State<YAuthState>,
    Extension(user): Extension<AuthUser>,
    Query(params): Query<ListOAuthAccountsQuery>,
) -> Result<Json<ListOAuthAccountsResponse>, ApiError> {
    let (page, per_page) = super::paginate(params.page, params.per_page, 200);

    let accounts = state
        .repos
        .oauth_accounts
        .find_by_user_id(user.id)
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_accounts_list_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    use chrono::TimeZone;
    let mapped: Vec<OAuthAccountResponse> = accounts
        .into_iter()
        .map(|a| OAuthAccountResponse {
            id: a.id.to_string(),
            provider: a.provider,
            provider_user_id: a.provider_user_id,
            created_at: chrono::Utc.from_utc_datetime(&a.created_at).to_rfc3339(),
        })
        .collect();

    let (items, total) = super::paginate_vec(mapped, page, per_page);

    Ok(Json(ListOAuthAccountsResponse {
        items,
        page,
        per_page,
        total,
    }))
}

async fn unlink_provider(
    State(state): State<YAuthState>,
    Extension(user): Extension<AuthUser>,
    Path(provider): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let account = state
        .repos
        .oauth_accounts
        .find_by_user_and_provider(user.id, &provider)
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_account_find_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                "OAuth provider not linked to your account",
            )
        })?;

    state
        .repos
        .oauth_accounts
        .delete(account.id)
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_account_unlink_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    crate::otel::add_event(
        "oauth_account_unlinked",
        #[cfg(feature = "telemetry")]
        vec![
            opentelemetry::KeyValue::new("user.id", user.id.to_string()),
            opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
        ],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );
    state
        .write_audit_log(
            Some(user.id),
            "oauth_unlinked",
            Some(serde_json::json!({ "provider": provider })),
            None,
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
}

async fn start_link(
    State(state): State<YAuthState>,
    Extension(user): Extension<AuthUser>,
    Path(provider): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let provider_config = find_provider_config(&state, &provider)?;

    let existing = state
        .repos
        .oauth_accounts
        .find_by_user_and_provider(user.id, &provider)
        .await
        .map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    if existing.is_some() {
        return Err(api_err(
            StatusCode::CONFLICT,
            "This provider is already linked to your account",
        ));
    }

    let state_token = crypto::generate_token();
    let link_marker = format!("link:{}", user.id);
    store_state(&state, &state_token, &provider, Some(&link_marker)).await?;

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    state
        .repos
        .challenges
        .set_challenge(
            &oauth_pkce_key(&state_token),
            serde_json::json!({ "verifier": pkce_verifier.secret() }),
            (STATE_EXPIRY_MINUTES * 60) as u64,
        )
        .await
        .map_err(|e| {
            crate::otel::record_error("oauth_pkce_store_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let redirect_uri = format!(
        "{}/oauth/{}/callback",
        state.config.base_url.trim_end_matches('/'),
        provider
    );
    let client = build_oauth_client(provider_config, &redirect_uri)?;

    let state_token_clone = state_token.clone();
    let mut auth_request = client
        .authorize_url(move || CsrfToken::new(state_token_clone))
        .set_pkce_challenge(pkce_challenge);
    for scope in &provider_config.scopes {
        auth_request = auth_request.add_scope(Scope::new(scope.clone()));
    }
    let (auth_url, _csrf_token) = auth_request.url();

    crate::otel::add_event(
        "oauth_link_start",
        #[cfg(feature = "telemetry")]
        vec![
            opentelemetry::KeyValue::new("user.id", user.id.to_string()),
            opentelemetry::KeyValue::new("oauth.provider", provider.to_string()),
        ],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );

    Ok((
        [(SET_COOKIE, oauth_state_set_cookie(&state, &state_token))],
        Json(AuthorizeResponse {
            auth_url: auth_url.to_string(),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::AuthMethod;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn pending_mfa_response_has_jit_identity_without_session_cookie() {
        let user_id = Uuid::now_v7();
        let pending_session_id = Uuid::now_v7();
        let response = mfa_required_response(
            pending_session_id,
            AuthUser {
                id: user_id,
                email: "admin@example.com".to_string(),
                display_name: Some("Admin".to_string()),
                email_verified: true,
                role: "user".to_string(),
                banned: false,
                auth_method: AuthMethod::Session,
                scopes: None,
                active_org_id: None,
                org_role: None,
                all_orgs: Vec::new(),
            },
        );

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .next()
                .is_none(),
            "pending MFA response must not mint a session cookie"
        );
        let body = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("read pending response");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("pending JSON");
        assert_eq!(body["mfa_required"], true);
        assert_eq!(body["pending_session_id"], pending_session_id.to_string());
        assert_eq!(body["user"]["id"], user_id.to_string());
    }

    #[cfg(feature = "memory-backend")]
    #[tokio::test]
    async fn oauth_state_cookies_sanitize_cookie_domain() {
        let build_state = |domain: crate::config::CookieDomainPolicy| async move {
            let backend = crate::backends::memory::InMemoryBackend::new();
            let builder = crate::YAuthBuilder::new(
                backend,
                crate::config::YAuthConfig {
                    cookie_domain: domain,
                    ..Default::default()
                },
            );
            #[cfg(feature = "bearer")]
            let builder = builder.with_bearer(crate::config::BearerConfig {
                jwt_secret: "test-secret-oauth-cookie-domain".into(),
                access_token_ttl: std::time::Duration::from_secs(900),
                refresh_token_ttl: std::time::Duration::from_secs(86400),
                audience: None,
                #[cfg(feature = "asymmetric-jwt")]
                signing_algorithm: Default::default(),
                #[cfg(feature = "asymmetric-jwt")]
                signing_key_pem: None,
                #[cfg(feature = "asymmetric-jwt")]
                kid: None,
            });
            builder.build().await.expect("build yauth").into_state()
        };

        let bad_state = build_state(crate::config::CookieDomainPolicy::Explicit(
            "evil.com; Path=/admin".to_string(),
        ))
        .await;
        assert!(!oauth_state_set_cookie(&bad_state, "tok").contains("Domain="));
        assert!(!clear_oauth_state_cookie(&bad_state).contains("Domain="));

        let good_state = build_state(crate::config::CookieDomainPolicy::Explicit(
            "example.com".to_string(),
        ))
        .await;
        assert!(oauth_state_set_cookie(&good_state, "tok").contains("Domain=example.com"));
        assert!(clear_oauth_state_cookie(&good_state).contains("Domain=example.com"));
    }
}
