//! Regression tests for the tilt-org/frontend#1043 pre-launch security audit
//! remediations in `tilt-org/yauth-rs`:
//!
//! * **AUTH-1** — Duplicate `/register` against an unverified account replaces
//!   the squatter's password (and invalidates earlier verification tokens), and
//!   magic-link verification of an unverified account invalidates any
//!   pre-verification password.
//! * **AUTH-3** — Cross-challenge per-account MFA failure lockout stops an
//!   attacker who knows the password from brute-forcing TOTP across fresh
//!   challenges.
//! * **AUTH-8** — Unknown emails receive the same 401 → 423 lockout progression
//!   as existing accounts, closing the 423 account-existence oracle.
//! * **AUTH-10** — Discoverable passkey login is rate-limited per client IP
//!   (`/64` for IPv6) rather than globally, and `PasskeyRepository::update_credential`
//!   persists updated credential JSON + `last_used_at`.
//! * **ADMIN-3** — OAuth email-based linking refuses already-linked providers,
//!   unverified emails, banned users, and disabled email-linking policy.
//! * **ADMIN-8** — OAuth `redirect_url` validation uses strict normalized
//!   `(scheme, host, port)` origin equality (defeating prefix spoofing).
//! * **ADMIN-13** — Expired `yauth_oauth_states` rows are purged on `store_state`
//!   and `/oauth/{provider}/authorize` is rate-limited per IP (`/64` IPv6).
//! * **ADMIN-16** — Browser OAuth callbacks enforce an `HttpOnly` state cookie
//!   (Login CSRF defense) and PKCE S256 (`code_challenge` / `code_verifier`).

#![cfg(all(
    feature = "memory-backend",
    feature = "email-password",
    feature = "magic-link",
    feature = "mfa",
    feature = "account-lockout",
    feature = "oauth",
    feature = "passkey"
))]

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use yauth::auth::crypto::hash_token;
use yauth::auth::secret_cipher::{TotpCipherError, TotpSecretCipher};
use yauth::backends::memory::InMemoryBackend;
use yauth::config::{
    AccountLockoutConfig, EmailPasswordConfig, MagicLinkConfig, MfaConfig, OAuthConfig,
    OAuthProviderConfig, PasskeyConfig, YAuthConfig,
};
use yauth::domain::{
    NewAccountLock, NewEmailVerification, NewMagicLink, NewOauthState, NewPasswordReset, NewUser,
    NewWebauthnCredential, UpdateUser,
};
use yauth::prelude::*;

struct TestCipher;

impl TotpSecretCipher for TestCipher {
    fn seal(&self, user_id: Uuid, plaintext_base32: &str) -> Result<String, TotpCipherError> {
        Ok(format!("sealed:{user_id}:{plaintext_base32}"))
    }

    fn open(&self, user_id: Uuid, stored: &str) -> Result<String, TotpCipherError> {
        stored
            .strip_prefix(&format!("sealed:{user_id}:"))
            .map(str::to_string)
            .ok_or_else(|| TotpCipherError::Open("bad envelope".into()))
    }
}

async fn send_raw(
    app: &Router,
    method_str: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = axum::http::Request::builder().method(method_str).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(axum::body::Body::from(serde_json::to_string(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(axum::body::Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, resp_headers, parsed)
}

fn cookie_pairs(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").to_string())
        .collect()
}

fn raw_set_cookies(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect()
}

async fn build_app(
    require_email_verification: bool,
    oauth_providers: Vec<OAuthProviderConfig>,
    allow_oauth_email_linking: bool,
) -> (Router, YAuthState) {
    build_app_with_trusted_email_providers(
        require_email_verification,
        oauth_providers,
        allow_oauth_email_linking,
        &[],
    )
    .await
}

async fn build_app_with_trusted_email_providers(
    require_email_verification: bool,
    oauth_providers: Vec<OAuthProviderConfig>,
    allow_oauth_email_linking: bool,
    trusted_email_providers: &[&str],
) -> (Router, YAuthState) {
    let backend = InMemoryBackend::new();
    let mut builder = YAuthBuilder::new(
        backend,
        YAuthConfig {
            base_url: "https://app.example.com/auth".to_string(),
            session_cookie_name: "session".to_string(),
            session_ttl: Duration::from_secs(3600),
            trusted_origins: vec!["https://app.example.com".to_string()],
            allow_signups: true,
            ..Default::default()
        },
    )
    .with_email_password(EmailPasswordConfig {
        min_password_length: 8,
        require_email_verification,
        hibp_check: false,
        rate_limit: None,
        ..Default::default()
    })
    .with_magic_link(MagicLinkConfig {
        allow_signup: false,
        ..Default::default()
    })
    .with_mfa(MfaConfig {
        issuer: "AuditTest".to_string(),
        backup_code_count: 10,
        secret_cipher: Some(Arc::new(TestCipher)),
    })
    .with_account_lockout(AccountLockoutConfig {
        max_failed_attempts: 5,
        lockout_duration: Duration::from_secs(300),
        exponential_backoff: true,
        max_lockout_duration: Duration::from_secs(3600),
        attempt_window: Duration::from_secs(900),
        auto_unlock: true,
    })
    .with_passkey(PasskeyConfig {
        rp_id: "app.example.com".to_string(),
        rp_origin: "https://app.example.com".to_string(),
        rp_name: "AuditTest".to_string(),
    });

    if !oauth_providers.is_empty() {
        builder = builder
            .with_oauth(OAuthConfig {
                providers: oauth_providers,
            })
            .with_oauth_email_linking(allow_oauth_email_linking);
        if !trusted_email_providers.is_empty() {
            builder =
                builder.with_oauth_trusted_email_providers(trusted_email_providers.iter().copied());
        }
    }

    #[cfg(feature = "bearer")]
    {
        builder = builder.with_bearer(yauth::config::BearerConfig {
            jwt_secret: "test-secret-for-audit-1043-remediations".to_string(),
            access_token_ttl: Duration::from_secs(900),
            refresh_token_ttl: Duration::from_secs(86400),
            audience: None,
            #[cfg(feature = "asymmetric-jwt")]
            signing_algorithm: Default::default(),
            #[cfg(feature = "asymmetric-jwt")]
            signing_key_pem: None,
            #[cfg(feature = "asymmetric-jwt")]
            kid: None,
        });
    }

    let auth = builder.build().await.expect("build YAuth");
    let state = auth.state().clone();
    let app = Router::new()
        .nest("/auth", auth.router())
        .with_state(state.clone());
    (app, state)
}

// ---------------------------------------------------------------------------
// AUTH-1: Account pre-hijacking via duplicate unverified registration
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth1_duplicate_unverified_register_replaces_squatter_password() {
    let (app, state) = build_app(true, vec![], true).await;
    let email = "victim@example.com";
    let attacker_pw = "Attacker-Password-1!";
    let owner_pw = "Owner-Password-2@";

    // 1. Squatter pre-registers the victim's email with an attacker password.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({ "email": email, "password": attacker_pw, "display_name": "Squatter" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Seed a known verification token and a squatter-created lockout row on
    // the first unverified account.
    let squatter = state
        .repos
        .users
        .find_by_email(email)
        .await
        .unwrap()
        .expect("unverified user created");
    let first_token = "first-squatter-verify-token";
    state
        .repos
        .email_verifications
        .create(NewEmailVerification {
            id: Uuid::now_v7(),
            user_id: squatter.id,
            token_hash: hash_token(first_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(24)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();
    let now = chrono::Utc::now().naive_utc();
    state
        .repos
        .account_locks
        .create(NewAccountLock {
            id: Uuid::now_v7(),
            user_id: squatter.id,
            failed_count: 5,
            locked_until: Some(now + chrono::Duration::minutes(15)),
            lock_count: 1,
            locked_reason: Some("squatter lockout".to_string()),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    // 2. Real owner later signs up with their own password: the unverified
    // squatter row is atomically deleted (cascading tokens, password, and
    // lockout state) and recreated with a brand-new user ID + 201 CREATED.
    let (status, _, reg_body) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({ "email": email, "password": owner_pw, "display_name": "RealOwner" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "recreated unverified register: {reg_body}"
    );

    let owner_user = state
        .repos
        .users
        .find_by_email(email)
        .await
        .unwrap()
        .expect("recreated user present");
    assert_ne!(
        owner_user.id, squatter.id,
        "duplicate unverified registration must create a fresh user ID"
    );
    assert!(
        state
            .repos
            .users
            .find_by_id(squatter.id)
            .await
            .unwrap()
            .is_none(),
        "squatter user row must be deleted"
    );
    assert!(
        state
            .repos
            .account_locks
            .find_by_user_id(squatter.id)
            .await
            .unwrap()
            .is_none(),
        "squatter account lock must cascade away"
    );
    assert!(
        state
            .repos
            .account_locks
            .find_by_user_id(owner_user.id)
            .await
            .unwrap()
            .is_none(),
        "recreated user must start with no lockout row"
    );

    // Prior verification token from the squatter's signup must be invalidated.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/verify-email",
        &[],
        Some(json!({ "token": first_token })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Real owner verifies using the new verification token.
    let second_token = "second-owner-verify-token";
    state
        .repos
        .email_verifications
        .create(NewEmailVerification {
            id: Uuid::now_v7(),
            user_id: owner_user.id,
            token_hash: hash_token(second_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(24)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/verify-email",
        &[],
        Some(json!({ "token": second_token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Display name belongs to the owner, not the squatter.
    let verified_user = state
        .repos
        .users
        .find_by_id(owner_user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(verified_user.display_name.as_deref(), Some("RealOwner"));

    // 3. Squatter's password MUST fail; owner's password MUST succeed.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": attacker_pw })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "squatter password must not survive owner signup + verification"
    );

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": owner_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "owner password must log in");

    // 4. Once verified, a subsequent duplicate registration must NOT delete or
    // overwrite the verified user's ID, password, or display_name.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(
            json!({ "email": email, "password": "Hijack-Attempt-3#", "display_name": "EvilName" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let still_owner = state
        .repos
        .users
        .find_by_id(owner_user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_owner.id, owner_user.id);
    assert_eq!(still_owner.display_name.as_deref(), Some("RealOwner"));

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": "Hijack-Attempt-3#" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": owner_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth1_magic_link_verify_invalidates_pre_verification_password() {
    let (app, state) = build_app(true, vec![], true).await;
    let email = "ml-victim@example.com";
    let attacker_pw = "Attacker-Password-1!";

    // Squatter pre-registers the unverified account with a squatter display_name.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({
            "email": email,
            "password": attacker_pw,
            "display_name": "SquatterHandle"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let squatter = state
        .repos
        .users
        .find_by_email(email)
        .await
        .unwrap()
        .expect("unverified user created");
    let stale_ver_token = "squatter-ml-verify-token";
    state
        .repos
        .email_verifications
        .create(NewEmailVerification {
            id: Uuid::now_v7(),
            user_id: squatter.id,
            token_hash: hash_token(stale_ver_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(24)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();

    // Owner signs in via magic link (verifying inbox ownership).
    let ml_token = "owner-magic-link-token";
    state
        .repos
        .magic_links
        .create(NewMagicLink {
            id: Uuid::now_v7(),
            email: email.to_string(),
            token_hash: hash_token(ml_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::minutes(5)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();

    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/magic-link/verify",
        &[],
        Some(json!({ "token": ml_token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "magic-link verify: {body}");
    assert!(
        body["display_name"].is_null(),
        "magic-link verify on unverified account must clear squatter display_name in response: {body}"
    );

    let after = state
        .repos
        .users
        .find_by_id(squatter.id)
        .await
        .unwrap()
        .expect("user exists");
    assert!(after.email_verified);
    assert_eq!(
        after.display_name, None,
        "magic-link verify on unverified account must clear squatter display_name in DB"
    );

    // Pre-existing email verification token must be dead.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/verify-email",
        &[],
        Some(json!({ "token": stale_ver_token })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Attacker's pre-planted password must be dead now.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": attacker_pw })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "squatter's pre-verification password must not work after magic-link verify"
    );

    // Once verified, a subsequent magic-link verify preserves the verified
    // user's display_name.
    state
        .repos
        .users
        .update(
            squatter.id,
            UpdateUser {
                display_name: Some(Some("VerifiedOwner".to_string())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let ml_token_2 = "owner-magic-link-token-2";
    state
        .repos
        .magic_links
        .create(NewMagicLink {
            id: Uuid::now_v7(),
            email: email.to_string(),
            token_hash: hash_token(ml_token_2),
            expires_at: (chrono::Utc::now() + chrono::Duration::minutes(5)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();
    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/magic-link/verify",
        &[],
        Some(json!({ "token": ml_token_2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "second magic-link verify: {body}");
    assert_eq!(body["display_name"], "VerifiedOwner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth1_reset_password_on_unverified_user_clears_display_name_and_verifications() {
    let (app, state) = build_app(true, vec![], true).await;
    let email = "reset-victim@example.com";
    let attacker_pw = "Attacker-Password-1!";
    let owner_pw = "Owner-Reset-Password-2@";

    // Squatter pre-registers the unverified account with a squatter display_name.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({
            "email": email,
            "password": attacker_pw,
            "display_name": "SquatterResetName"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let user = state
        .repos
        .users
        .find_by_email(email)
        .await
        .unwrap()
        .expect("unverified user created");
    let stale_ver_token = "squatter-reset-verify-token";
    state
        .repos
        .email_verifications
        .create(NewEmailVerification {
            id: Uuid::now_v7(),
            user_id: user.id,
            token_hash: hash_token(stale_ver_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(24)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();

    // Owner requests / completes password reset.
    let reset_token = "owner-reset-token-unverified";
    state
        .repos
        .password_resets
        .create(NewPasswordReset {
            id: Uuid::now_v7(),
            user_id: user.id,
            token_hash: hash_token(reset_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();

    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/reset-password",
        &[],
        Some(json!({ "token": reset_token, "password": owner_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reset-password: {body}");

    let after = state
        .repos
        .users
        .find_by_id(user.id)
        .await
        .unwrap()
        .expect("user exists");
    assert!(after.email_verified);
    assert_eq!(
        after.display_name, None,
        "reset-password verifying an unverified account must clear squatter display_name"
    );

    // Pre-existing email verification token must be invalidated.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/verify-email",
        &[],
        Some(json!({ "token": stale_ver_token })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Squatter password fails; owner reset password succeeds.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": attacker_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": owner_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // For an already-verified account, password reset preserves display_name.
    state
        .repos
        .users
        .update(
            user.id,
            UpdateUser {
                display_name: Some(Some("LegitDisplayName".to_string())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let reset_token_2 = "owner-reset-token-verified";
    state
        .repos
        .password_resets
        .create(NewPasswordReset {
            id: Uuid::now_v7(),
            user_id: user.id,
            token_hash: hash_token(reset_token_2),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();
    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/reset-password",
        &[],
        Some(json!({ "token": reset_token_2, "password": "Owner-Reset-Password-3#" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "second reset-password: {body}");
    let after_second = state
        .repos
        .users
        .find_by_id(user.id)
        .await
        .unwrap()
        .expect("user exists");
    assert_eq!(
        after_second.display_name.as_deref(),
        Some("LegitDisplayName"),
        "reset-password on an already-verified account must preserve display_name"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth1_verify_email_maps_missing_user_to_400() {
    let (app, state) = build_app(true, vec![], true).await;

    // Simulate a verification token whose unverified user row was concurrently
    // deleted by `delete_if_unverified` between token read and user update.
    let orphan_token = "orphan-verify-token-missing-user";
    state
        .repos
        .email_verifications
        .create(NewEmailVerification {
            id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            token_hash: hash_token(orphan_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(24)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();

    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/verify-email",
        &[],
        Some(json!({ "token": orphan_token })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "missing user during verify-email must return 400 instead of 500: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth1_duplicate_unverified_register_mixed_case_cascades_resets_and_clears_omitted_display_name()
 {
    let (app, state) = build_app(true, vec![], true).await;
    let squatter_email = "MixedCase-Squat@Example.COM";
    let owner_email = "mixedcase-squat@example.com";
    let attacker_pw = "Attacker-Password-1!";
    let owner_pw = "Owner-Password-2@";

    // 1. Squatter pre-registers with mixed-case email and a chosen display_name,
    //    plus a pending password-reset token on the squatter user row.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({
            "email": squatter_email,
            "password": attacker_pw,
            "display_name": "SquatterMixedCase"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let squatter = state
        .repos
        .users
        .find_by_email(owner_email)
        .await
        .unwrap()
        .expect("squatter row exists");
    let squatter_reset = "squatter-stale-reset-token";
    state
        .repos
        .password_resets
        .create(NewPasswordReset {
            id: Uuid::now_v7(),
            user_id: squatter.id,
            token_hash: hash_token(squatter_reset),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(1)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();

    // 2. Real owner registers with lowercase email and NO display_name.
    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({ "email": owner_email, "password": owner_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "recreated register: {body}");

    let owner = state
        .repos
        .users
        .find_by_email(owner_email)
        .await
        .unwrap()
        .expect("recreated user exists");
    assert_ne!(owner.id, squatter.id);
    assert_eq!(
        owner.display_name, None,
        "omitting display_name on duplicate unverified signup must not inherit squatter display_name"
    );

    // Squatter's password-reset token must have cascaded away.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/reset-password",
        &[],
        Some(json!({ "token": squatter_reset, "password": "Another-Password-3#" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "squatter password reset token must be invalidated by delete_if_unverified"
    );

    // Verify owner and confirm only owner password works.
    let ver_token = "owner-mixed-case-verify";
    state
        .repos
        .email_verifications
        .create(NewEmailVerification {
            id: Uuid::now_v7(),
            user_id: owner.id,
            token_hash: hash_token(ver_token),
            expires_at: (chrono::Utc::now() + chrono::Duration::hours(24)).naive_utc(),
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/verify-email",
        &[],
        Some(json!({ "token": ver_token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": owner_email, "password": attacker_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": owner_email, "password": owner_pw })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// AUTH-3: Cross-challenge per-account MFA lockout
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth3_cross_challenge_mfa_failures_lock_mfa_verification() {
    let (app, _state) = build_app(false, vec![], true).await;
    let email = "mfa-target@example.com";
    let pw = "Strong-Password-1!";

    // Register, login, enrol TOTP.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/register",
        &[],
        Some(json!({ "email": email, "password": pw })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, headers, _) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": email, "password": pw })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session = cookie_pairs(&headers).pop().expect("session cookie");

    let (status, _, setup_body) = send_raw(
        &app,
        "POST",
        "/auth/mfa/totp/setup",
        &[("cookie", &session)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let secret = setup_body["secret"].as_str().unwrap().to_string();
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Encoded(secret).to_bytes().unwrap(),
        Some("AuditTest".to_string()),
        email.to_string(),
    )
    .unwrap();
    let good_code = totp.generate_current().unwrap();

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/mfa/totp/confirm",
        &[("cookie", &session)],
        Some(json!({ "code": good_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Helper: log in with password to obtain a fresh MFA pending challenge.
    async fn fresh_challenge(app: &Router, email: &str, pw: &str) -> String {
        let (status, _, body) = send_raw(
            app,
            "POST",
            "/auth/login",
            &[],
            Some(json!({ "email": email, "password": pw })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "login -> challenge: {body}");
        assert_eq!(body["mfa_required"], true);
        body["pending_session_id"].as_str().unwrap().to_string()
    }

    // Exhaust 2 challenges (5 wrong guesses each = 10 total cross-challenge failures).
    for _ in 0..2 {
        let pending = fresh_challenge(&app, email, pw).await;
        for _ in 0..5 {
            let (status, _, _) = send_raw(
                &app,
                "POST",
                "/auth/mfa/verify",
                &[],
                Some(json!({ "pending_session_id": pending, "code": "000000" })),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }

    // A 3rd fresh challenge MUST be locked out with HTTP 429 before checking codes.
    let pending_third = fresh_challenge(&app, email, pw).await;
    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/mfa/verify",
        &[],
        Some(json!({ "pending_session_id": pending_third, "code": "123456" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "cross-challenge MFA lockout must fire with 429: {body}"
    );
}

// ---------------------------------------------------------------------------
// AUTH-8: Uniform unknown-email lockout (no 423 account-existence oracle)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth8_unknown_email_locks_identically_to_existing_account() {
    let (app, _state) = build_app(false, vec![], true).await;
    let ghost = "does-not-exist@example.com";

    for attempt in 1..5 {
        let (status, _, _) = send_raw(
            &app,
            "POST",
            "/auth/login",
            &[],
            Some(json!({ "email": ghost, "password": "Wrong-Password-1!" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "unknown email attempt {attempt} must be 401"
        );
    }

    // Attempt 5 hits the threshold: 423 Locked, matching registered accounts.
    let (status, _, body) = send_raw(
        &app,
        "POST",
        "/auth/login",
        &[],
        Some(json!({ "email": ghost, "password": "Wrong-Password-1!" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::LOCKED,
        "unknown email attempt 5 must return 423 Locked: {body}"
    );
}

// ---------------------------------------------------------------------------
// ADMIN-8, ADMIN-13, ADMIN-16, ADMIN-3: OAuth hardening end-to-end
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin8_oauth_redirect_rejects_prefix_and_userinfo_spoofing() {
    let provider = OAuthProviderConfig {
        name: "mock".to_string(),
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        auth_url: "https://idp.example.com/authorize".to_string(),
        token_url: "https://idp.example.com/token".to_string(),
        userinfo_url: "https://idp.example.com/userinfo".to_string(),
        scopes: vec!["openid".to_string(), "email".to_string()],
        emails_url: None,
    };
    let (app, _state) = build_app(false, vec![provider], true).await;

    for evil in [
        "https://app.example.com.evil.com/phish",
        "https://app.example.com@evil.com/phish",
        "https://app.example.com:8443/phish",
        "http://app.example.com/downgrade",
        "javascript:alert(1)",
    ] {
        let uri = format!(
            "/auth/oauth/mock/authorize?redirect_url={}",
            urlencoding_simple(evil)
        );
        let (status, _, _) =
            send_raw(&app, "GET", &uri, &[("x-viewer-ip", "198.51.100.1")], None).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "spoofed redirect_url {evil} must be rejected"
        );
    }

    let ok_uri = format!(
        "/auth/oauth/mock/authorize?redirect_url={}",
        urlencoding_simple("https://app.example.com/dashboard?tab=1")
    );
    let (status, _, _) = send_raw(
        &app,
        "GET",
        &ok_uri,
        &[("x-viewer-ip", "198.51.100.2")],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TEMPORARY_REDIRECT,
        "same-origin redirect_url must succeed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin13_oauth_authorize_prunes_expired_states_and_rate_limits_per_ipv6_64() {
    let provider = OAuthProviderConfig {
        name: "mock".to_string(),
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        auth_url: "https://idp.example.com/authorize".to_string(),
        token_url: "https://idp.example.com/token".to_string(),
        userinfo_url: "https://idp.example.com/userinfo".to_string(),
        scopes: vec!["openid".to_string()],
        emails_url: None,
    };
    let (app, state) = build_app(false, vec![provider], true).await;

    // Seed an already-expired state row; store_state must purge it.
    let expired_state = "expired-oauth-state-row";
    state
        .repos
        .oauth_states
        .create(NewOauthState {
            state: expired_state.to_string(),
            provider: "mock".to_string(),
            redirect_url: None,
            expires_at: (chrono::Utc::now() - chrono::Duration::minutes(5)).naive_utc(),
            created_at: (chrono::Utc::now() - chrono::Duration::minutes(15)).naive_utc(),
        })
        .await
        .unwrap();

    // 30 requests across different host suffixes in the SAME IPv6 /64 exhaust the bucket.
    for i in 1..=30u16 {
        let ip = format!("2001:db8:cafe:1234::{i:x}");
        let (status, _, _) = send_raw(
            &app,
            "GET",
            "/auth/oauth/mock/authorize",
            &[("x-viewer-ip", &ip)],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT, "req {i}");
    }

    // Expired state was purged (delete_expired now finds 0 remaining).
    assert_eq!(state.repos.oauth_states.delete_expired().await.unwrap(), 0);

    // Request 31 from the same /64 MUST be rate-limited (429).
    let (status, _, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "2001:db8:cafe:1234::ffff")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // A different /64 is unaffected.
    let (status, _, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "2001:db8:cafe:9999::1")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin16_and_admin3_oauth_pkce_state_cookie_and_email_linking_guards() {
    let idp = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-123",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&idp)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-sub-1",
            "email": "alice@example.com",
            "email_verified": true,
            "name": "Alice"
        })))
        .mount(&idp)
        .await;

    let provider = OAuthProviderConfig {
        name: "mock".to_string(),
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        auth_url: format!("{}/authorize", idp.uri()),
        token_url: format!("{}/token", idp.uri()),
        userinfo_url: format!("{}/userinfo", idp.uri()),
        scopes: vec!["openid".to_string(), "email".to_string()],
        emails_url: None,
    };
    let (app, state) = build_app(false, vec![provider.clone()], true).await;

    // 1. /authorize sets PKCE S256 params and HttpOnly yauth_oauth_state cookie.
    let (status, headers, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let loc = headers["location"].to_str().unwrap();
    let parsed_loc = Url::parse(loc).unwrap();
    let params: std::collections::HashMap<_, _> = parsed_loc.query_pairs().into_owned().collect();
    let state_param = params.get("state").expect("state param").clone();
    let code_challenge = params
        .get("code_challenge")
        .expect("PKCE code_challenge")
        .clone();
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );

    let set_cookies = raw_set_cookies(&headers);
    let state_cookie_raw = set_cookies
        .iter()
        .find(|c| c.starts_with("yauth_oauth_state="))
        .expect("authorize must set yauth_oauth_state cookie");
    assert!(state_cookie_raw.contains("HttpOnly"));
    assert!(state_cookie_raw.contains("SameSite=Lax"));
    let state_cookie_pair = format!("yauth_oauth_state={state_param}");

    // 2. ADMIN-16: callback WITHOUT state cookie is rejected (Login CSRF) and preserves state.
    let cb_uri = format!("/auth/oauth/mock/callback?code=authcode-1&state={state_param}");
    let (status, _, _) = send_raw(&app, "GET", &cb_uri, &[], None).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "missing state cookie must be rejected"
    );

    // Callback with WRONG state cookie is also rejected.
    let (status, _, _) = send_raw(
        &app,
        "GET",
        &cb_uri,
        &[("cookie", "yauth_oauth_state=wrong-value")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. Callback WITH matching state cookie succeeds, sends matching PKCE verifier, and clears cookie.
    let (status, cb_headers, cb_body) = send_raw(
        &app,
        "GET",
        &cb_uri,
        &[("cookie", &state_cookie_pair)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "callback failed: {cb_body}");
    assert_eq!(cb_body["user"]["email"], "alice@example.com");

    // Verify both session cookie set AND state cookie cleared (Max-Age=0).
    let cb_cookies = raw_set_cookies(&cb_headers);
    assert!(cb_cookies.iter().any(|c| c.starts_with("session=")));
    assert!(
        cb_cookies
            .iter()
            .any(|c| c.starts_with("yauth_oauth_state=;") && c.contains("Max-Age=0")),
        "callback must clear yauth_oauth_state cookie: {cb_cookies:?}"
    );

    // Verify the token endpoint received code_verifier matching S256(code_verifier) == code_challenge.
    let received = idp.received_requests().await.unwrap();
    let token_req = received
        .iter()
        .find(|r| r.url.path() == "/token")
        .expect("token request recorded");
    let token_body = std::str::from_utf8(&token_req.body).unwrap();
    let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(token_body.as_bytes())
        .into_owned()
        .collect();
    let verifier = form
        .get("code_verifier")
        .expect("token exchange must send PKCE code_verifier");
    use base64::Engine;
    let computed_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(
        computed_challenge, code_challenge,
        "PKCE S256 verifier must match authorize code_challenge"
    );

    // 4. ADMIN-3: a DIFFERENT IdP subject claiming alice@example.com MUST be refused (409 Conflict).
    idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-456",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-sub-attacker",
            "email": "alice@example.com",
            "email_verified": true,
            "name": "Hijacker"
        })))
        .mount(&idp)
        .await;

    let (status, auth_headers2, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "203.0.113.11")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let loc2 = Url::parse(auth_headers2["location"].to_str().unwrap()).unwrap();
    let state2 = loc2
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, _, body) = send_raw(
        &app,
        "GET",
        &format!("/auth/oauth/mock/callback?code=c2&state={state2}"),
        &[("cookie", &format!("yauth_oauth_state={state2}"))],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "new sub for already-linked provider must be refused with 409: {body}"
    );

    // 5. ADMIN-3: unverified email claim cannot auto-link onto an existing unlinked user.
    let now = chrono::Utc::now().naive_utc();
    state
        .repos
        .users
        .create(NewUser {
            id: Uuid::now_v7(),
            email: "bob@example.com".to_string(),
            display_name: Some("Bob".to_string()),
            email_verified: true,
            role: "user".to_string(),
            banned: false,
            banned_reason: None,
            banned_until: None,
            suspended_at: None,
            suspended_reason: None,
            activates_at: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-789",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-sub-bob-unverified",
            "email": "bob@example.com",
            "email_verified": false,
            "name": "Bob"
        })))
        .mount(&idp)
        .await;

    let (_, auth_headers3, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "203.0.113.12")],
        None,
    )
    .await;
    let loc3 = Url::parse(auth_headers3["location"].to_str().unwrap()).unwrap();
    let state3 = loc3
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, _, body) = send_raw(
        &app,
        "GET",
        &format!("/auth/oauth/mock/callback?code=c3&state={state3}"),
        &[("cookie", &format!("yauth_oauth_state={state3}"))],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "unverified email must not auto-link to existing user: {body}"
    );

    // 6. ADMIN-3: with_oauth_email_linking(false) refuses even verified email linking.
    let (strict_app, strict_state) = build_app(false, vec![provider], false).await;
    strict_state
        .repos
        .users
        .create(NewUser {
            id: Uuid::now_v7(),
            email: "carol@example.com".to_string(),
            display_name: Some("Carol".to_string()),
            email_verified: true,
            role: "user".to_string(),
            banned: false,
            banned_reason: None,
            banned_until: None,
            suspended_at: None,
            suspended_reason: None,
            activates_at: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-carol",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-sub-carol",
            "email": "carol@example.com",
            "email_verified": true,
            "name": "Carol"
        })))
        .mount(&idp)
        .await;

    let (_, auth_headers4, _) = send_raw(
        &strict_app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "203.0.113.13")],
        None,
    )
    .await;
    let loc4 = Url::parse(auth_headers4["location"].to_str().unwrap()).unwrap();
    let state4 = loc4
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, _, body) = send_raw(
        &strict_app,
        "GET",
        &format!("/auth/oauth/mock/callback?code=c4&state={state4}"),
        &[("cookie", &format!("yauth_oauth_state={state4}"))],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "with_oauth_email_linking(false) must block email linking: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin16_oauth_callback_post_requires_and_clears_state_cookie() {
    let idp = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-post-1",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&idp)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-post-sub-1",
            "email": "post-user@example.com",
            "email_verified": true,
            "name": "PostUser"
        })))
        .mount(&idp)
        .await;

    let provider = OAuthProviderConfig {
        name: "mock".to_string(),
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        auth_url: format!("{}/authorize", idp.uri()),
        token_url: format!("{}/token", idp.uri()),
        userinfo_url: format!("{}/userinfo", idp.uri()),
        scopes: vec!["openid".to_string(), "email".to_string()],
        emails_url: None,
    };
    let (app, _state) = build_app(false, vec![provider], true).await;

    // 1. /authorize mints state + yauth_oauth_state cookie.
    let (status, auth_headers, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "203.0.113.50")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let loc = Url::parse(auth_headers["location"].to_str().unwrap()).unwrap();
    let state_param = loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let state_cookie = format!("yauth_oauth_state={state_param}");

    // 2. POST callback WITHOUT state cookie is rejected (400) without consuming state.
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/oauth/mock/callback",
        &[],
        Some(json!({ "code": "code-post-1", "state": state_param })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "POST callback missing yauth_oauth_state cookie must be rejected"
    );

    // 3. POST callback with MISMATCHED state cookie is also rejected (400).
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/oauth/mock/callback",
        &[("cookie", "yauth_oauth_state=wrong-cookie")],
        Some(json!({ "code": "code-post-1", "state": state_param })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 4. POST callback WITH matching state cookie succeeds and clears yauth_oauth_state.
    let (status, cb_headers, cb_body) = send_raw(
        &app,
        "POST",
        "/auth/oauth/mock/callback",
        &[("cookie", &state_cookie)],
        Some(json!({ "code": "code-post-1", "state": state_param })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "POST callback failed: {cb_body}");
    assert_eq!(cb_body["user"]["email"], "post-user@example.com");

    let cb_cookies = raw_set_cookies(&cb_headers);
    assert!(cb_cookies.iter().any(|c| c.starts_with("session=")));
    assert!(
        cb_cookies
            .iter()
            .any(|c| c.starts_with("yauth_oauth_state=;") && c.contains("Max-Age=0")),
        "POST callback must clear yauth_oauth_state cookie: {cb_cookies:?}"
    );

    // 5. Enrol TOTP on the user and verify POST callback MfaRequired path also clears
    // yauth_oauth_state without setting a session cookie.
    let session = cookie_pairs(&cb_headers)
        .into_iter()
        .find(|p| p.starts_with("session="))
        .expect("session cookie");
    let (status, _, setup_body) = send_raw(
        &app,
        "POST",
        "/auth/mfa/totp/setup",
        &[("cookie", &session)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let secret = setup_body["secret"].as_str().unwrap().to_string();
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Encoded(secret).to_bytes().unwrap(),
        Some("AuditTest".to_string()),
        "post-user@example.com".to_string(),
    )
    .unwrap();
    let code = totp.generate_current().unwrap();
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/mfa/totp/confirm",
        &[("cookie", &session)],
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, auth_headers2, _) = send_raw(
        &app,
        "GET",
        "/auth/oauth/mock/authorize",
        &[("x-viewer-ip", "203.0.113.51")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let loc2 = Url::parse(auth_headers2["location"].to_str().unwrap()).unwrap();
    let state2 = loc2
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, mfa_headers, mfa_body) = send_raw(
        &app,
        "POST",
        "/auth/oauth/mock/callback",
        &[("cookie", &format!("yauth_oauth_state={state2}"))],
        Some(json!({ "code": "code-post-2", "state": state2 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mfa_body["mfa_required"], true);
    let mfa_cookies = raw_set_cookies(&mfa_headers);
    assert!(
        !mfa_cookies.iter().any(|c| c.starts_with("session=")),
        "MFA-required POST callback must not mint a session cookie"
    );
    assert!(
        mfa_cookies
            .iter()
            .any(|c| c.starts_with("yauth_oauth_state=;") && c.contains("Max-Age=0")),
        "MFA-required POST callback must still clear yauth_oauth_state: {mfa_cookies:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin3_oauth_new_user_preserves_unverified_and_trusted_email_providers_opt_in() {
    let idp = MockServer::start().await;

    let make_provider = |name: &str, userinfo_path: &str| OAuthProviderConfig {
        name: name.to_string(),
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        auth_url: format!("{}/authorize", idp.uri()),
        token_url: format!("{}/token", idp.uri()),
        userinfo_url: format!("{}{userinfo_path}", idp.uri()),
        scopes: vec!["openid".to_string(), "email".to_string()],
        emails_url: None,
    };

    let providers = vec![
        make_provider("untrusted", "/userinfo/untrusted"),
        make_provider("verified_idp", "/userinfo/verified"),
        make_provider("entra", "/userinfo/entra"),
        make_provider("unlisted", "/userinfo/unlisted"),
    ];

    let (app, state) =
        build_app_with_trusted_email_providers(false, providers, true, &["entra"]).await;

    async fn run_oauth_login(
        app: &Router,
        provider: &str,
        ip: &str,
    ) -> (StatusCode, HeaderMap, Value) {
        let (st, auth_headers, _) = send_raw(
            app,
            "GET",
            &format!("/auth/oauth/{provider}/authorize"),
            &[("x-viewer-ip", ip)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::TEMPORARY_REDIRECT);
        let loc = Url::parse(auth_headers["location"].to_str().unwrap()).unwrap();
        let state_tok = loc
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        send_raw(
            app,
            "GET",
            &format!("/auth/oauth/{provider}/callback?code=c&state={state_tok}"),
            &[("cookie", &format!("yauth_oauth_state={state_tok}"))],
            None,
        )
        .await
    }

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-1",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;

    // 1. New user created via provider reporting email_verified: false MUST keep
    // email_verified == false and block subsequent cross-provider auto-linking.
    Mock::given(method("GET"))
        .and(path("/userinfo/untrusted"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "untrusted-sub-1",
            "email": "unverified-new@example.com",
            "email_verified": false,
            "name": "Unverified"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo/verified"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "verified-sub-2",
            "email": "unverified-new@example.com",
            "email_verified": true,
            "name": "Verified"
        })))
        .mount(&idp)
        .await;

    let (status, _, body) = run_oauth_login(&app, "untrusted", "203.0.113.60").await;
    assert_eq!(status, StatusCode::OK, "unverified signup failed: {body}");
    assert_eq!(
        body["user"]["email_verified"], false,
        "new OAuth user with email_verified: false must NOT be marked verified"
    );
    let stored_user = state
        .repos
        .users
        .find_by_email("unverified-new@example.com")
        .await
        .unwrap()
        .expect("stored user");
    assert!(!stored_user.email_verified);

    // Cross-provider auto-link onto that unverified user MUST be blocked (403).
    let (status, _, body) = run_oauth_login(&app, "verified_idp", "203.0.113.61").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-provider linking onto an unverified OAuth user must fail: {body}"
    );

    // 2. Trusted provider ("entra") with omitted email_verified (None) succeeds
    // for both new-user creation (email_verified: true) and linking onto an
    // existing verified user.
    let now = chrono::Utc::now().naive_utc();
    state
        .repos
        .users
        .create(NewUser {
            id: Uuid::now_v7(),
            email: "entra-existing@example.com".to_string(),
            display_name: Some("EntraExisting".to_string()),
            email_verified: true,
            role: "user".to_string(),
            banned: false,
            banned_reason: None,
            banned_until: None,
            suspended_at: None,
            suspended_reason: None,
            activates_at: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-entra",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo/entra"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "entra-sub-1",
            "email": "entra-existing@example.com",
            "name": "Entra User"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo/unlisted"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "unlisted-sub-1",
            "email": "entra-existing@example.com",
            "name": "Unlisted User"
        })))
        .mount(&idp)
        .await;

    // Unlisted provider with omitted email_verified MUST fail closed (403).
    let (status, _, body) = run_oauth_login(&app, "unlisted", "203.0.113.62").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "unlisted provider omitting email_verified must fail closed: {body}"
    );

    // Trusted provider ("entra") with omitted email_verified links cleanly (200).
    let (status, _, body) = run_oauth_login(&app, "entra", "203.0.113.63").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "trusted email provider omitting email_verified must link: {body}"
    );
    assert_eq!(body["user"]["email_verified"], true);

    // 3. Even for a trusted provider ("entra"), explicit email_verified: false
    // is NEVER treated as verified!
    state
        .repos
        .users
        .create(NewUser {
            id: Uuid::now_v7(),
            email: "entra-false@example.com".to_string(),
            display_name: Some("EntraFalse".to_string()),
            email_verified: true,
            role: "user".to_string(),
            banned: false,
            banned_reason: None,
            banned_until: None,
            suspended_at: None,
            suspended_reason: None,
            activates_at: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-entra-false",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo/entra"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "entra-sub-false",
            "email": "entra-false@example.com",
            "email_verified": false,
            "name": "Entra Explicit False"
        })))
        .mount(&idp)
        .await;

    let (status, _, body) = run_oauth_login(&app, "entra", "203.0.113.64").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "explicit email_verified: false must be rejected even for trusted providers: {body}"
    );

    // 4. Brand-new user via trusted provider ("entra") with omitted
    // email_verified (None) is created with email_verified: true.
    idp.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-entra-new",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;
    Mock::given(method("GET"))
        .and(path("/userinfo/entra"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "entra-sub-new",
            "email": "entra-new@example.com",
            "name": "Entra New"
        })))
        .mount(&idp)
        .await;

    let (status, _, body) = run_oauth_login(&app, "entra", "203.0.113.65").await;
    assert_eq!(status, StatusCode::OK, "entra new-user signup: {body}");
    assert_eq!(body["user"]["email_verified"], true);
    let stored_entra = state
        .repos
        .users
        .find_by_email("entra-new@example.com")
        .await
        .unwrap()
        .expect("entra new user stored");
    assert!(stored_entra.email_verified);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin8_oauth_redirect_canonicalizes_backslash_rejects_crlf_and_preserves_fragment() {
    let idp = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-redir",
            "token_type": "Bearer"
        })))
        .mount(&idp)
        .await;

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sub": "idp-redir-1",
            "email": "redir@example.com",
            "email_verified": true,
            "name": "Redir"
        })))
        .mount(&idp)
        .await;

    let provider = OAuthProviderConfig {
        name: "mock".to_string(),
        client_id: "cid".to_string(),
        client_secret: "csec".to_string(),
        auth_url: format!("{}/authorize", idp.uri()),
        token_url: format!("{}/token", idp.uri()),
        userinfo_url: format!("{}/userinfo", idp.uri()),
        scopes: vec!["openid".to_string(), "email".to_string()],
        emails_url: None,
    };
    let (app, _state) = build_app(false, vec![provider], true).await;

    // 1. Embedded ASCII control characters (\r\n, \t, \0) MUST be rejected with 400.
    for bad in [
        "https://app.example.com/ok\r\nSet-Cookie: evil=1",
        "https://app.example.com/ok\nfoo",
        "https://app.example.com/ok\tbar",
        "https://app.example.com/ok\0baz",
    ] {
        let uri = format!(
            "/auth/oauth/mock/authorize?redirect_url={}",
            urlencoding_simple(bad)
        );
        let (status, _, _) =
            send_raw(&app, "GET", &uri, &[("x-viewer-ip", "203.0.113.70")], None).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "control-char redirect_url {bad:?} must be rejected"
        );
    }

    // 2. Backslash differential (`https://app.example.com\@evil.com`) is
    // canonicalized by url::Url so the stored and emitted Location uses `/`
    // on the trusted host (`https://app.example.com/@evil.com?authenticated=true`).
    let backslash_uri = format!(
        "/auth/oauth/mock/authorize?redirect_url={}",
        urlencoding_simple(r"https://app.example.com\@evil.com")
    );
    let (status, auth_headers, _) = send_raw(
        &app,
        "GET",
        &backslash_uri,
        &[("x-viewer-ip", "203.0.113.71")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let state1 = Url::parse(auth_headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, cb_headers, _) = send_raw(
        &app,
        "GET",
        &format!("/auth/oauth/mock/callback?code=c1&state={state1}"),
        &[("cookie", &format!("yauth_oauth_state={state1}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        cb_headers["location"].to_str().unwrap(),
        "https://app.example.com/@evil.com?authenticated=true"
    );

    // 3. Fragment URLs preserve `#fragment` after appending `authenticated=true`
    // to the query string.
    let frag_uri = format!(
        "/auth/oauth/mock/authorize?redirect_url={}",
        urlencoding_simple("https://app.example.com/dashboard?tab=1#section")
    );
    let (status, auth_headers2, _) = send_raw(
        &app,
        "GET",
        &frag_uri,
        &[("x-viewer-ip", "203.0.113.72")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let state2 = Url::parse(auth_headers2["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let (status, cb_headers2, _) = send_raw(
        &app,
        "GET",
        &format!("/auth/oauth/mock/callback?code=c2&state={state2}"),
        &[("cookie", &format!("yauth_oauth_state={state2}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        cb_headers2["location"].to_str().unwrap(),
        "https://app.example.com/dashboard?tab=1&authenticated=true#section"
    );
}

// ---------------------------------------------------------------------------
// AUTH-10: Passkey discoverable IP/64 rate limiting & credential persistence
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth10_passkey_discoverable_rate_limit_is_per_ipv6_64_and_updates_credential() {
    let (app, state) = build_app(false, vec![], true).await;

    // 10 discoverable begin requests from one /64 exhaust that /64 only.
    for i in 1..=10u16 {
        let ip = format!("2001:db8:1111:2222::{i:x}");
        let (status, _, _) = send_raw(
            &app,
            "POST",
            "/auth/passkey/login/begin",
            &[("x-viewer-ip", &ip)],
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "req {i}");
    }

    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        &[("x-viewer-ip", "2001:db8:1111:2222::beef")],
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Another /64 is NOT blocked (no shared global bucket).
    let (status, _, _) = send_raw(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        &[("x-viewer-ip", "2001:db8:3333:4444::1")],
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // PasskeyRepository::update_credential persists updated credential JSON + last_used_at.
    let user_id = Uuid::now_v7();
    let cred_id = Uuid::now_v7();
    let now = chrono::Utc::now().naive_utc();
    state
        .repos
        .passkeys
        .create(NewWebauthnCredential {
            id: cred_id,
            user_id,
            name: "YubiKey".to_string(),
            aaguid: None,
            device_name: None,
            credential: json!({ "counter": 0 }),
            created_at: now,
        })
        .await
        .unwrap();

    state
        .repos
        .passkeys
        .update_credential(cred_id, json!({ "counter": 7 }))
        .await
        .unwrap();

    let updated = state
        .repos
        .passkeys
        .find_by_id_and_user(cred_id, user_id)
        .await
        .unwrap()
        .expect("credential row");
    assert_eq!(updated.credential["counter"], 7);
    assert!(updated.last_used_at.is_some());
}

fn urlencoding_simple(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
