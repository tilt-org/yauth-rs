//! Regression tests for finding AUTH-03 (tilt-org/frontend#1229):
//!
//! * Session-bound passkey registration (`passkey_reg:{user_id}` bound to the
//!   initiating session cookie; cross-session `register/finish` returns 400
//!   without consuming/DoSing the victim's pending ceremony).
//! * Non-discoverable and discoverable `login/finish` post-deletion check
//!   (deleting a passkey after `login/begin` invalidates the in-flight
//!   assertion — including selective deletion when another passkey remains).
//! * `reset_password` deletes all passkeys and clears pending `passkey_reg`,
//!   invalidating new and in-flight passkey logins.
//! * `change_password` clears pending `passkey_reg` while keeping existing
//!   passkeys intact.
//! * Lifecycle events emitted: `AuthEvent::PasskeyRegistered`,
//!   `AuthEvent::PasskeyDeleted`, and `AuthEvent::BackupCodesRegenerated`.
//! * Reusable step-up `verify_user_totp`: fail-closed 503 without cipher,
//!   400 without TOTP, rejects backup codes, single-use replay protection
//!   shared with `/mfa/verify`, and shared 10-failure cross-challenge lockout.

#![cfg(all(
    feature = "memory-backend",
    feature = "email-password",
    feature = "mfa",
    feature = "passkey",
    feature = "asymmetric-jwt"
))]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use uuid::Uuid;

use yauth::auth::crypto::hash_token;
use yauth::auth::secret_cipher::{TotpCipherError, TotpSecretCipher};
use yauth::backends::memory::InMemoryBackend;
use yauth::config::{EmailPasswordConfig, MfaConfig, PasskeyConfig, YAuthConfig};
use yauth::domain::NewPasswordReset;
use yauth::plugins::mfa::{MFA_UNAVAILABLE_ERROR, verify_user_totp};
use yauth::prelude::*;

const RP_ID: &str = "app.example.com";
const RP_ORIGIN: &str = "https://app.example.com";
const PASSWORD: &str = "Strong-Password-1!";
const NEW_PASSWORD: &str = "Rotated-Password-2@";

// ---------------------------------------------------------------------------
// Test cipher & event recorder
// ---------------------------------------------------------------------------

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

#[derive(Clone, Default)]
struct RecordedEvents(Arc<Mutex<Vec<AuthEvent>>>);

impl RecordedEvents {
    fn snapshot(&self) -> Vec<AuthEvent> {
        self.0.lock().unwrap().clone()
    }
}

struct EventRecorderPlugin(RecordedEvents);

impl YAuthPlugin for EventRecorderPlugin {
    fn name(&self) -> &'static str {
        "test-auth03-event-recorder"
    }

    fn public_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        None
    }

    fn protected_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        None
    }

    fn on_event(&self, event: &AuthEvent, _ctx: &PluginContext) -> EventResponse {
        self.0.0.lock().unwrap().push(event.clone());
        EventResponse::Continue
    }
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust ES256 software WebAuthn authenticator (no extra crates)
// ---------------------------------------------------------------------------

struct SoftEs256Authenticator {
    signing_key: SigningKey,
    cred_id: Vec<u8>,
    user_handle: Vec<u8>,
    sign_count: u32,
}

impl SoftEs256Authenticator {
    fn new(seed: u8, user_id: Uuid) -> Self {
        let mut key_bytes = [0u8; 32];
        for (i, b) in key_bytes.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(7)).wrapping_add(1);
        }
        let signing_key = SigningKey::from_bytes((&key_bytes).into()).expect("valid P-256 key");
        let cred_id = Uuid::now_v7().as_bytes().to_vec();
        Self {
            signing_key,
            cred_id,
            user_handle: user_id.as_bytes().to_vec(),
            sign_count: 0,
        }
    }

    fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() + 3);
        if bytes.len() < 24 {
            out.push(0x40 | (bytes.len() as u8));
        } else if bytes.len() < 256 {
            out.push(0x58);
            out.push(bytes.len() as u8);
        } else {
            out.push(0x59);
            out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(bytes);
        out
    }

    fn cose_public_key_cbor(&self) -> Vec<u8> {
        let point = self.signing_key.verifying_key().to_encoded_point(false);
        let x = point.x().expect("x coordinate");
        let y = point.y().expect("y coordinate");
        // COSE_Key EC2 (kty=2, alg=-7 ES256, crv=1 P-256, x, y)
        let mut out = Vec::with_capacity(80);
        out.push(0xa5); // map(5)
        out.extend_from_slice(&[0x01, 0x02]); // 1: 2 (EC2)
        out.extend_from_slice(&[0x03, 0x26]); // 3: -7 (ES256)
        out.extend_from_slice(&[0x20, 0x01]); // -1: 1 (P-256)
        out.push(0x21); // -2: x
        out.extend_from_slice(&Self::cbor_bytes(x.as_slice()));
        out.push(0x22); // -3: y
        out.extend_from_slice(&Self::cbor_bytes(y.as_slice()));
        out
    }

    fn attest(&self, ccr: &Value) -> Value {
        let challenge = ccr["publicKey"]["challenge"]
            .as_str()
            .expect("registration challenge");
        let client_data_json = json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": RP_ORIGIN,
            "crossOrigin": false,
        })
        .to_string();

        let rp_id_hash = Sha256::digest(RP_ID.as_bytes());
        let cose_key = self.cose_public_key_cbor();

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(0x45); // UP | UV | AT
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // zero AAGUID
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose_key);

        // attestationObject = { "fmt": "none", "attStmt": {}, "authData": bytes }
        let mut att_obj = Vec::new();
        att_obj.push(0xa3); // map(3)
        att_obj.push(0x63);
        att_obj.extend_from_slice(b"fmt");
        att_obj.push(0x64);
        att_obj.extend_from_slice(b"none");
        att_obj.push(0x67);
        att_obj.extend_from_slice(b"attStmt");
        att_obj.push(0xa0); // empty map
        att_obj.push(0x68);
        att_obj.extend_from_slice(b"authData");
        att_obj.extend_from_slice(&Self::cbor_bytes(&auth_data));

        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            },
            "extensions": {}
        })
    }

    fn assert(&mut self, rcr: &Value) -> Value {
        let challenge = rcr["publicKey"]["challenge"]
            .as_str()
            .expect("authentication challenge");
        let client_data_json = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": RP_ORIGIN,
            "crossOrigin": false,
        })
        .to_string();

        self.sign_count += 1;
        let rp_id_hash = Sha256::digest(RP_ID.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let client_data_hash = Sha256::digest(client_data_json.as_bytes());
        let mut signed_payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        signed_payload.extend_from_slice(&auth_data);
        signed_payload.extend_from_slice(&client_data_hash);

        let sig: DerSignature = self.signing_key.sign(&signed_payload);
        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);

        json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
                "signature": URL_SAFE_NO_PAD.encode(sig.as_bytes()),
                "userHandle": URL_SAFE_NO_PAD.encode(&self.user_handle),
            },
            "extensions": {}
        })
    }
}

// ---------------------------------------------------------------------------
// Harness helpers
// ---------------------------------------------------------------------------

async fn build_app(with_cipher: bool) -> (Router, YAuthState, RecordedEvents) {
    let events = RecordedEvents::default();
    let backend = InMemoryBackend::new();
    let cipher: Option<Arc<dyn TotpSecretCipher>> = if with_cipher {
        Some(Arc::new(TestCipher))
    } else {
        None
    };

    #[allow(unused_mut)]
    let mut builder = YAuthBuilder::new(
        backend,
        YAuthConfig {
            base_url: format!("{RP_ORIGIN}/auth"),
            session_cookie_name: "session".to_string(),
            session_ttl: Duration::from_secs(3600),
            trusted_origins: vec![RP_ORIGIN.to_string()],
            allow_signups: true,
            ..Default::default()
        },
    )
    .with_email_password(EmailPasswordConfig {
        min_password_length: 8,
        require_email_verification: false,
        hibp_check: false,
        rate_limit: None,
        ..Default::default()
    })
    .with_mfa(MfaConfig {
        issuer: "PasskeyHardening".to_string(),
        backup_code_count: 10,
        secret_cipher: cipher,
    })
    .with_passkey(PasskeyConfig {
        rp_id: RP_ID.to_string(),
        rp_origin: RP_ORIGIN.to_string(),
        rp_name: "PasskeyHardening".to_string(),
    })
    .with_plugin(Box::new(EventRecorderPlugin(events.clone())));

    #[cfg(feature = "bearer")]
    {
        builder = builder.with_bearer(yauth::config::BearerConfig {
            jwt_secret: "test-secret-for-passkey-hardening".to_string(),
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
    (app, state, events)
}

async fn send_with_auth(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        builder = builder.header("cookie", c);
    }
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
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
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, parsed)
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    send_with_auth(app, method, uri, cookie, None, body).await
}

fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("session="))
        .map(|s| s.split(';').next().unwrap().to_string())
}

async fn register_and_login(app: &Router, email: &str) -> (Uuid, String) {
    let (status, _, body) = send(
        app,
        "POST",
        "/auth/register",
        None,
        Some(json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register: {body}");
    let user_id: Uuid = body["user"]["id"].as_str().unwrap().parse().unwrap();

    let (status, headers, body) = send(
        app,
        "POST",
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login: {body}");
    let cookie = session_cookie(&headers).expect("session cookie");
    (user_id, cookie)
}

async fn login_cookie(app: &Router, email: &str, password: &str) -> String {
    let (status, headers, body) = send(
        app,
        "POST",
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login: {body}");
    session_cookie(&headers).expect("session cookie")
}

async fn register_passkey(
    app: &Router,
    cookie: &str,
    auth: &SoftEs256Authenticator,
    name: &str,
) -> Uuid {
    let (status, _, ccr) = send(
        app,
        "POST",
        "/auth/passkeys/register/begin",
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register/begin: {ccr}");
    let credential = auth.attest(&ccr);
    let (status, _, body) = send(
        app,
        "POST",
        "/auth/passkeys/register/finish",
        Some(cookie),
        Some(json!({ "name": name, "credential": credential })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register/finish: {body}");

    let (status, _, list) = send(app, "GET", "/auth/passkeys", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "list passkeys: {list}");
    list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == name)
        .expect("newly registered passkey in list")["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn totp_code_now(secret_base32: &str, email: &str) -> String {
    let secret = Secret::Encoded(secret_base32.to_string())
        .to_bytes()
        .expect("secret bytes");
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some("PasskeyHardening".to_string()),
        email.to_string(),
    )
    .expect("build TOTP");
    totp.generate_current().expect("generate code")
}

async fn mint_reset_token(state: &YAuthState, user_id: Uuid, token: &str) {
    let now = chrono::Utc::now();
    state
        .repos
        .password_resets
        .create(NewPasswordReset {
            id: Uuid::now_v7(),
            user_id,
            token_hash: hash_token(token),
            expires_at: (now + chrono::Duration::hours(1)).naive_utc(),
            created_at: now.naive_utc(),
        })
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_session_register_finish_is_rejected_without_consuming_victim_challenge() {
    let (app, _state, events) = build_app(true).await;
    let email = "session-bind@example.com";
    let (user_id, session_a) = register_and_login(&app, email).await;
    let session_b = login_cookie(&app, email, PASSWORD).await;
    assert_ne!(session_a, session_b);

    // Session A begins registration.
    let (status, _, ccr) = send(
        &app,
        "POST",
        "/auth/passkeys/register/begin",
        Some(&session_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "begin: {ccr}");

    // Attacker holding stolen session B tries to finish session A's ceremony.
    let attacker_key = SoftEs256Authenticator::new(99, user_id);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        Some(&session_b),
        Some(json!({
            "name": "attacker-key",
            "credential": attacker_key.attest(&ccr),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "cross-session finish: {body}"
    );
    assert_eq!(body["error"], "No pending registration");

    // Victim's pending challenge must still be intact — session B did not DoS it.
    let owner_key = SoftEs256Authenticator::new(11, user_id);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        Some(&session_a),
        Some(json!({
            "name": "owner-key",
            "credential": owner_key.attest(&ccr),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "owner finish after blocked hijack: {body}"
    );

    // Exactly one PasskeyRegistered event for owner-key.
    let registered: Vec<_> = events
        .snapshot()
        .into_iter()
        .filter_map(|e| match e {
            AuthEvent::PasskeyRegistered {
                user_id: uid,
                passkey_id,
                name,
            } => Some((uid, passkey_id, name)),
            _ => None,
        })
        .collect();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].0, user_id);
    assert_eq!(registered[0].2, "owner-key");

    // Deleting the passkey emits PasskeyDeleted.
    let passkey_id = registered[0].1;
    let (status, _, _) = send(
        &app,
        "DELETE",
        &format!("/auth/passkeys/{passkey_id}"),
        Some(&session_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let deleted: Vec<_> = events
        .snapshot()
        .into_iter()
        .filter_map(|e| match e {
            AuthEvent::PasskeyDeleted {
                user_id: uid,
                passkey_id: pid,
            } => Some((uid, pid)),
            _ => None,
        })
        .collect();
    assert_eq!(deleted, vec![(user_id, passkey_id)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_discoverable_and_discoverable_login_finish_reject_post_begin_deleted_passkey() {
    let (app, _state, _events) = build_app(true).await;
    let email = "post-delete@example.com";
    let (user_id, cookie) = register_and_login(&app, email).await;

    let mut key_a = SoftEs256Authenticator::new(1, user_id);
    let mut key_b = SoftEs256Authenticator::new(2, user_id);
    let key_a_id = register_passkey(&app, &cookie, &key_a, "key-a").await;
    let _key_b_id = register_passkey(&app, &cookie, &key_b, "key-b").await;

    // 1. Start non-discoverable login while key_a is still present.
    let (status, _, begin_non_disc) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin_non_disc}");
    let non_disc_challenge_id = begin_non_disc["challenge_id"].as_str().unwrap().to_string();
    let assertion_a = key_a.assert(&begin_non_disc["options"]);

    // 2. Also start discoverable login while key_a is still present.
    let (status, _, begin_disc) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begin_disc}");
    let disc_challenge_id = begin_disc["challenge_id"].as_str().unwrap().to_string();
    let disc_assertion_a = key_a.assert(&begin_disc["options"]);

    // 3. Delete ONLY key_a (key_b remains registered on the account).
    let (status, _, _) = send(
        &app,
        "DELETE",
        &format!("/auth/passkeys/{key_a_id}"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 4. In-flight non-discoverable login using deleted key_a MUST fail with 401
    //    even though key_b still exists and the cached auth_state knew key_a.
    let (status, headers, body) = send(
        &app,
        "POST",
        "/auth/passkey/login/finish",
        None,
        Some(json!({
            "challenge_id": non_disc_challenge_id,
            "credential": assertion_a,
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "deleted passkey must not complete in-flight non-discoverable login: {body}"
    );
    assert!(session_cookie(&headers).is_none());

    // 5. In-flight discoverable login using deleted key_a MUST also fail with 401.
    let (status, headers, body) = send(
        &app,
        "POST",
        "/auth/passkey/login/finish",
        None,
        Some(json!({
            "challenge_id": disc_challenge_id,
            "credential": disc_assertion_a,
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "discoverable finish: {body}"
    );
    assert!(session_cookie(&headers).is_none());

    // 6. Still-registered key_b continues to authenticate cleanly.
    let (status, _, begin_b) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let assertion_b = key_b.assert(&begin_b["options"]);
    let (status, headers, body) = send(
        &app,
        "POST",
        "/auth/passkey/login/finish",
        None,
        Some(json!({
            "challenge_id": begin_b["challenge_id"],
            "credential": assertion_b,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "surviving key_b login: {body}");
    assert!(session_cookie(&headers).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_password_deletes_passkeys_and_pending_registration_challenges() {
    let (app, state, _events) = build_app(true).await;
    let email = "reset-clears-pk@example.com";
    let (user_id, cookie) = register_and_login(&app, email).await;

    let mut key = SoftEs256Authenticator::new(3, user_id);
    register_passkey(&app, &cookie, &key, "rogue-key").await;

    // Start both a non-discoverable and discoverable login AND a pending registration
    // challenge BEFORE password reset.
    let (status, _, non_disc_begin) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let non_disc_assertion = key.assert(&non_disc_begin["options"]);

    let (status, _, disc_begin) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disc_assertion = key.assert(&disc_begin["options"]);

    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/passkeys/register/begin",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        state
            .repos
            .challenges
            .get_challenge(&format!("passkey_reg:{user_id}"))
            .await
            .unwrap()
            .is_some()
    );

    // Owner completes password reset.
    mint_reset_token(&state, user_id, "auth03-reset-token").await;
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/reset-password",
        None,
        Some(json!({ "token": "auth03-reset-token", "password": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reset-password: {body}");

    // All passkeys, active sessions, and pending registration challenge must be gone.
    let (session_status, _, _) = send(&app, "GET", "/auth/session", Some(&cookie), None).await;
    assert_eq!(
        session_status,
        StatusCode::UNAUTHORIZED,
        "reset_password must sweep live sessions before clearing passkeys"
    );
    assert!(
        state
            .repos
            .passkeys
            .find_by_user_id(user_id)
            .await
            .unwrap()
            .is_empty(),
        "reset_password must delete all passkeys"
    );
    assert!(
        state
            .repos
            .challenges
            .get_challenge(&format!("passkey_reg:{user_id}"))
            .await
            .unwrap()
            .is_none(),
        "reset_password must clear pending passkey_reg challenge"
    );

    // Subsequent non-discoverable login/begin fails (no passkeys).
    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // In-flight non-discoverable and discoverable logins BOTH fail with 401.
    let (status, headers, _) = send(
        &app,
        "POST",
        "/auth/passkey/login/finish",
        None,
        Some(json!({
            "challenge_id": non_disc_begin["challenge_id"],
            "credential": non_disc_assertion,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(session_cookie(&headers).is_none());

    let (status, headers, _) = send(
        &app,
        "POST",
        "/auth/passkey/login/finish",
        None,
        Some(json!({
            "challenge_id": disc_begin["challenge_id"],
            "credential": disc_assertion,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(session_cookie(&headers).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn change_password_clears_pending_passkey_registration_but_keeps_existing_passkeys() {
    let (app, _state, _events) = build_app(true).await;
    let email = "change-pw-pk@example.com";
    let (user_id, cookie) = register_and_login(&app, email).await;

    let mut existing_key = SoftEs256Authenticator::new(4, user_id);
    register_passkey(&app, &cookie, &existing_key, "existing-key").await;

    // Start a second passkey registration on the same session, then change password.
    let (status, _, ccr) = send(
        &app,
        "POST",
        "/auth/passkeys/register/begin",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/change-password",
        Some(&cookie),
        Some(json!({
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "change-password: {body}");

    // Pending registration started before change_password cannot finish afterwards.
    let second_key = SoftEs256Authenticator::new(5, user_id);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        Some(&cookie),
        Some(json!({
            "name": "stale-reg",
            "credential": second_key.attest(&ccr),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "stale register/finish: {body}"
    );
    assert_eq!(body["error"], "No pending registration");

    // Existing hardware passkey still authenticates after routine password change.
    let (status, _, begin) = send(
        &app,
        "POST",
        "/auth/passkey/login/begin",
        None,
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let assertion = existing_key.assert(&begin["options"]);
    let (status, headers, body) = send(
        &app,
        "POST",
        "/auth/passkey/login/finish",
        None,
        Some(json!({
            "challenge_id": begin["challenge_id"],
            "credential": assertion,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "existing passkey login: {body}");
    assert!(session_cookie(&headers).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_user_totp_and_backup_codes_regenerated_event() {
    let (app, state, events) = build_app(true).await;
    let email = "stepup-totp@example.com";
    let (user_id, cookie) = register_and_login(&app, email).await;

    // Before TOTP enrolment: 400.
    let err = verify_user_totp(&state, user_id, "123456")
        .await
        .expect_err("TOTP not enabled");
    assert_eq!(err.0, StatusCode::BAD_REQUEST);

    // Enrol TOTP.
    let (status, _, setup) = send(&app, "POST", "/auth/mfa/totp/setup", Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK, "totp setup: {setup}");
    let secret = setup["secret"].as_str().unwrap().to_string();
    let backup_code = setup["backup_codes"][0].as_str().unwrap().to_string();

    let confirm_code = totp_code_now(&secret, email);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/mfa/totp/confirm",
        Some(&cookie),
        Some(json!({ "code": confirm_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "totp confirm: {body}");

    // Backup code MUST NEVER be accepted by verify_user_totp.
    let err = verify_user_totp(&state, user_id, &backup_code)
        .await
        .expect_err("backup code rejected for step-up");
    assert_eq!(err.0, StatusCode::UNAUTHORIZED);

    // Regenerating backup codes emits BackupCodesRegenerated.
    let (status, _, regen) = send(
        &app,
        "POST",
        "/auth/mfa/backup-codes/regenerate",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "regenerate: {regen}");
    assert!(events.snapshot().iter().any(|e| matches!(
        e,
        AuthEvent::BackupCodesRegenerated { user_id: uid } if *uid == user_id
    )));

    // Live TOTP succeeds once (and clears the prior failure count), then replay is rejected.
    let live_code = totp_code_now(&secret, email);
    verify_user_totp(&state, user_id, &live_code)
        .await
        .expect("live TOTP accepted");

    let replay_err = verify_user_totp(&state, user_id, &live_code)
        .await
        .expect_err("replayed TOTP rejected");
    assert_eq!(replay_err.0, StatusCode::UNAUTHORIZED);

    // Same burnt code is also rejected on login /mfa/verify (shared replay store).
    let (status, _, login_body) = send(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pending_id = login_body["pending_session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/mfa/verify",
        None,
        Some(json!({ "pending_session_id": pending_id, "code": live_code })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "burnt step-up code cannot replay at login"
    );

    // Cross-challenge lockout is shared: 5 failures via /mfa/verify + 5 via
    // verify_user_totp trip the 10-failure per-user lockout (429 on BOTH).
    for _ in 0..5 {
        let (status, _, _) = send(
            &app,
            "POST",
            "/auth/mfa/verify",
            None,
            Some(json!({ "pending_session_id": pending_id, "code": "000000" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    for _ in 0..5 {
        let err = verify_user_totp(&state, user_id, "000000")
            .await
            .expect_err("wrong step-up code");
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
    }

    // 11th attempt via step-up -> 429 locked.
    let locked_err = verify_user_totp(&state, user_id, &live_code)
        .await
        .expect_err("locked out");
    assert_eq!(locked_err.0, StatusCode::TOO_MANY_REQUESTS);

    // Fresh login challenge -> /mfa/verify also returns 429 locked.
    let (status, _, login2) = send(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/mfa/verify",
        None,
        Some(json!({
            "pending_session_id": login2["pending_session_id"],
            "code": "111111",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_user_totp_fails_closed_with_503_without_cipher() {
    let (app, state, _events) = build_app(false).await;
    let (user_id, _cookie) = register_and_login(&app, "no-cipher@example.com").await;

    let err = verify_user_totp(&state, user_id, "123456")
        .await
        .expect_err("missing cipher must fail closed");
    assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err.1.0["error"], MFA_UNAVAILABLE_ERROR);
}

#[cfg(feature = "bearer")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookie_and_bearer_passkey_registration_binding_edges() {
    let (app, _state, _events) = build_app(true).await;
    let email = "cookie-vs-bearer@example.com";
    let (user_id, cookie) = register_and_login(&app, email).await;

    // Mint a bearer JWT for the same user (no session cookie).
    let (status, _, token_body) = send(
        &app,
        "POST",
        "/auth/token",
        None,
        Some(json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bearer token: {token_body}");
    let bearer = token_body["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    // 1. Cookie session begins registration -> Bearer caller (None) must NOT
    //    finish or DoS the cookie session's pending challenge.
    let (status, _, ccr) = send(
        &app,
        "POST",
        "/auth/passkeys/register/begin",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "cookie begin: {ccr}");

    let key_from_bearer = SoftEs256Authenticator::new(21, user_id);
    let (status, _, body) = send_with_auth(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        None,
        Some(&bearer),
        Some(json!({
            "name": "bearer-hijack",
            "credential": key_from_bearer.attest(&ccr),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "bearer finish against cookie-bound challenge: {body}"
    );
    assert_eq!(body["error"], "No pending registration");

    let key_from_cookie = SoftEs256Authenticator::new(22, user_id);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        Some(&cookie),
        Some(json!({
            "name": "cookie-key",
            "credential": key_from_cookie.attest(&ccr),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "cookie finish after blocked bearer hijack: {body}"
    );

    // 2. Bearer caller begins registration (None) -> cookie session (Some)
    //    must NOT finish or DoS it; Bearer caller finishes cleanly (None == None).
    let (status, _, ccr_bearer) = send_with_auth(
        &app,
        "POST",
        "/auth/passkeys/register/begin",
        None,
        Some(&bearer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bearer begin: {ccr_bearer}");

    let cookie_hijack = SoftEs256Authenticator::new(23, user_id);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        Some(&cookie),
        Some(json!({
            "name": "cookie-hijack",
            "credential": cookie_hijack.attest(&ccr_bearer),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "cookie finish against bearer challenge: {body}"
    );
    assert_eq!(body["error"], "No pending registration");

    let bearer_legit = SoftEs256Authenticator::new(24, user_id);
    let (status, _, body) = send_with_auth(
        &app,
        "POST",
        "/auth/passkeys/register/finish",
        None,
        Some(&bearer),
        Some(json!({
            "name": "bearer-key",
            "credential": bearer_legit.attest(&ccr_bearer),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "bearer finish succeeds (None == None): {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_user_totp_rejects_unverified_unsealable_and_login_replayed_codes() {
    let (app, state, _events) = build_app(true).await;
    let email = "stepup-edges@example.com";
    let (user_id, cookie) = register_and_login(&app, email).await;

    // 1. Setup TOTP without confirming: unverified secret must be treated as
    //    disabled (400) even when given a valid current code.
    let (status, _, setup) = send(&app, "POST", "/auth/mfa/totp/setup", Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK, "totp setup: {setup}");
    let secret = setup["secret"].as_str().unwrap().to_string();
    let unverified_code = totp_code_now(&secret, email);

    let err = verify_user_totp(&state, user_id, &unverified_code)
        .await
        .expect_err("unverified TOTP must return 400");
    assert_eq!(err.0, StatusCode::BAD_REQUEST);

    // Confirm TOTP.
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/mfa/totp/confirm",
        Some(&cookie),
        Some(json!({ "code": unverified_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "totp confirm: {body}");

    // 2. Reverse replay direction: burn live code on login `/mfa/verify`, then
    //    verify `verify_user_totp` rejects it with 401 AND does not charge the
    //    failure budget across repeated replays.
    let (status, _, login_body) = send(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pending_id = login_body["pending_session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let login_code = totp_code_now(&secret, email);
    let (status, _, body) = send(
        &app,
        "POST",
        "/auth/mfa/verify",
        None,
        Some(json!({ "pending_session_id": pending_id, "code": login_code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login mfa verify: {body}");

    for _ in 0..12 {
        let replay_err = verify_user_totp(&state, user_id, &login_code)
            .await
            .expect_err("login-burnt code must be rejected by step-up");
        assert_eq!(
            replay_err.0,
            StatusCode::UNAUTHORIZED,
            "replays must remain 401 and never trip the 429 guess lockout"
        );
    }

    // 3. Unsealable stored secret (plaintext without cipher envelope): must
    //    fail closed with 401 rather than falling back to plaintext.
    state
        .repos
        .totp
        .delete_for_user(user_id, None)
        .await
        .unwrap();
    state
        .repos
        .totp
        .create(yauth::domain::NewTotpSecret {
            id: Uuid::now_v7(),
            user_id,
            encrypted_secret: secret.clone(),
            verified: true,
            created_at: chrono::Utc::now().naive_utc(),
        })
        .await
        .unwrap();
    let fresh_or_current = totp_code_now(&secret, email);
    let unseal_err = verify_user_totp(&state, user_id, &fresh_or_current)
        .await
        .expect_err("unsealable plaintext secret must fail closed");
    assert_eq!(unseal_err.0, StatusCode::UNAUTHORIZED);
}
