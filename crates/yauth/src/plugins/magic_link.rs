use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header::SET_COOKIE},
    response::IntoResponse,
    routing::post,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::rate_limit::{
    check_mail_rate_limit, check_recipient_mail_budget, mail_budget_key,
};
use crate::auth::session::session_set_cookie;
use crate::auth::{crypto, session};
use crate::config::MagicLinkConfig;
use crate::error::{ApiError, api_err};
use crate::plugin::{AuthEvent, PluginContext, YAuthPlugin};
use crate::state::YAuthState;

pub struct MagicLinkPlugin;

impl MagicLinkPlugin {
    pub fn new(_config: MagicLinkConfig) -> Self {
        Self
    }
}

impl YAuthPlugin for MagicLinkPlugin {
    fn name(&self) -> &'static str {
        "magic-link"
    }

    fn public_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        Some(
            Router::new()
                .route("/magic-link/send", post(send_magic_link))
                .route("/magic-link/verify", post(verify_magic_link)),
        )
    }

    fn protected_routes(&self, _ctx: &PluginContext) -> Option<Router<YAuthState>> {
        None
    }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MagicLinkSendRequest {
    pub email: String,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MagicLinkVerifyRequest {
    pub token: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MagicLinkMessageResponse {
    pub message: String,
}

// ---------------------------------------------------------------------------
// POST /magic-link/send
// ---------------------------------------------------------------------------

async fn send_magic_link(
    State(state): State<YAuthState>,
    Json(input): Json<MagicLinkSendRequest>,
) -> Result<Json<MagicLinkMessageResponse>, ApiError> {
    let email = crate::auth::input::sanitize(&input.email).to_lowercase();

    check_mail_rate_limit(&state, &mail_budget_key("magic-link", &email), 10, 60).await?;

    if email.is_empty() || !email.contains('@') {
        return Err(api_err(StatusCode::BAD_REQUEST, "Valid email is required"));
    }

    check_recipient_mail_budget(&state, &email).await?;

    let success_msg = Json(MagicLinkMessageResponse {
        message: "If an account exists with that email, a magic link has been sent.".to_string(),
    });

    let ml_config = &state.magic_link_config;

    let user_opt = state.repos.users.find_by_email(&email).await.map_err(|e| {
        crate::otel::record_error("db_error", &e);
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;

    if user_opt.is_none() && (!ml_config.allow_signup || !state.config.allow_signups) {
        crate::otel::add_event(
            "magic_link_no_user",
            #[cfg(feature = "telemetry")]
            vec![opentelemetry::KeyValue::new("user.email", email.clone())],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Ok(success_msg);
    }

    if let Some(ref u) = user_opt
        && u.banned
    {
        crate::otel::add_event(
            "magic_link_banned_user",
            #[cfg(feature = "telemetry")]
            vec![opentelemetry::KeyValue::new("user.email", email.clone())],
            #[cfg(not(feature = "telemetry"))]
            vec![],
        );
        return Ok(success_msg);
    }

    // Delete old unused magic links
    let _ = state
        .repos
        .magic_links
        .delete_unused_for_email(&email)
        .await;

    let token = crypto::generate_token();
    let token_hash = crypto::hash_token(&token);
    let expires_at = (chrono::Utc::now()
        + chrono::Duration::seconds(ml_config.link_ttl.as_secs() as i64))
    .naive_utc();

    let new_link = crate::domain::NewMagicLink {
        id: Uuid::now_v7(),
        email: email.clone(),
        token_hash,
        expires_at,
        created_at: chrono::Utc::now().naive_utc(),
    };

    state
        .repos
        .magic_links
        .create(new_link)
        .await
        .map_err(|e| {
            crate::otel::record_error("magic_link_create_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    if let Some(ref email_service) = state.email_service
        && let Err(e) = email_service.send_magic_link_email(&email, &token).await
    {
        crate::otel::record_error("send_magic_link_email_failed", &e);
    }

    state.emit_event(&AuthEvent::MagicLinkSent {
        email: email.clone(),
    });
    crate::otel::add_event(
        "magic_link_sent",
        #[cfg(feature = "telemetry")]
        vec![opentelemetry::KeyValue::new("user.email", email.clone())],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );

    Ok(success_msg)
}

// ---------------------------------------------------------------------------
// POST /magic-link/verify
// ---------------------------------------------------------------------------

async fn verify_magic_link(
    State(state): State<YAuthState>,
    Json(input): Json<MagicLinkVerifyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let token = input.token.trim();
    if token.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Token is required"));
    }

    let token_hash = crypto::hash_token(token);

    let ml = state
        .repos
        .magic_links
        .find_unused_by_token_hash(&token_hash)
        .await
        .map_err(|e| {
            crate::otel::record_error("db_error", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Invalid or expired magic link"))?;

    let now_naive = chrono::Utc::now().naive_utc();
    if ml.expires_at < now_naive {
        let _ = state.repos.magic_links.delete(ml.id).await;
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Magic link has expired. Please request a new one.",
        ));
    }

    // Mark as used
    let ml_id = ml.id;
    state
        .repos
        .magic_links
        .mark_used(ml_id)
        .await
        .map_err(|e| {
            crate::otel::record_error("magic_link_mark_used_failed", &e);
            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let email = &ml.email;
    let ml_config = &state.magic_link_config;

    let user_opt = state.repos.users.find_by_email(email).await.map_err(|e| {
        crate::otel::record_error("db_error", &e);
        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;

    let (mut user_model, is_new_user) = match user_opt {
        Some(u) => {
            if u.banned {
                crate::otel::add_event(
                    "magic_link_verify_banned_user",
                    #[cfg(feature = "telemetry")]
                    vec![opentelemetry::KeyValue::new(
                        "user.email",
                        email.to_string(),
                    )],
                    #[cfg(not(feature = "telemetry"))]
                    vec![],
                );
                return Err(api_err(StatusCode::FORBIDDEN, "Account suspended"));
            }
            // Suspended (offboarded) or staged (scheduled start) users cannot
            // complete a magic-link login.
            if !u.can_authenticate(chrono::Utc::now().naive_utc()) {
                crate::otel::add_event(
                    "magic_link_verify_inactive_user",
                    #[cfg(feature = "telemetry")]
                    vec![opentelemetry::KeyValue::new(
                        "user.email",
                        email.to_string(),
                    )],
                    #[cfg(not(feature = "telemetry"))]
                    vec![],
                );
                return Err(api_err(StatusCode::FORBIDDEN, "Account is not active"));
            }
            (u, false)
        }
        None => {
            if !ml_config.allow_signup || !state.config.allow_signups {
                return Err(api_err(
                    StatusCode::FORBIDDEN,
                    "Account does not exist. Registration is disabled.",
                ));
            }

            let user_id = Uuid::now_v7();
            let role = if state.should_auto_admin().await {
                crate::otel::add_event(
                    "register_auto_admin",
                    #[cfg(feature = "telemetry")]
                    vec![opentelemetry::KeyValue::new(
                        "user.email",
                        email.to_string(),
                    )],
                    #[cfg(not(feature = "telemetry"))]
                    vec![],
                );
                "admin".to_string()
            } else {
                ml_config
                    .default_role
                    .as_deref()
                    .unwrap_or("user")
                    .to_string()
            };

            let now = chrono::Utc::now().naive_utc();
            let new_user = crate::domain::NewUser {
                id: user_id,
                email: email.clone(),
                display_name: None,
                email_verified: true,
                role: role.clone(),
                banned: false,
                banned_reason: None,
                banned_until: None,
                suspended_at: None,
                suspended_reason: None,
                activates_at: None,
                created_at: now,
                updated_at: now,
            };

            let created_user = state.repos.users.create(new_user).await.map_err(|e| {
                crate::otel::record_error("magic_link_user_create_failed", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

            crate::otel::add_event(
                "magic_link_user_created",
                #[cfg(feature = "telemetry")]
                vec![
                    opentelemetry::KeyValue::new("user.email", email.to_string()),
                    opentelemetry::KeyValue::new("user.id", user_id.to_string()),
                ],
                #[cfg(not(feature = "telemetry"))]
                vec![],
            );
            state.emit_event(&AuthEvent::UserRegistered {
                user_id,
                email: email.clone(),
            });

            (created_user, true)
        }
    };

    if !user_model.email_verified {
        // Security audit AUTH-01 (account pre-hijacking): if a squatter
        // pre-registered this unverified address with an attacker-chosen
        // password or display name and the real owner later proves inbox
        // ownership via magic link, none of the squatter's state may survive
        // into the verified account. Pre-hash a random replacement secret if a
        // password exists, then atomically transition `email_verified = false`
        // -> `true`, clear `display_name`, and replace the password hash in a
        // single transaction (or password-first in the trait default) so a
        // concurrent login or failure can never observe a verified account
        // paired with the pre-verification password.
        #[cfg(feature = "email-password")]
        let replacement_hash = {
            let existing_pwd = state
                .repos
                .passwords
                .find_by_user_id(user_model.id)
                .await
                .map_err(|e| {
                    crate::otel::record_error("magic_link_password_check_failed", &e);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                })?;
            if existing_pwd.is_some() {
                let unguessable = crypto::generate_token();
                Some(
                    crate::auth::password::hash_password(&unguessable)
                        .await
                        .map_err(|e| {
                            crate::otel::record_error(
                                "magic_link_password_invalidate_hash_failed",
                                &e,
                            );
                            api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                        })?,
                )
            } else {
                None
            }
        };

        #[cfg(feature = "email-password")]
        let transitioned = state
            .repos
            .users
            .mark_verified_and_replace_password_if_unverified(
                user_model.id,
                true,
                replacement_hash,
                &*state.repos.passwords,
            )
            .await
            .map_err(|e| {
                crate::otel::record_error("user_email_verified_update_failed", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

        #[cfg(not(feature = "email-password"))]
        let transitioned = state
            .repos
            .users
            .mark_verified_if_unverified(user_model.id, true)
            .await
            .map_err(|e| {
                crate::otel::record_error("user_email_verified_update_failed", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

        if transitioned {
            user_model.email_verified = true;
            user_model.display_name = None;

            #[cfg(feature = "email-password")]
            {
                state
                    .repos
                    .email_verifications
                    .delete_all_for_user(user_model.id)
                    .await
                    .map_err(|e| {
                        crate::otel::record_error("magic_link_verifications_delete_failed", &e);
                        api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                    })?;
            }
        } else {
            // Either another request verified this user concurrently or a
            // concurrent duplicate unverified registration deleted the row.
            // Refresh if verified; reject cleanly if deleted.
            match state
                .repos
                .users
                .find_by_id(user_model.id)
                .await
                .map_err(|e| {
                    crate::otel::record_error("db_error", &e);
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
                })? {
                Some(refreshed) => {
                    user_model = refreshed;
                }
                None => {
                    return Err(api_err(
                        StatusCode::BAD_REQUEST,
                        "Invalid or expired magic link",
                    ));
                }
            }
        }
    }

    let (session_token, _session_id) =
        session::create_session(&state, user_model.id, None, None, state.config.session_ttl)
            .await
            .map_err(|e| {
                crate::otel::record_error("session_create_failed", &e);
                api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
            })?;

    state.emit_event(&AuthEvent::MagicLinkVerified {
        user_id: user_model.id,
        is_new_user,
    });
    state.emit_event(&AuthEvent::LoginSucceeded {
        user_id: user_model.id,
        method: "magic-link".to_string(),
    });

    crate::otel::add_event(
        "magic_link_verified",
        #[cfg(feature = "telemetry")]
        vec![
            opentelemetry::KeyValue::new("user.email", email.to_string()),
            opentelemetry::KeyValue::new("user.id", user_model.id.to_string()),
            opentelemetry::KeyValue::new("is_new_user", is_new_user),
            opentelemetry::KeyValue::new("magic_link.id", ml_id.to_string()),
        ],
        #[cfg(not(feature = "telemetry"))]
        vec![],
    );

    Ok((
        [(
            SET_COOKIE,
            session_set_cookie(&state, &session_token, state.config.session_ttl),
        )],
        Json(serde_json::json!({
            "user_id": user_model.id.to_string(),
            "email": user_model.email,
            "display_name": user_model.display_name,
            "email_verified": true,
            "is_new_user": is_new_user,
        })),
    ))
}
