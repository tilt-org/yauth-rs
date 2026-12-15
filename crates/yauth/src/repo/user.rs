use super::{RepoFuture, sealed};
use crate::domain;
use uuid::Uuid;

/// Repository for users and sessions.
///
/// # Invariants
///
/// - **`create`**: MUST reject duplicate emails (case-insensitive). Under concurrent
///   callers with the same email, exactly one succeeds, others return `RepoError::Conflict`.
///   This is a safety net for race conditions — OAuth and magic-link flows check
///   `find_by_email` first and only call `create` for genuinely new users.
/// - **`find_by_email`**: MUST be case-insensitive. This is the mechanism for account
///   linking: OAuth callback and magic-link verify look up by email first, and if a
///   user exists, they link/login to the existing account rather than creating a new one.
/// - **`delete`**: MUST cascade to all related entities (passwords, sessions, OAuth accounts,
///   passkeys, MFA secrets, API keys, etc.). Postgres does this via FK constraints;
///   other backends must implement it explicitly.
pub trait UserRepository: sealed::Sealed + Send + Sync {
    fn find_by_id(&self, id: Uuid) -> RepoFuture<'_, Option<domain::User>>;

    /// Case-insensitive email lookup.
    fn find_by_email(&self, email: &str) -> RepoFuture<'_, Option<domain::User>>;

    /// Returns `RepoError::Conflict` if email already exists (case-insensitive).
    fn create(&self, input: domain::NewUser) -> RepoFuture<'_, domain::User>;

    /// Update user fields. Returns the updated user.
    fn update(&self, id: Uuid, changes: domain::UpdateUser) -> RepoFuture<'_, domain::User>;

    /// Delete user and cascade to all related entities.
    fn delete(&self, id: Uuid) -> RepoFuture<'_, ()>;

    /// Atomically delete user `id` (cascading to all related entities) ONLY if
    /// `email_verified` is currently `false`.
    ///
    /// Returns `true` if the unverified row was deleted, or `false` if the
    /// user does not exist or has already verified their email. Used by
    /// duplicate unverified registration to close the TOCTOU window against a
    /// concurrent email verification.
    ///
    /// The default implementation performs a non-atomic read-then-delete so
    /// all backends keep compiling; backends that support single-statement
    /// conditional deletes (`SeaOrmUserRepo`, `InMemoryUserRepo`) override it.
    fn delete_if_unverified(&self, id: Uuid) -> RepoFuture<'_, bool> {
        Box::pin(async move {
            match self.find_by_id(id).await? {
                Some(user) if !user.email_verified => {
                    self.delete(id).await?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    /// Atomically transition user `id` from `email_verified = false` to
    /// `email_verified = true` (and clear `display_name` to `None` when
    /// `clear_display_name` is `true`).
    ///
    /// Returns `true` if this call performed the unverified-to-verified
    /// transition, or `false` if the user does not exist or was already
    /// verified. Used by magic-link verification and password reset so only
    /// the caller that first verifies an unverified account clears squatter
    /// credentials and display names without racing a concurrent verification.
    ///
    /// The default implementation performs a non-atomic read-then-update so
    /// all backends keep compiling; `SeaOrmUserRepo` and `InMemoryUserRepo`
    /// override it atomically.
    fn mark_verified_if_unverified(
        &self,
        id: Uuid,
        clear_display_name: bool,
    ) -> RepoFuture<'_, bool> {
        Box::pin(async move {
            match self.find_by_id(id).await? {
                Some(user) if !user.email_verified => {
                    let changes = domain::UpdateUser {
                        email_verified: Some(true),
                        display_name: if clear_display_name { Some(None) } else { None },
                        updated_at: Some(chrono::Utc::now().naive_utc()),
                        ..Default::default()
                    };
                    match self.update(id, changes).await {
                        Ok(_) => Ok(true),
                        Err(crate::repo::RepoError::NotFound) => Ok(false),
                        Err(e) => Err(e),
                    }
                }
                _ => Ok(false),
            }
        })
    }

    /// Atomically transition user `id` from `email_verified = false` to
    /// `email_verified = true` (clearing `display_name` when
    /// `clear_display_name` is `true`) and, when `replacement_password_hash`
    /// is `Some(hash)`, replace any existing password hash for `id` so no
    /// pre-verification password can survive or race with the verification
    /// flip (AUTH-01).
    ///
    /// Returns `true` if this call performed the unverified-to-verified
    /// transition, or `false` if the user does not exist or was already
    /// verified (in which case neither `display_name` nor the password hash is
    /// modified).
    ///
    /// - SeaORM backends (`SeaOrmUserRepo`) run both updates inside a single
    ///   database transaction so both commit together or both roll back.
    /// - `InMemoryUserRepo` performs both updates while holding the write
    ///   locks on `users` and `passwords` together.
    /// - The trait default writes the replacement password **before** flipping
    ///   `email_verified = true`, so a failure or concurrent login can never
    ///   expose a verified account with the pre-verification password active.
    #[cfg(feature = "email-password")]
    fn mark_verified_and_replace_password_if_unverified<'a>(
        &'a self,
        id: Uuid,
        clear_display_name: bool,
        replacement_password_hash: Option<String>,
        passwords: &'a dyn super::PasswordRepository,
    ) -> RepoFuture<'a, bool> {
        Box::pin(async move {
            let Some(user) = self.find_by_id(id).await? else {
                return Ok(false);
            };
            if user.email_verified {
                return Ok(false);
            }
            if let Some(password_hash) = replacement_password_hash
                && passwords.find_by_user_id(id).await?.is_some()
            {
                passwords
                    .upsert(domain::NewPassword {
                        user_id: id,
                        password_hash,
                    })
                    .await?;
            }
            self.mark_verified_if_unverified(id, clear_display_name)
                .await
        })
    }

    /// Check if any user exists (for auto-admin-first-user).
    fn any_exists(&self) -> RepoFuture<'_, bool>;

    /// Paginated user listing with optional search filter (case-insensitive).
    fn list(
        &self,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> RepoFuture<'_, (Vec<domain::User>, i64)>;
}

/// Repository for session management (admin operations).
///
/// Note: ephemeral session storage (create, validate, delete) is handled by
/// `SessionStore` in the stores module. This repository covers admin-level
/// session operations that query the persistent session table.
pub trait SessionRepository: sealed::Sealed + Send + Sync {
    fn find_by_id(&self, id: Uuid) -> RepoFuture<'_, Option<domain::Session>>;

    fn create(&self, input: domain::NewSession) -> RepoFuture<'_, ()>;

    fn delete(&self, id: Uuid) -> RepoFuture<'_, ()>;

    /// Paginated session listing for admin.
    fn list(&self, limit: i64, offset: i64) -> RepoFuture<'_, (Vec<domain::Session>, i64)>;
}

#[cfg(all(test, feature = "email-password"))]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use chrono::Utc;
    use uuid::Uuid;

    use super::*;
    use crate::repo::{PasswordRepository, RepoError};

    /// Minimal `UserRepository` that deliberately inherits the trait default
    /// for `mark_verified_and_replace_password_if_unverified` while recording
    /// mutation order.
    struct DefaultImplUserRepo {
        users: Arc<Mutex<HashMap<Uuid, domain::User>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl sealed::Sealed for DefaultImplUserRepo {}

    impl UserRepository for DefaultImplUserRepo {
        fn find_by_id(&self, id: Uuid) -> RepoFuture<'_, Option<domain::User>> {
            Box::pin(async move { Ok(self.users.lock().unwrap().get(&id).cloned()) })
        }

        fn find_by_email(&self, email: &str) -> RepoFuture<'_, Option<domain::User>> {
            let email = email.to_lowercase();
            Box::pin(async move {
                Ok(self
                    .users
                    .lock()
                    .unwrap()
                    .values()
                    .find(|u| u.email.to_lowercase() == email)
                    .cloned())
            })
        }

        fn create(&self, input: domain::NewUser) -> RepoFuture<'_, domain::User> {
            Box::pin(async move {
                let user = domain::User {
                    id: input.id,
                    email: input.email,
                    display_name: input.display_name,
                    email_verified: input.email_verified,
                    role: input.role,
                    banned: input.banned,
                    banned_reason: input.banned_reason,
                    banned_until: input.banned_until,
                    suspended_at: input.suspended_at,
                    suspended_reason: input.suspended_reason,
                    activates_at: input.activates_at,
                    created_at: input.created_at,
                    updated_at: input.updated_at,
                };
                self.users.lock().unwrap().insert(user.id, user.clone());
                Ok(user)
            })
        }

        fn update(&self, id: Uuid, changes: domain::UpdateUser) -> RepoFuture<'_, domain::User> {
            Box::pin(async move {
                self.events.lock().unwrap().push("user_update");
                let mut map = self.users.lock().unwrap();
                let user = map.get_mut(&id).ok_or(RepoError::NotFound)?;
                if let Some(verified) = changes.email_verified {
                    user.email_verified = verified;
                }
                if let Some(display_name) = changes.display_name {
                    user.display_name = display_name;
                }
                if let Some(updated_at) = changes.updated_at {
                    user.updated_at = updated_at;
                }
                Ok(user.clone())
            })
        }

        fn delete(&self, id: Uuid) -> RepoFuture<'_, ()> {
            Box::pin(async move {
                self.users.lock().unwrap().remove(&id);
                Ok(())
            })
        }

        fn any_exists(&self) -> RepoFuture<'_, bool> {
            Box::pin(async move { Ok(!self.users.lock().unwrap().is_empty()) })
        }

        fn list(
            &self,
            _search: Option<&str>,
            _limit: i64,
            _offset: i64,
        ) -> RepoFuture<'_, (Vec<domain::User>, i64)> {
            Box::pin(async move { Ok((Vec::new(), 0)) })
        }
    }

    struct RecordingPasswordRepo {
        passwords: Arc<Mutex<HashMap<Uuid, domain::Password>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
        fail_upsert: bool,
    }

    impl sealed::Sealed for RecordingPasswordRepo {}

    impl PasswordRepository for RecordingPasswordRepo {
        fn find_by_user_id(&self, user_id: Uuid) -> RepoFuture<'_, Option<domain::Password>> {
            Box::pin(async move { Ok(self.passwords.lock().unwrap().get(&user_id).cloned()) })
        }

        fn upsert(&self, input: domain::NewPassword) -> RepoFuture<'_, ()> {
            Box::pin(async move {
                self.events.lock().unwrap().push("password_upsert");
                if self.fail_upsert {
                    return Err(RepoError::Internal(
                        std::io::Error::other("injected password upsert failure").into(),
                    ));
                }
                self.passwords.lock().unwrap().insert(
                    input.user_id,
                    domain::Password {
                        user_id: input.user_id,
                        password_hash: input.password_hash,
                    },
                );
                Ok(())
            })
        }
    }

    fn sample_unverified_user(id: Uuid) -> domain::User {
        let now = Utc::now().naive_utc();
        domain::User {
            id,
            email: "squatted@example.com".to_string(),
            display_name: Some("SquatterName".to_string()),
            email_verified: false,
            role: "user".to_string(),
            banned: false,
            banned_reason: None,
            banned_until: None,
            suspended_at: None,
            suspended_reason: None,
            activates_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn default_mark_verified_and_replace_password_writes_password_before_flip() {
        let uid = Uuid::now_v7();
        let events = Arc::new(Mutex::new(Vec::new()));
        let user_repo = DefaultImplUserRepo {
            users: Arc::new(Mutex::new(HashMap::from([(
                uid,
                sample_unverified_user(uid),
            )]))),
            events: Arc::clone(&events),
        };
        let password_repo = RecordingPasswordRepo {
            passwords: Arc::new(Mutex::new(HashMap::from([(
                uid,
                domain::Password {
                    user_id: uid,
                    password_hash: "squatter_hash".to_string(),
                },
            )]))),
            events: Arc::clone(&events),
            fail_upsert: false,
        };

        let transitioned = user_repo
            .mark_verified_and_replace_password_if_unverified(
                uid,
                true,
                Some("dead_hash".to_string()),
                &password_repo,
            )
            .await
            .expect("default transition succeeds");
        assert!(transitioned);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["password_upsert", "user_update"],
            "trait default must overwrite password BEFORE setting email_verified = true"
        );
        let user = user_repo.find_by_id(uid).await.unwrap().unwrap();
        assert!(user.email_verified);
        assert_eq!(user.display_name, None);
        assert_eq!(
            password_repo
                .find_by_user_id(uid)
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            "dead_hash"
        );

        // Second call on now-verified user is a no-op and leaves the password untouched.
        let second = user_repo
            .mark_verified_and_replace_password_if_unverified(
                uid,
                true,
                Some("overwrite_verified".to_string()),
                &password_repo,
            )
            .await
            .expect("second call succeeds with false");
        assert!(!second);
        assert_eq!(
            password_repo
                .find_by_user_id(uid)
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            "dead_hash"
        );
    }

    #[tokio::test]
    async fn default_mark_verified_and_replace_password_fails_closed_on_password_error() {
        let uid = Uuid::now_v7();
        let events = Arc::new(Mutex::new(Vec::new()));
        let user_repo = DefaultImplUserRepo {
            users: Arc::new(Mutex::new(HashMap::from([(
                uid,
                sample_unverified_user(uid),
            )]))),
            events: Arc::clone(&events),
        };
        let password_repo = RecordingPasswordRepo {
            passwords: Arc::new(Mutex::new(HashMap::from([(
                uid,
                domain::Password {
                    user_id: uid,
                    password_hash: "squatter_hash".to_string(),
                },
            )]))),
            events: Arc::clone(&events),
            fail_upsert: true,
        };

        let err = user_repo
            .mark_verified_and_replace_password_if_unverified(
                uid,
                true,
                Some("dead_hash".to_string()),
                &password_repo,
            )
            .await
            .expect_err("password failure must propagate");
        assert!(err.to_string().contains("injected password upsert failure"));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["password_upsert"],
            "user_update must never run after password upsert fails"
        );
        let user = user_repo.find_by_id(uid).await.unwrap().unwrap();
        assert!(
            !user.email_verified,
            "account must remain unverified when password replacement fails"
        );
        assert_eq!(user.display_name.as_deref(), Some("SquatterName"));
        assert_eq!(
            password_repo
                .find_by_user_id(uid)
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            "squatter_hash"
        );
    }
}
