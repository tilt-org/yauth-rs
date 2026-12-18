use sea_orm::prelude::*;
use sea_orm::sea_query::{Expr, Func};
use sea_orm::{ActiveModelTrait, DeleteMany, ExprTrait, QueryOrder, QuerySelect, Set, UpdateMany};
use uuid::Uuid;

#[cfg(feature = "email-password")]
use super::entities::passwords;
use super::entities::{sessions, users};
use super::{sea_conflict, sea_err};
use crate::domain;
use crate::repo::{RepoFuture, SessionRepository, UserRepository, sealed};

/// Single-statement conditional delete: `DELETE FROM yauth_users WHERE id = $1
/// AND email_verified = false`.
///
/// Built here so unit tests assert on the exact query `delete_if_unverified`
/// executes.
fn delete_if_unverified_query(id: Uuid) -> DeleteMany<users::Entity> {
    users::Entity::delete_many()
        .filter(users::Column::Id.eq(id))
        .filter(users::Column::EmailVerified.eq(false))
}

/// Single-statement conditional verification update: `UPDATE yauth_users SET
/// email_verified = true, updated_at = $now[, display_name = NULL] WHERE
/// id = $id AND email_verified = false`.
///
/// Built here so unit tests assert on the exact query
/// `mark_verified_if_unverified` executes.
fn mark_verified_if_unverified_query(
    id: Uuid,
    clear_display_name: bool,
    now: DateTimeWithTimeZone,
) -> UpdateMany<users::Entity> {
    let mut query = users::Entity::update_many()
        .col_expr(users::Column::EmailVerified, Expr::value(true))
        .col_expr(users::Column::UpdatedAt, Expr::value(now))
        .filter(users::Column::Id.eq(id))
        .filter(users::Column::EmailVerified.eq(false));
    if clear_display_name {
        query = query.col_expr(
            users::Column::DisplayName,
            Expr::value(Option::<String>::None),
        );
    }
    query
}

/// Single-statement existing-password replacement executed inside the same
/// transaction as [`mark_verified_if_unverified_query`]:
/// `UPDATE yauth_passwords SET password_hash = $1 WHERE user_id = $2`.
///
/// Built here so unit tests assert on the exact query executed.
#[cfg(feature = "email-password")]
fn replace_existing_password_query(
    user_id: Uuid,
    password_hash: String,
) -> UpdateMany<passwords::Entity> {
    passwords::Entity::update_many()
        .col_expr(passwords::Column::PasswordHash, Expr::value(password_hash))
        .filter(passwords::Column::UserId.eq(user_id))
}

pub(crate) struct SeaOrmUserRepo {
    db: DatabaseConnection,
}

impl SeaOrmUserRepo {
    pub(crate) fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

impl sealed::Sealed for SeaOrmUserRepo {}

impl UserRepository for SeaOrmUserRepo {
    fn find_by_id(&self, id: Uuid) -> RepoFuture<'_, Option<domain::User>> {
        Box::pin(async move {
            let row = users::Entity::find_by_id(id)
                .one(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(row.map(|m| m.into_domain()))
        })
    }

    fn find_by_email(&self, email: &str) -> RepoFuture<'_, Option<domain::User>> {
        let email = email.to_lowercase();
        Box::pin(async move {
            let row = users::Entity::find()
                .filter(Expr::expr(Func::lower(Expr::col(users::Column::Email))).eq(email))
                .one(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(row.map(|m| m.into_domain()))
        })
    }

    fn create(&self, input: domain::NewUser) -> RepoFuture<'_, domain::User> {
        Box::pin(async move {
            let model = users::ActiveModel {
                id: Set(input.id),
                email: Set(input.email),
                display_name: Set(input.display_name),
                email_verified: Set(input.email_verified),
                role: Set(input.role),
                banned: Set(input.banned),
                banned_reason: Set(input.banned_reason),
                banned_until: Set(super::opt_to_tz(input.banned_until)),
                suspended_at: Set(super::opt_to_tz(input.suspended_at)),
                suspended_reason: Set(input.suspended_reason),
                activates_at: Set(super::opt_to_tz(input.activates_at)),
                created_at: Set(super::to_tz(input.created_at)),
                updated_at: Set(super::to_tz(input.updated_at)),
            };
            let result = model.insert(&self.db).await.map_err(sea_conflict)?;
            Ok(result.into_domain())
        })
    }

    fn update(&self, id: Uuid, changes: domain::UpdateUser) -> RepoFuture<'_, domain::User> {
        Box::pin(async move {
            let existing = users::Entity::find_by_id(id)
                .one(&self.db)
                .await
                .map_err(sea_err)?
                .ok_or(crate::repo::RepoError::NotFound)?;

            let mut model: users::ActiveModel = existing.into();

            if let Some(email) = changes.email {
                model.email = Set(email);
            }
            if let Some(display_name) = changes.display_name {
                model.display_name = Set(display_name);
            }
            if let Some(email_verified) = changes.email_verified {
                model.email_verified = Set(email_verified);
            }
            if let Some(role) = changes.role {
                model.role = Set(role);
            }
            if let Some(banned) = changes.banned {
                model.banned = Set(banned);
            }
            if let Some(banned_reason) = changes.banned_reason {
                model.banned_reason = Set(banned_reason);
            }
            if let Some(banned_until) = changes.banned_until {
                model.banned_until = Set(super::opt_to_tz(banned_until));
            }
            if let Some(suspended_at) = changes.suspended_at {
                model.suspended_at = Set(super::opt_to_tz(suspended_at));
            }
            if let Some(suspended_reason) = changes.suspended_reason {
                model.suspended_reason = Set(suspended_reason);
            }
            if let Some(activates_at) = changes.activates_at {
                model.activates_at = Set(super::opt_to_tz(activates_at));
            }
            if let Some(updated_at) = changes.updated_at {
                model.updated_at = Set(super::to_tz(updated_at));
            }

            let result = model.update(&self.db).await.map_err(sea_err)?;
            Ok(result.into_domain())
        })
    }

    fn delete(&self, id: Uuid) -> RepoFuture<'_, ()> {
        Box::pin(async move {
            users::Entity::delete_by_id(id)
                .exec(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(())
        })
    }

    fn delete_if_unverified(&self, id: Uuid) -> RepoFuture<'_, bool> {
        Box::pin(async move {
            let result = delete_if_unverified_query(id)
                .exec(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(result.rows_affected > 0)
        })
    }

    fn mark_verified_if_unverified(
        &self,
        id: Uuid,
        clear_display_name: bool,
    ) -> RepoFuture<'_, bool> {
        Box::pin(async move {
            let now = chrono::Utc::now().fixed_offset();
            let result = mark_verified_if_unverified_query(id, clear_display_name, now)
                .exec(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(result.rows_affected > 0)
        })
    }

    #[cfg(feature = "email-password")]
    fn mark_verified_and_replace_password_if_unverified<'a>(
        &'a self,
        id: Uuid,
        clear_display_name: bool,
        replacement_password_hash: Option<String>,
        _passwords: &'a dyn crate::repo::PasswordRepository,
    ) -> RepoFuture<'a, bool> {
        Box::pin(async move {
            use sea_orm::TransactionTrait;

            let now = chrono::Utc::now().fixed_offset();
            let txn = self.db.begin().await.map_err(sea_err)?;
            let result = match mark_verified_if_unverified_query(id, clear_display_name, now)
                .exec(&txn)
                .await
            {
                Ok(result) => result,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(sea_err(e));
                }
            };
            if result.rows_affected == 0 {
                txn.rollback().await.map_err(sea_err)?;
                return Ok(false);
            }
            if let Some(password_hash) = replacement_password_hash
                && let Err(e) = replace_existing_password_query(id, password_hash)
                    .exec(&txn)
                    .await
            {
                let _ = txn.rollback().await;
                return Err(sea_err(e));
            }
            txn.commit().await.map_err(sea_err)?;
            Ok(true)
        })
    }

    fn any_exists(&self) -> RepoFuture<'_, bool> {
        Box::pin(async move {
            let count = users::Entity::find()
                .count(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(count > 0)
        })
    }

    fn list(
        &self,
        search: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> RepoFuture<'_, (Vec<domain::User>, i64)> {
        let search = search.map(|s| s.to_string());
        Box::pin(async move {
            let mut query = users::Entity::find();

            if let Some(ref s) = search {
                let pattern = format!("%{}%", s.to_lowercase());
                query = query
                    .filter(Expr::expr(Func::lower(Expr::col(users::Column::Email))).like(pattern));
            }

            let total = query.clone().count(&self.db).await.map_err(sea_err)? as i64;

            let rows = query
                .order_by_desc(users::Column::CreatedAt)
                .limit(Some(limit as u64))
                .offset(Some(offset as u64))
                .all(&self.db)
                .await
                .map_err(sea_err)?;

            Ok((rows.into_iter().map(|m| m.into_domain()).collect(), total))
        })
    }
}

// ── Session Repository ──

pub(crate) struct SeaOrmSessionRepo {
    db: DatabaseConnection,
}

impl SeaOrmSessionRepo {
    pub(crate) fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

impl sealed::Sealed for SeaOrmSessionRepo {}

impl SessionRepository for SeaOrmSessionRepo {
    fn find_by_id(&self, id: Uuid) -> RepoFuture<'_, Option<domain::Session>> {
        Box::pin(async move {
            let row = sessions::Entity::find_by_id(id)
                .one(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(row.map(|m| m.into_domain()))
        })
    }

    fn create(&self, input: domain::NewSession) -> RepoFuture<'_, ()> {
        Box::pin(async move {
            let model = sessions::ActiveModel {
                id: Set(input.id),
                user_id: Set(input.user_id),
                token_hash: Set(input.token_hash),
                ip_address: Set(input.ip_address),
                user_agent: Set(input.user_agent),
                expires_at: Set(super::to_tz(input.expires_at)),
                created_at: Set(super::to_tz(input.created_at)),
            };
            model.insert(&self.db).await.map_err(sea_err)?;
            Ok(())
        })
    }

    fn delete(&self, id: Uuid) -> RepoFuture<'_, ()> {
        Box::pin(async move {
            sessions::Entity::delete_by_id(id)
                .exec(&self.db)
                .await
                .map_err(sea_err)?;
            Ok(())
        })
    }

    fn list(&self, limit: i64, offset: i64) -> RepoFuture<'_, (Vec<domain::Session>, i64)> {
        Box::pin(async move {
            let total = sessions::Entity::find()
                .count(&self.db)
                .await
                .map_err(sea_err)? as i64;

            let rows = sessions::Entity::find()
                .order_by_desc(sessions::Column::CreatedAt)
                .limit(Some(limit as u64))
                .offset(Some(offset as u64))
                .all(&self.db)
                .await
                .map_err(sea_err)?;

            Ok((rows.into_iter().map(|m| m.into_domain()).collect(), total))
        })
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::QueryTrait;

    use super::*;

    #[test]
    fn delete_if_unverified_sql_gates_on_email_verified_false() {
        let id = Uuid::nil();
        let sql = delete_if_unverified_query(id)
            .build(sea_orm::DatabaseBackend::Postgres)
            .to_string();

        assert!(
            sql.starts_with(r#"DELETE FROM "yauth_users" WHERE "#),
            "{sql}"
        );
        assert!(sql.contains(r#""yauth_users"."id" ="#), "{sql}");
        assert!(
            sql.contains(r#""yauth_users"."email_verified" = FALSE"#),
            "delete must be gated on email_verified = false: {sql}"
        );
    }

    #[test]
    fn mark_verified_if_unverified_sql_gates_and_optionally_clears_display_name() {
        let id = Uuid::nil();
        let now = chrono::Utc::now().fixed_offset();

        let clear_sql = mark_verified_if_unverified_query(id, true, now)
            .build(sea_orm::DatabaseBackend::Postgres)
            .to_string();
        let (set_clause, predicate) = clear_sql.split_once(" WHERE ").expect("conditional update");
        assert!(
            set_clause.starts_with(r#"UPDATE "yauth_users" SET "#),
            "{clear_sql}"
        );
        assert!(
            set_clause.contains(r#""email_verified" = TRUE"#),
            "{clear_sql}"
        );
        assert!(
            set_clause.contains(r#""display_name" = NULL"#),
            "clear_display_name = true must NULL display_name: {clear_sql}"
        );
        assert!(
            predicate.contains(r#""email_verified" = FALSE"#),
            "update must be gated on email_verified = false: {clear_sql}"
        );

        let keep_sql = mark_verified_if_unverified_query(id, false, now)
            .build(sea_orm::DatabaseBackend::Postgres)
            .to_string();
        let (keep_set, keep_pred) = keep_sql.split_once(" WHERE ").expect("conditional update");
        assert!(
            !keep_set.contains("display_name"),
            "clear_display_name = false must not touch display_name: {keep_sql}"
        );
        assert!(
            keep_pred.contains(r#""email_verified" = FALSE"#),
            "update must be gated on email_verified = false: {keep_sql}"
        );
    }

    #[cfg(feature = "email-password")]
    #[test]
    fn replace_existing_password_sql_filters_by_user_id() {
        let id = Uuid::nil();
        let sql = replace_existing_password_query(id, "replacement_hash".to_string())
            .build(sea_orm::DatabaseBackend::Postgres)
            .to_string();
        let (set_clause, predicate) = sql.split_once(" WHERE ").expect("conditional update");
        assert!(
            set_clause.starts_with(r#"UPDATE "yauth_passwords" SET "#),
            "{sql}"
        );
        assert!(
            set_clause.contains(r#""password_hash" = 'replacement_hash'"#),
            "{sql}"
        );
        assert!(
            predicate.contains(r#""yauth_passwords"."user_id" ="#),
            "password update must be scoped by user_id: {sql}"
        );
    }
}
