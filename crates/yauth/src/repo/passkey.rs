use super::{RepoFuture, sealed};
use crate::domain;
use uuid::Uuid;

/// Repository for WebAuthn credentials.
///
/// # Invariants
///
/// - **Uniqueness**: credential IDs must be unique per user.
pub trait PasskeyRepository: sealed::Sealed + Send + Sync {
    fn find_by_user_id(&self, user_id: Uuid) -> RepoFuture<'_, Vec<domain::WebauthnCredential>>;

    fn find_by_id_and_user(
        &self,
        id: Uuid,
        user_id: Uuid,
    ) -> RepoFuture<'_, Option<domain::WebauthnCredential>>;

    fn create(&self, input: domain::NewWebauthnCredential) -> RepoFuture<'_, ()>;

    fn update_last_used(&self, user_id: Uuid) -> RepoFuture<'_, ()>;

    /// Persist an updated serialized WebAuthn credential (sign counter and
    /// authenticator flags) and refresh `last_used_at` for that credential
    /// row (security audit AUTH-10).
    fn update_credential(&self, _id: Uuid, _credential: serde_json::Value) -> RepoFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, id: Uuid) -> RepoFuture<'_, ()>;

    /// Delete all WebAuthn credentials belonging to `user_id` (security audit
    /// AUTH-03).
    ///
    /// The default implementation lists and deletes each row individually so
    /// backends that have not yet overridden it keep working; production
    /// backends (`SeaOrmPasskeyRepo`, `InMemoryPasskeyRepo`) override this with
    /// a single-statement / lock-held delete.
    fn delete_all_for_user(&self, user_id: Uuid) -> RepoFuture<'_, ()> {
        Box::pin(async move {
            let creds = self.find_by_user_id(user_id).await?;
            for cred in creds {
                self.delete(cred.id).await?;
            }
            Ok(())
        })
    }
}
