//! Argon2id hashing with a bounded semaphore pool and dummy verification.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;

use super::crypto::random_bytes;
use super::error::AuthError;

/// ADR-0019 minimum: at least 64 MiB memory, `t=3`, `p=1`.
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 1;

#[derive(Debug, Default)]
struct PasswordStats {
    active: AtomicUsize,
    max_active: AtomicUsize,
    dummy_verifications: AtomicUsize,
    hash_operations: AtomicUsize,
    verify_operations: AtomicUsize,
}

#[derive(Clone, Debug, Default)]
pub struct PasswordStatsSnapshot {
    pub max_concurrent: usize,
    pub dummy_verifications: usize,
    pub hash_operations: usize,
    pub verify_operations: usize,
}

impl PasswordStats {
    fn snapshot(&self) -> PasswordStatsSnapshot {
        PasswordStatsSnapshot {
            max_concurrent: self.max_active.load(Ordering::Relaxed),
            dummy_verifications: self.dummy_verifications.load(Ordering::Relaxed),
            hash_operations: self.hash_operations.load(Ordering::Relaxed),
            verify_operations: self.verify_operations.load(Ordering::Relaxed),
        }
    }
}

/// Bounded Argon2id worker pool. Each operation holds one semaphore permit
/// and runs on the blocking pool; a dummy hash is verified for unknown logins.
pub struct PasswordHasher {
    params: Params,
    semaphore: Arc<Semaphore>,
    dummy_hash: String,
    stats: Arc<PasswordStats>,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordHasher")
            .field("memory_kib", &ARGON2_MEMORY_KIB)
            .field("iterations", &ARGON2_ITERATIONS)
            .field("parallelism", &ARGON2_PARALLELISM)
            .field("max_concurrent", &self.semaphore.available_permits())
            .finish()
    }
}

impl PasswordHasher {
    pub fn new(max_concurrent: usize) -> Result<Self, AuthError> {
        let params = Params::new(
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
            None,
        )
        .map_err(|error| AuthError::internal(format!("invalid Argon2 params: {error}")))?;
        let dummy_salt = SaltString::encode_b64(&random_bytes(16)?)
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        let dummy_hash = argon
            .hash_password(b"xfeat-dummy-verification-password", &dummy_salt)
            .map_err(|error| AuthError::internal(error.to_string()))?
            .to_string();
        Ok(Self {
            params,
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            dummy_hash,
            stats: Arc::new(PasswordStats::default()),
        })
    }

    pub fn stats(&self) -> PasswordStatsSnapshot {
        self.stats.snapshot()
    }

    async fn with_permit<T, F>(&self, operation: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, AuthError> + Send + 'static,
    {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|error| AuthError::internal(error.to_string()))?;
        let active = self.stats.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.stats.max_active.fetch_max(active, Ordering::SeqCst);
        let stats = Arc::clone(&self.stats);
        let result = tokio::task::spawn_blocking(move || {
            let result = operation();
            stats.active.fetch_sub(1, Ordering::SeqCst);
            result
        })
        .await;
        drop(permit);
        match result {
            Ok(value) => value,
            Err(error) => Err(AuthError::internal(error.to_string())),
        }
    }

    pub async fn hash_password(&self, password: String) -> Result<String, AuthError> {
        if password.is_empty() {
            return Err(AuthError::validation("password must not be empty"));
        }
        let params = self.params.clone();
        self.stats.hash_operations.fetch_add(1, Ordering::Relaxed);
        self.with_permit(move || {
            let salt_bytes = random_bytes(16)?;
            let salt = SaltString::encode_b64(&salt_bytes)
                .map_err(|error| AuthError::internal(error.to_string()))?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let hash = argon
                .hash_password(password.as_bytes(), &salt)
                .map_err(|error| AuthError::internal(error.to_string()))?;
            Ok(hash.to_string())
        })
        .await
    }

    pub async fn verify_password(
        &self,
        password: String,
        password_hash: String,
    ) -> Result<bool, AuthError> {
        let params = self.params.clone();
        self.stats.verify_operations.fetch_add(1, Ordering::Relaxed);
        self.with_permit(move || {
            let parsed = PasswordHash::new(&password_hash)
                .map_err(|error| AuthError::internal(error.to_string()))?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            Ok(argon.verify_password(password.as_bytes(), &parsed).is_ok())
        })
        .await
    }

    pub async fn verify_dummy(&self, password: String) -> Result<(), AuthError> {
        self.stats
            .dummy_verifications
            .fetch_add(1, Ordering::Relaxed);
        let dummy_hash = self.dummy_hash.clone();
        let _ = self.verify_password(password, dummy_hash).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn argon2id_hash_verifies_and_uses_minimum_params() -> Result<(), AuthError> {
        let hasher = PasswordHasher::new(1)?;
        let hash = hasher
            .hash_password("correct horse battery staple".to_string())
            .await?;
        assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(
            hasher
                .verify_password("correct horse battery staple".to_string(), hash.clone())
                .await?
        );
        assert!(
            !hasher
                .verify_password("wrong password".to_string(), hash)
                .await?
        );
        hasher.verify_dummy("unknown".to_string()).await?;
        assert_eq!(hasher.stats().dummy_verifications, 1);
        Ok(())
    }
}
