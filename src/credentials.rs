use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand::rngs::OsRng;
use server_runtime::Fault;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;

pub(super) fn token_hash(token: &[u8]) -> Result<Vec<u8>, Fault> {
    if token.len() != 32 {
        return Err(Fault::Unauthenticated);
    }
    Ok(Sha256::digest(token).to_vec())
}

// Keep the permit in the worker even if the request times out while hashing.
async fn worker<T: Send + 'static>(
    slots: &Arc<Semaphore>,
    f: impl FnOnce() -> Result<T, Fault> + Send + 'static,
) -> Result<T, Fault> {
    let permit = slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Fault::Limited(2))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| Fault::Unavailable)?
}

pub(super) async fn hash(slots: &Arc<Semaphore>, secret: String) -> Result<String, Fault> {
    worker(slots, move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(secret.as_bytes(), &salt)
            .map(|phc| phc.to_string())
            .map_err(|_| Fault::Unavailable)
    })
    .await
}

pub(super) async fn matches(
    slots: &Arc<Semaphore>,
    secret: String,
    encoded: String,
) -> Result<bool, Fault> {
    worker(slots, move || {
        let phc = PasswordHash::new(&encoded).map_err(|_| Fault::Unavailable)?;
        Ok(Argon2::default()
            .verify_password(secret.as_bytes(), &phc)
            .is_ok())
    })
    .await
}
