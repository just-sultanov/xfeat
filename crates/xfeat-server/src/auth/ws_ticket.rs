//! One-time WebSocket tickets (`POST /v1/ws-tickets`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use xfeat_core::UserId;

use super::crypto::{random_token, sha256_hex};
use super::error::AuthError;

#[derive(Clone, Debug)]
struct TicketEntry {
    user_id: UserId,
    expires_at: Instant,
}

#[derive(Debug)]
pub struct IssuedWsTicket {
    pub ticket: String,
    pub expires_at: DateTime<Utc>,
    pub expires_in_seconds: u64,
}

/// In-memory single-use ticket store. Tickets are stored only as SHA-256
/// hashes; redemption removes the entry atomically under the mutex.
#[derive(Debug)]
pub struct WsTicketStore {
    ttl: Duration,
    entries: Mutex<HashMap<String, TicketEntry>>,
}

impl WsTicketStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn issue(&self, user_id: UserId) -> Result<IssuedWsTicket, AuthError> {
        let ticket = random_token()?;
        let key = sha256_hex(ticket.as_bytes());
        let now = Instant::now();
        let expires_at_wall = Utc::now()
            + chrono::Duration::from_std(self.ttl)
                .map_err(|error| AuthError::internal(error.to_string()))?;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, entry| entry.expires_at > now);
        if entries.len() >= 4096 {
            entries.clear();
        }
        entries.insert(
            key,
            TicketEntry {
                user_id,
                expires_at: now + self.ttl,
            },
        );
        Ok(IssuedWsTicket {
            ticket,
            expires_at: expires_at_wall,
            expires_in_seconds: self.ttl.as_secs(),
        })
    }

    /// Single-use redemption: valid tickets are removed and returned exactly once.
    pub fn redeem(&self, ticket: &str) -> Option<UserId> {
        if ticket.is_empty() {
            return None;
        }
        let key = sha256_hex(ticket.as_bytes());
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, entry| entry.expires_at > now);
        entries.remove(&key).map(|entry| entry.user_id)
    }

    pub fn active_count(&self) -> usize {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, entry| entry.expires_at > now);
        entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_is_single_use_and_hash_only() -> Result<(), AuthError> {
        let store = WsTicketStore::new(Duration::from_secs(30));
        let user_id = UserId::generate();
        let issued = store.issue(user_id)?;
        assert_eq!(store.active_count(), 1);
        let raw_key = sha256_hex(issued.ticket.as_bytes());
        {
            let entries = store.entries.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(entries.contains_key(&raw_key));
            assert!(!entries.keys().any(|key| key == &issued.ticket));
        }
        assert_eq!(store.redeem(&issued.ticket), Some(user_id));
        assert_eq!(store.redeem(&issued.ticket), None);
        assert_eq!(store.active_count(), 0);
        Ok(())
    }

    #[test]
    fn expired_ticket_is_rejected() -> Result<(), AuthError> {
        let store = WsTicketStore::new(Duration::from_millis(1));
        let issued = store.issue(UserId::generate())?;
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(store.redeem(&issued.ticket), None);
        Ok(())
    }
}
