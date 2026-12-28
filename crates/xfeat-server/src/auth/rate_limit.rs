//! Per-IP rate limiting and per-login exponential backoff / lockout.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct RateLimitPolicy {
    /// Attempts per IP inside `ip_window`.
    pub ip_max_attempts: u32,
    pub ip_window: Duration,
    /// Free failed attempts per login before exponential backoff starts.
    pub login_free_attempts: u32,
    pub login_base_backoff: Duration,
    pub login_max_backoff: Duration,
    /// Idle entries are dropped after this period.
    pub entry_ttl: Duration,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            ip_max_attempts: 20,
            ip_window: Duration::from_secs(60),
            login_free_attempts: 5,
            login_base_backoff: Duration::from_secs(1),
            login_max_backoff: Duration::from_secs(60),
            entry_ttl: Duration::from_secs(3600),
        }
    }
}

#[derive(Clone, Debug)]
struct IpBucket {
    attempts: VecDeque<Instant>,
}

#[derive(Clone, Debug)]
struct LoginBucket {
    failures: u32,
    last_failure: Option<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Default)]
struct RateLimitState {
    ip_buckets: HashMap<String, IpBucket>,
    login_buckets: HashMap<String, LoginBucket>,
}

#[derive(Debug)]
pub struct AuthRateLimiter {
    policy: RateLimitPolicy,
    state: Mutex<RateLimitState>,
}

impl AuthRateLimiter {
    pub fn new(policy: RateLimitPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(RateLimitState::default()),
        }
    }

    pub fn policy(&self) -> &RateLimitPolicy {
        &self.policy
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RateLimitState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn prune(&self, state: &mut RateLimitState, now: Instant) {
        let ttl = self.policy.entry_ttl;
        state
            .login_buckets
            .retain(|_, bucket| now.saturating_duration_since(bucket.last_seen) < ttl);
        state.ip_buckets.retain(|_, bucket| {
            bucket
                .attempts
                .back()
                .is_none_or(|last| now.saturating_duration_since(*last) < ttl)
        });
        if state.ip_buckets.len() > 4096 {
            state.ip_buckets.clear();
        }
        if state.login_buckets.len() > 4096 {
            state.login_buckets.clear();
        }
    }

    /// Checks and records one attempt for `ip`. Returns retry-after seconds
    /// when the sliding window is exhausted.
    pub fn check_and_record_ip(&self, ip: &str) -> Result<(), Duration> {
        let now = Instant::now();
        let mut state = self.lock();
        self.prune(&mut state, now);
        let window = self.policy.ip_window;
        let bucket = state
            .ip_buckets
            .entry(ip.to_string())
            .or_insert_with(|| IpBucket {
                attempts: VecDeque::new(),
            });
        while bucket
            .attempts
            .front()
            .is_some_and(|attempt| now.saturating_duration_since(*attempt) >= window)
        {
            bucket.attempts.pop_front();
        }
        if bucket.attempts.len() >= usize::try_from(self.policy.ip_max_attempts).unwrap_or(1) {
            let retry_after = bucket
                .attempts
                .front()
                .map(|first| window.saturating_sub(now.saturating_duration_since(*first)))
                .unwrap_or(window);
            return Err(retry_after);
        }
        bucket.attempts.push_back(now);
        Ok(())
    }

    /// Checks whether a login is currently in exponential backoff. Does not
    /// increment failures.
    pub fn check_login_backoff(&self, login_key: &str) -> Result<(), Duration> {
        let now = Instant::now();
        let mut state = self.lock();
        self.prune(&mut state, now);
        let Some(bucket) = state.login_buckets.get(login_key) else {
            return Ok(());
        };
        let Some(last_failure) = bucket.last_failure else {
            return Ok(());
        };
        if bucket.failures < self.policy.login_free_attempts {
            return Ok(());
        }
        let exponent = bucket
            .failures
            .saturating_sub(self.policy.login_free_attempts)
            .min(16);
        let factor = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
        let delay = self
            .policy
            .login_base_backoff
            .saturating_mul(factor)
            .min(self.policy.login_max_backoff);
        let elapsed = now.saturating_duration_since(last_failure);
        if elapsed < delay {
            Err(delay.saturating_sub(elapsed))
        } else {
            Ok(())
        }
    }

    pub fn record_login_failure(&self, login_key: &str) {
        let now = Instant::now();
        let mut state = self.lock();
        self.prune(&mut state, now);
        let bucket = state
            .login_buckets
            .entry(login_key.to_string())
            .or_insert_with(|| LoginBucket {
                failures: 0,
                last_failure: None,
                last_seen: now,
            });
        bucket.failures = bucket.failures.saturating_add(1);
        bucket.last_failure = Some(now);
        bucket.last_seen = now;
    }

    pub fn reset_login(&self, login_key: &str) {
        let mut state = self.lock();
        state.login_buckets.remove(login_key);
    }
}

fn retry_after_seconds(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    let seconds = (millis.saturating_add(999)) / 1000;
    u64::try_from(seconds).unwrap_or(u64::MAX).max(1)
}

impl AuthRateLimiter {
    pub fn retry_after_seconds(duration: Duration) -> u64 {
        retry_after_seconds(duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_login_backoff_is_exponential() {
        let limiter = AuthRateLimiter::new(RateLimitPolicy {
            login_free_attempts: 2,
            login_base_backoff: Duration::from_millis(100),
            login_max_backoff: Duration::from_millis(500),
            ..RateLimitPolicy::default()
        });
        limiter.record_login_failure("alice");
        assert!(limiter.check_login_backoff("alice").is_ok());
        limiter.record_login_failure("alice");
        let first = limiter.check_login_backoff("alice").err();
        assert!(first.is_some_and(|delay| delay <= Duration::from_millis(100)));
        limiter.record_login_failure("alice");
        let second = limiter.check_login_backoff("alice").err();
        assert!(second.is_some_and(|delay| delay > Duration::from_millis(100)));
        limiter.reset_login("alice");
        assert!(limiter.check_login_backoff("alice").is_ok());
    }

    #[test]
    fn ip_window_blocks_after_limit() {
        let limiter = AuthRateLimiter::new(RateLimitPolicy {
            ip_max_attempts: 2,
            ip_window: Duration::from_secs(60),
            ..RateLimitPolicy::default()
        });
        assert!(limiter.check_and_record_ip("127.0.0.1").is_ok());
        assert!(limiter.check_and_record_ip("127.0.0.1").is_ok());
        let retry = limiter.check_and_record_ip("127.0.0.1").err();
        assert!(retry.is_some_and(|duration| duration <= Duration::from_secs(60)));
        assert!(limiter.check_and_record_ip("127.0.0.2").is_ok());
    }
}
