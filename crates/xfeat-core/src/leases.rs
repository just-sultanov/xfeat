//! Distinct lease constants shared by server and worker tasks.
//!
//! Revision 7 (`R7-LEASE-01`) requires leader, run and claim leases to stay
//! distinct and to be evaluated against PostgreSQL time.

/// Unified Control Plane leader lease TTL.
pub const LEADER_LEASE_TTL_SECONDS: u64 = 15;
/// Leader heartbeat/renewal interval (shorter than the leader lease TTL).
pub const LEADER_LEASE_HEARTBEAT_SECONDS: u64 = 3;
/// Active worker run lease TTL.
pub const RUN_LEASE_TTL_SECONDS: u64 = 25;
/// Worker run lease heartbeat interval.
pub const RUN_LEASE_HEARTBEAT_SECONDS: u64 = 6;
/// Two-phase `ClaimRun` reservation TTL.
pub const CLAIM_TTL_SECONDS: u64 = 15;

const _: () = {
    assert!(LEADER_LEASE_HEARTBEAT_SECONDS < LEADER_LEASE_TTL_SECONDS);
    assert!(RUN_LEASE_HEARTBEAT_SECONDS < RUN_LEASE_TTL_SECONDS);
    assert!(LEADER_LEASE_TTL_SECONDS != RUN_LEASE_TTL_SECONDS);
    assert!(LEADER_LEASE_HEARTBEAT_SECONDS != RUN_LEASE_HEARTBEAT_SECONDS);
    assert!(CLAIM_TTL_SECONDS == 15);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leader_run_and_claim_lease_constants_are_distinct() {
        assert_eq!(LEADER_LEASE_TTL_SECONDS, 15);
        assert_eq!(LEADER_LEASE_HEARTBEAT_SECONDS, 3);
        assert_eq!(RUN_LEASE_TTL_SECONDS, 25);
        assert_eq!(RUN_LEASE_HEARTBEAT_SECONDS, 6);
        assert_eq!(CLAIM_TTL_SECONDS, 15);
        assert_ne!(LEADER_LEASE_TTL_SECONDS, RUN_LEASE_TTL_SECONDS);
        assert_ne!(LEADER_LEASE_HEARTBEAT_SECONDS, RUN_LEASE_HEARTBEAT_SECONDS);
        let leader_heartbeat = LEADER_LEASE_HEARTBEAT_SECONDS;
        let leader_ttl = LEADER_LEASE_TTL_SECONDS;
        let run_heartbeat = RUN_LEASE_HEARTBEAT_SECONDS;
        let run_ttl = RUN_LEASE_TTL_SECONDS;
        assert!(leader_heartbeat < leader_ttl);
        assert!(run_heartbeat < run_ttl);
    }
}
