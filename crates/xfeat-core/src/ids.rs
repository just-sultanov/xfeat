//! UUIDv7 newtype identifiers with strict separation of identity domains.
//!
//! `UserId` is the global PostgreSQL IAM/operational identifier (`users.id`)
//! and `OrganizationMemberId` is the opaque per-organization XTDB/audit/queue
//! identifier (`organization_user_profiles.organization_member_id`). They are
//! distinct Rust types with no cross-conversion; mapping happens only at the
//! `xfeat-server` boundary.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::error::AppError;

macro_rules! uuid_v7_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a new UUIDv7 identifier.
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }

            /// Wraps an existing UUIDv7 value, rejecting other UUID versions.
            pub fn from_uuid(value: Uuid) -> Result<Self, AppError> {
                if value.get_version_num() == 7 {
                    Ok(Self(value))
                } else {
                    Err(AppError::validation(concat!(
                        stringify!($name),
                        " requires a UUIDv7 value"
                    )))
                }
            }

            pub fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl TryFrom<Uuid> for $name {
            type Error = AppError;

            fn try_from(value: Uuid) -> Result<Self, Self::Error> {
                Self::from_uuid(value)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}({})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}", self.0)
            }
        }

        impl FromStr for $name {
            type Err = AppError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                let uuid = Uuid::parse_str(value).map_err(|_| {
                    AppError::validation(concat!("invalid UUID for ", stringify!($name)))
                })?;
                Self::from_uuid(uuid)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                value.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

uuid_v7_id!(
    OrganizationId,
    "Organization identifier (`organizations.id`)."
);
uuid_v7_id!(ProjectId, "Project identifier.");
uuid_v7_id!(TaskId, "Task identifier.");
uuid_v7_id!(RunId, "Run identifier.");
uuid_v7_id!(AgentId, "Agent profile identifier.");
uuid_v7_id!(TeamId, "Team identifier.");
uuid_v7_id!(NodeId, "Worker node identifier (`worker_nodes.id`).");
uuid_v7_id!(RepositoryId, "Repository identifier.");
uuid_v7_id!(SecretId, "Secret identifier (`secrets.id`).");
uuid_v7_id!(
    ChangeSetId,
    "Multi-repository change set identifier (`change_sets._id`)."
);
uuid_v7_id!(ApprovalId, "Approval identifier (`approvals._id`).");
uuid_v7_id!(TransitionId, "Run transition journal identifier.");
uuid_v7_id!(
    UserId,
    "Global PostgreSQL IAM identifier (`users.id`); valid only in PostgreSQL IAM/operational tables."
);
uuid_v7_id!(
    OrganizationMemberId,
    "Opaque per-organization identifier (`organization_user_profiles.organization_member_id`); used in the XTDB domain, `audit_events` and `run_queue`."
);

#[cfg(test)]
mod tests {
    use std::any::TypeId;

    use super::*;

    #[test]
    fn generated_identifiers_are_uuidv7() {
        let value = OrganizationId::generate();
        assert_eq!(value.as_uuid().get_version_num(), 7);
        assert_eq!(value.to_string().len(), 36);
    }

    #[test]
    fn identifiers_enforce_uuidv7_and_roundtrip_serde() {
        let run_id = RunId::generate();
        let json = serde_json::to_string(&run_id);
        let Ok(json) = json else {
            panic!("run identifier should serialize");
        };
        let decoded: Result<RunId, _> = serde_json::from_str(&json);
        let Ok(decoded) = decoded else {
            panic!("run identifier should deserialize");
        };
        assert_eq!(decoded, run_id);

        let uuid_v7 = Uuid::from_u128(0x0193_f1a0_0000_7000_8000_0000_0000_0002);
        let from_uuid = ProjectId::from_uuid(uuid_v7);
        let try_from = ProjectId::try_from(uuid_v7);
        let Ok(from_uuid) = from_uuid else {
            panic!("UUIDv7 should convert through from_uuid");
        };
        let Ok(try_from) = try_from else {
            panic!("UUIDv7 should convert through TryFrom");
        };
        assert_eq!(try_from, from_uuid);

        let uuid_v4 = Uuid::from_u128(0x0193_f1a0_0000_4000_8000_0000_0000_0001);
        let from_uuid_v4 = ProjectId::from_uuid(uuid_v4);
        let Err(from_uuid_v4) = from_uuid_v4 else {
            panic!("UUIDv4 should be rejected by from_uuid");
        };
        assert_eq!(from_uuid_v4.code(), "VALIDATION_FAILED");
        assert_eq!(from_uuid_v4.message(), "ProjectId requires a UUIDv7 value");
        let try_from_v4 = ProjectId::try_from(uuid_v4);
        let Err(try_from_v4) = try_from_v4 else {
            panic!("UUIDv4 should be rejected by TryFrom");
        };
        assert_eq!(try_from_v4.code(), "VALIDATION_FAILED");
        assert_eq!(try_from_v4.message(), "ProjectId requires a UUIDv7 value");
        let try_from_nil = ProjectId::try_from(Uuid::nil());
        let Err(try_from_nil) = try_from_nil else {
            panic!("nil UUID should be rejected by TryFrom");
        };
        assert_eq!(try_from_nil.code(), "VALIDATION_FAILED");
        assert_eq!(try_from_nil.message(), "ProjectId requires a UUIDv7 value");
        assert!("not-a-uuid".parse::<ProjectId>().is_err());
    }

    #[test]
    fn identity_domains_are_distinct_rust_types() {
        assert_ne!(TypeId::of::<UserId>(), TypeId::of::<OrganizationMemberId>());

        fn accepts_user_id(_: UserId) {}
        fn accepts_organization_member_id(_: OrganizationMemberId) {}

        let user_id = UserId::generate();
        let member_id = OrganizationMemberId::generate();
        accepts_user_id(user_id);
        accepts_organization_member_id(member_id);

        // Compile-time separation: neither `From<UserId> for OrganizationMemberId`
        // nor the reverse exists, so the following calls cannot compile:
        // accepts_organization_member_id(user_id);
        // accepts_user_id(member_id);
    }
}
