use uuid::Uuid;

/// Returns the XTDB database name for an organization.
///
/// The full 128-bit UUID is kept to avoid collisions, with hyphens replaced by
/// underscores so the identifier can be used unquoted in SQL.
pub fn organization_database_name(organization_id: Uuid) -> String {
    format!(
        "organization_{}",
        organization_id.to_string().replace('-', "_")
    )
}

/// Returns the per-organization object-store prefix used in the shared XTDB
/// bucket. The hyphenated UUID is intentional: it matches the organization id
/// in paths and audit records.
pub fn organization_storage_prefix(organization_id: Uuid) -> String {
    format!("organizations/{organization_id}")
}

/// Returns the Kafka log topic for an organization database. The full UUID is
/// kept in the topic name so two UUIDv7 organizations can never collide.
pub fn organization_kafka_topic(organization_id: Uuid) -> String {
    format!("xtdb-organization-{organization_id}")
}

/// Returns the Kafka replica topic for an organization database.
pub fn organization_kafka_replica_topic(organization_id: Uuid) -> String {
    format!("{}-replica", organization_kafka_topic(organization_id))
}

/// Returns the per-organization `!Local` log path below the configured root.
pub fn organization_local_log_path(root: &str, organization_id: Uuid) -> String {
    organization_local_path(root, organization_id, "log")
}

/// Returns the per-organization `!Local` storage path below the configured root.
pub fn organization_local_storage_path(root: &str, organization_id: Uuid) -> String {
    organization_local_path(root, organization_id, "storage")
}

fn organization_local_path(root: &str, organization_id: Uuid, leaf: &str) -> String {
    format!(
        "{}/{}/{}",
        root.trim_end_matches('/'),
        organization_storage_prefix(organization_id),
        leaf
    )
}

/// Configuration for a per-organization XTDB database backed by Kafka log and
/// S3-compatible object storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaS3Config {
    /// Kafka cluster alias referenced by the XTDB log configuration.
    pub cluster_alias: String,
    /// Kafka log topic for the organization database.
    pub topic: String,
    /// Kafka replica topic for the organization database.
    pub replica_topic: String,
    /// Whether XTDB may create the Kafka topics automatically.
    pub auto_create_topic: bool,
    /// S3-compatible bucket holding database storage.
    pub bucket: String,
    /// Object-store prefix below the bucket for this organization.
    pub prefix: String,
    /// Remote storage alias referenced by the XTDB storage configuration.
    pub remote_alias: String,
    /// S3-compatible endpoint URL.
    pub endpoint: String,
    /// S3 region name.
    pub region: String,
    /// Whether to use path-style S3 bucket addressing.
    pub path_style_access_enabled: bool,
}

/// Configuration for a per-organization XTDB database using local `!Local`
/// log and storage paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalConfig {
    /// Local `!Local` log path.
    pub log_path: String,
    /// Local `!Local` storage path.
    pub storage_path: String,
}

/// Storage and log configuration for a per-organization secondary XTDB
/// database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecondaryDatabaseConfig {
    /// Kafka log with S3-compatible object storage.
    KafkaS3(KafkaS3Config),
    /// Local filesystem log and storage.
    Local(LocalConfig),
}

impl SecondaryDatabaseConfig {
    /// Serializes the secondary database configuration in the YAML dialect
    /// accepted by `ATTACH DATABASE ... WITH $$ ... $$`.
    pub fn to_yaml(&self) -> String {
        match self {
            Self::KafkaS3(config) => format!(
                concat!(
                    "log: !Kafka\n",
                    "  cluster: {}\n",
                    "  topic: {}\n",
                    "  replicaTopic: {}\n",
                    "  autoCreateTopic: {}\n",
                    "storage: !Remote\n",
                    "  objectStore: !S3\n",
                    "    bucket: {}\n",
                    "    prefix: {}\n",
                    "    remote: {}\n",
                    "    endpoint: {}\n",
                    "    region: {}\n",
                    "    pathStyleAccessEnabled: {}\n"
                ),
                yaml_string(&config.cluster_alias),
                yaml_string(&config.topic),
                yaml_string(&config.replica_topic),
                config.auto_create_topic,
                yaml_string(&config.bucket),
                yaml_string(&config.prefix),
                yaml_string(&config.remote_alias),
                yaml_string(&config.endpoint),
                yaml_string(&config.region),
                config.path_style_access_enabled,
            ),
            Self::Local(config) => format!(
                concat!(
                    "log: !Local\n",
                    "  path: {}\n",
                    "storage: !Local\n",
                    "  path: {}\n"
                ),
                yaml_string(&config.log_path),
                yaml_string(&config.storage_path),
            ),
        }
    }

    /// Builds the SQL statement that attaches a secondary database.
    ///
    /// The YAML body must not contain the `$$` dollar-quote delimiter; callers
    /// supply controlled paths, topics and prefixes, and this assertion guards
    /// against accidental delimiter injection in tests and callers.
    ///
    /// # Panics
    ///
    /// Panics if the serialized YAML contains the `$$` dollar-quote delimiter,
    /// since that would terminate the `ATTACH DATABASE ... WITH $$ ... $$`
    /// body early and allow delimiter injection.
    pub fn attach_database_sql(&self, database_name: &str) -> String {
        let yaml = self.to_yaml();
        assert!(
            !yaml.contains("$$"),
            "ATTACH DATABASE YAML must not contain the dollar-quote delimiter"
        );
        format!("ATTACH DATABASE {database_name} WITH $$\n{yaml}$$;")
    }
}

fn yaml_string(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_names_keep_full_uuid() {
        let organization_id =
            Uuid::parse_str("0193f1a0-0000-7000-8000-000000000001").unwrap_or(Uuid::nil());
        assert_eq!(
            organization_database_name(organization_id),
            "organization_0193f1a0_0000_7000_8000_000000000001"
        );
        assert_eq!(
            organization_storage_prefix(organization_id),
            "organizations/0193f1a0-0000-7000-8000-000000000001"
        );
    }

    #[test]
    fn kafka_s3_yaml_contains_per_organization_prefix() {
        let config = SecondaryDatabaseConfig::KafkaS3(KafkaS3Config {
            cluster_alias: "kafkaCluster".to_string(),
            topic: "xtdb-organization_a".to_string(),
            replica_topic: "xtdb-organization_a-replica".to_string(),
            auto_create_topic: true,
            bucket: "xfeat-xtdb".to_string(),
            prefix: "organizations/0193f1a0-0000-7000-8000-000000000001".to_string(),
            remote_alias: "s3Remote".to_string(),
            endpoint: "http://seaweedfs:8333".to_string(),
            region: "us-east-1".to_string(),
            path_style_access_enabled: true,
        });
        let yaml = config.to_yaml();
        assert!(yaml.contains("prefix: 'organizations/0193f1a0-0000-7000-8000-000000000001'"));
        assert!(yaml.contains("topic: 'xtdb-organization_a'"));
        let sql = config.attach_database_sql("organization_0193f1a0_0000_7000_8000_000000000001");
        assert!(
            sql.starts_with("ATTACH DATABASE organization_0193f1a0_0000_7000_8000_000000000001")
        );
    }

    #[test]
    fn local_yaml_contains_separate_paths() {
        let config = SecondaryDatabaseConfig::Local(LocalConfig {
            log_path: "/var/lib/xtdb/organization_a/log".to_string(),
            storage_path: "/var/lib/xtdb/organization_a/storage".to_string(),
        });
        let yaml = config.to_yaml();
        assert!(yaml.contains("log: !Local"));
        assert!(yaml.contains("storage: !Local"));
        assert!(yaml.contains("/var/lib/xtdb/organization_a/storage"));
    }
}
