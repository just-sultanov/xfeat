//! Single source of pinned container image references and digests.
//!
//! Every service image reference carries an exact tag plus a `sha256` digest.
//! No other file in this crate may duplicate these pins; later fixture modules
//! must consume these constants or [`generic_image`].

use std::str::FromStr;

use testcontainers::GenericImage;
use testcontainers::core::ImageReference;

use crate::TestResult;

/// Pinned PostgreSQL 19 image with the `pgvector` extension.
pub const POSTGRES: &str = "pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837";

/// Pinned XTDB 2.2.1 image.
pub const XTDB: &str = "ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c";

/// Pinned SeaweedFS 4.59 image.
pub const SEAWEEDFS: &str = "chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef";

/// Pinned Apache Kafka 4.4.0 image.
pub const KAFKA: &str =
    "apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f";

/// All pinned service image references.
pub const ALL: [&str; 4] = [POSTGRES, XTDB, SEAWEEDFS, KAFKA];

/// Parses a tag-plus-digest image reference into a [`GenericImage`].
///
/// Construction performs no Docker or network work; the container is only
/// resolved when a test starts it.
///
/// # Errors
///
/// Returns an error when `reference` is not a valid Docker image reference.
pub fn generic_image(reference: &str) -> TestResult<GenericImage> {
    let parsed = ImageReference::from_str(reference)?;
    Ok(GenericImage::from(parsed))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    use testcontainers::Image;
    use testcontainers::core::ImageSelection;

    use super::*;
    use crate::test_error;

    const EXPECTED_PINS: [(&str, &str, &str); 4] = [
        (
            "pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837",
            "pgvector/pgvector",
            "1.0.0-pg19",
        ),
        (
            "ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c",
            "ghcr.io/xtdb/xtdb-aws",
            "2.2.1",
        ),
        (
            "chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef",
            "chrislusf/seaweedfs",
            "4.59",
        ),
        (
            "apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f",
            "apache/kafka",
            "4.4.0",
        ),
    ];

    const REPOSITORY_NAMES: [&str; 4] = [
        "pgvector/pgvector",
        "ghcr.io/xtdb/xtdb-aws",
        "chrislusf/seaweedfs",
        "apache/kafka",
    ];

    #[test]
    fn constants_match_exact_pinned_references() {
        assert_eq!(POSTGRES, EXPECTED_PINS[0].0);
        assert_eq!(XTDB, EXPECTED_PINS[1].0);
        assert_eq!(SEAWEEDFS, EXPECTED_PINS[2].0);
        assert_eq!(KAFKA, EXPECTED_PINS[3].0);
        assert_eq!(
            ALL,
            [
                EXPECTED_PINS[0].0,
                EXPECTED_PINS[1].0,
                EXPECTED_PINS[2].0,
                EXPECTED_PINS[3].0,
            ]
        );
    }

    #[test]
    fn pinned_references_parse_tags_and_sha256_digests() -> TestResult<()> {
        for (reference, expected_name, expected_tag) in EXPECTED_PINS {
            let parsed = ImageReference::from_str(reference)?;
            assert_eq!(parsed.name(), expected_name);

            let ImageSelection::TagAndDigest { tag, digest } = parsed.selection() else {
                return Err(test_error(format!(
                    "{reference} must select an explicit tag and digest"
                )));
            };
            assert_eq!(tag, expected_tag);
            assert_ne!(tag, "latest");

            let Some(hex_digest) = digest.strip_prefix("sha256:") else {
                return Err(test_error(format!("{reference} must use a sha256 digest")));
            };
            assert_eq!(hex_digest.len(), 64);
            assert!(
                hex_digest
                    .chars()
                    .all(|character| character.is_ascii_digit()
                        || ('a'..='f').contains(&character)),
                "{reference} digest must be lowercase hexadecimal"
            );

            let image = generic_image(reference)?;
            assert_eq!(image.name(), expected_name);
            assert_eq!(&image.image_selection(), parsed.selection());
        }
        Ok(())
    }

    #[test]
    fn rejects_latest_tag_and_duplicate_references() -> TestResult<()> {
        let mut seen = BTreeSet::new();
        for reference in ALL {
            assert!(
                !reference.contains(":latest"),
                "{reference} must not use the latest tag"
            );
            if !seen.insert(reference) {
                return Err(test_error(format!(
                    "duplicate pinned image reference: {reference}"
                )));
            }
        }
        assert_eq!(seen.len(), EXPECTED_PINS.len());

        let untagged = ImageReference::from_str("pgvector/pgvector")?;
        assert_eq!(
            untagged.selection(),
            &ImageSelection::Tag("latest".to_owned())
        );
        assert!(generic_image("not a valid image reference").is_err());
        Ok(())
    }

    #[test]
    fn images_module_is_the_only_pin_source() -> TestResult<()> {
        let manifest_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let source_directory = manifest_directory.join("src");
        let images_path = source_directory.join("images.rs");

        let mut files = Vec::new();
        collect_files(&source_directory, &mut files)?;
        let tests_directory = manifest_directory.join("tests");
        if tests_directory.exists() {
            collect_files(&tests_directory, &mut files)?;
        }
        files.sort();

        assert!(
            files.contains(&images_path),
            "expected {} to exist",
            images_path.display()
        );
        assert!(files.len() >= 2, "expected crate sources beyond images.rs");

        for file in files {
            if file == images_path {
                continue;
            }
            let content = fs::read_to_string(&file).map_err(|error| {
                test_error(format!("failed to read {}: {error}", file.display()))
            })?;
            if content.contains("@sha256:") {
                return Err(test_error(format!(
                    "{} must not contain image digest pins",
                    file.display()
                )));
            }
            for repository_name in REPOSITORY_NAMES {
                if content.contains(repository_name) {
                    return Err(test_error(format!(
                        "{} must not contain image repository {repository_name}",
                        file.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn collect_files(directory: &Path, files: &mut Vec<PathBuf>) -> TestResult<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                collect_files(&path, files)?;
            } else if file_type.is_file() {
                files.push(path);
            }
        }
        Ok(())
    }
}
