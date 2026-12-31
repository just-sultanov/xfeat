#![forbid(unsafe_code)]

//! System test suite contract checks and shared infrastructure.
//!
//! This crate hosts cross-process, multi-service and platform-specific system
//! suites. It currently carries Docker-free contract tests that keep the system
//! task scripts, the shared shell helper library and the Compose image pins
//! aligned with `xfeat-test-support`. Later suites add their Rust fixtures and
//! drivers here.

/// Returns whether a disposable-container marker permits touching container-global paths such as `/dev/log`.
pub fn lab_container_log_capture_allowed(docker_marker: bool, container_marker: bool) -> bool {
    docker_marker || container_marker
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    use xfeat_test_support::images::{ALL, KAFKA, POSTGRES, SEAWEEDFS, XTDB};
    use xfeat_test_support::{TestResult, test_error};

    use super::lab_container_log_capture_allowed;

    const FORBIDDEN_ENVIRONMENT_PREFIX: &str = concat!("XFEAT_", "XF");

    fn repository_root() -> TestResult<PathBuf> {
        let manifest_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let Some(workspace_directory) = manifest_directory.parent().and_then(Path::parent) else {
            return Err(test_error(format!(
                "failed to resolve workspace root from {}",
                manifest_directory.display()
            )));
        };
        if !workspace_directory.join("Cargo.toml").is_file() {
            return Err(test_error(format!(
                "workspace root {} does not contain Cargo.toml",
                workspace_directory.display()
            )));
        }
        Ok(workspace_directory.to_path_buf())
    }

    fn system_tasks_directory() -> TestResult<PathBuf> {
        let directory = repository_root()?
            .join("mise-tasks")
            .join("test")
            .join("system");
        if !directory.is_dir() {
            return Err(test_error(format!(
                "system task directory is missing: {}",
                directory.display()
            )));
        }
        Ok(directory)
    }

    fn read_file(path: &Path) -> TestResult<String> {
        fs::read_to_string(path)
            .map_err(|error| test_error(format!("failed to read {}: {error}", path.display())))
    }

    fn collect_files(directory: &Path, files: &mut Vec<PathBuf>) -> TestResult<()> {
        let entries = fs::read_dir(directory).map_err(|error| {
            test_error(format!(
                "failed to read directory {}: {error}",
                directory.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                test_error(format!(
                    "failed to read entry in {}: {error}",
                    directory.display()
                ))
            })?;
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

    fn parse_image_repository(reference: &str) -> TestResult<&str> {
        let Some((name_and_tag, digest)) = reference.split_once('@') else {
            return Err(test_error(format!(
                "image reference must include a sha256 digest: {reference}"
            )));
        };
        let Some(digest_hex) = digest.strip_prefix("sha256:") else {
            return Err(test_error(format!(
                "image reference digest must use sha256: {reference}"
            )));
        };
        if digest_hex.len() != 64
            || !digest_hex
                .chars()
                .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
        {
            return Err(test_error(format!(
                "image reference digest must be 64 lowercase hexadecimal characters: {reference}"
            )));
        }
        let Some(colon_index) = name_and_tag.rfind(':') else {
            return Err(test_error(format!(
                "image reference must include an explicit tag: {reference}"
            )));
        };
        if name_and_tag
            .rfind('/')
            .is_some_and(|slash_index| colon_index < slash_index)
        {
            return Err(test_error(format!(
                "image reference must include an explicit tag: {reference}"
            )));
        }
        let repository = &name_and_tag[..colon_index];
        let tag = &name_and_tag[colon_index + 1..];
        if repository.is_empty() || tag.is_empty() {
            return Err(test_error(format!(
                "image reference must include a repository and tag: {reference}"
            )));
        }
        if tag == "latest" {
            return Err(test_error(format!(
                "image reference must not use the latest tag: {reference}"
            )));
        }
        Ok(repository)
    }

    fn shared_image_references() -> TestResult<BTreeMap<&'static str, &'static str>> {
        let mut references = BTreeMap::new();
        for reference in ALL {
            let repository = parse_image_repository(reference)?;
            if references.insert(repository, reference).is_some() {
                return Err(test_error(format!(
                    "duplicate shared image repository in xfeat-test-support: {repository}"
                )));
            }
        }
        if references.is_empty() {
            return Err(test_error(
                "xfeat-test-support must expose at least one pinned shared image",
            ));
        }
        Ok(references)
    }

    fn validate_shared_image_mentions(line: &str, origin: &str) -> TestResult<()> {
        for reference in ALL {
            let repository = parse_image_repository(reference)?;
            if line.contains(repository) && !line.contains(reference) {
                return Err(test_error(format!(
                    "{origin}: shared image repository {repository} must appear as the exact pinned reference {reference}; found line: {line}"
                )));
            }
        }
        Ok(())
    }

    fn validate_task_script_headers(content: &str, origin: &str) -> TestResult<()> {
        let mut lines = content.lines();
        let Some(first_line) = lines.next() else {
            return Err(test_error(format!("{origin}: task script is empty")));
        };
        if first_line != "#!/usr/bin/env bash" {
            return Err(test_error(format!(
                "{origin}: task script must start with #!/usr/bin/env bash, found: {first_line}"
            )));
        }

        let mut has_description = false;
        let mut has_test_tag = false;
        for line in lines {
            if let Some(value) = line.strip_prefix("#MISE description=\"") {
                let Some(description_value) = value.strip_suffix('"') else {
                    return Err(test_error(format!(
                        "{origin}: malformed #MISE description metadata: {line}"
                    )));
                };
                if description_value.trim().is_empty() {
                    return Err(test_error(format!(
                        "{origin}: #MISE description must not be empty"
                    )));
                }
                has_description = true;
            }
            if line == "#MISE tags=[\"test\"]" {
                has_test_tag = true;
            }
        }

        if !has_description {
            return Err(test_error(format!(
                "{origin}: task script must declare #MISE description=\"...\""
            )));
        }
        if !has_test_tag {
            return Err(test_error(format!(
                "{origin}: task script must declare #MISE tags=[\"test\"]"
            )));
        }
        Ok(())
    }

    fn validate_no_forbidden_environment_contract(content: &str, origin: &str) -> TestResult<()> {
        for (index, line) in content.lines().enumerate() {
            if line.contains(FORBIDDEN_ENVIRONMENT_PREFIX) {
                return Err(test_error(format!(
                    "{origin}:{}: must not use a {FORBIDDEN_ENVIRONMENT_PREFIX}* caller environment contract: {line}",
                    index + 1
                )));
            }
        }
        Ok(())
    }

    fn is_compose_file_name(file_name: &str) -> bool {
        (file_name.ends_with(".yml") || file_name.ends_with(".yaml"))
            && file_name.contains("compose")
    }

    fn extract_compose_image(line: &str) -> Option<String> {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            return None;
        }
        let trimmed = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();
        let (raw_key, raw_value) = trimmed.split_once(':')?;
        let key = raw_key.trim();
        let key = if let Some(inner) = key
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            inner.trim()
        } else if let Some(inner) = key
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
        {
            inner.trim()
        } else {
            key
        };
        if key != "image" {
            return None;
        }
        let value = raw_value.trim();
        if value.is_empty() {
            return Some(String::new());
        }
        let extracted = if let Some(rest) = value.strip_prefix('"') {
            rest.split('"').next().unwrap_or(rest)
        } else if let Some(rest) = value.strip_prefix('\'') {
            rest.split('\'').next().unwrap_or(rest)
        } else {
            value.split_whitespace().next().unwrap_or(value)
        };
        Some(extracted.to_owned())
    }

    fn parse_system_image_mapping(content: &str) -> TestResult<BTreeMap<String, String>> {
        let mut in_function = false;
        let mut current_key: Option<String> = None;
        let mut mappings = BTreeMap::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if !in_function {
                if trimmed == "xfeat_system_image() {" {
                    in_function = true;
                }
                continue;
            }
            if line == "}" {
                in_function = false;
                break;
            }
            if trimmed == ";;" {
                current_key = None;
                continue;
            }
            if let Some(key) = trimmed.strip_suffix(')')
                && !key.is_empty()
                && key
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '_')
            {
                current_key = Some(key.to_owned());
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("printf '%s\\n' '") {
                let Some(reference) = rest.strip_suffix('\'') else {
                    return Err(test_error(format!(
                        "malformed xfeat_system_image printf line: {line}"
                    )));
                };
                let Some(key) = current_key.as_ref() else {
                    return Err(test_error(format!(
                        "xfeat_system_image reference has no case key: {line}"
                    )));
                };
                if mappings.insert(key.clone(), reference.to_owned()).is_some() {
                    return Err(test_error(format!(
                        "xfeat_system_image defines duplicate key: {key}"
                    )));
                }
            }
        }
        if in_function {
            return Err(test_error("xfeat_system_image function is not closed"));
        }
        if mappings.is_empty() {
            return Err(test_error(
                "xfeat_system_image function defines no image mappings",
            ));
        }
        Ok(mappings)
    }

    fn validate_system_image_mappings(mappings: &BTreeMap<String, String>) -> TestResult<()> {
        let expected = [
            ("postgres", POSTGRES),
            ("xtdb", XTDB),
            ("seaweedfs", SEAWEEDFS),
            ("kafka", KAFKA),
        ];
        let expected_keys: BTreeSet<&str> = expected.iter().map(|(key, _)| *key).collect();
        let actual_keys: BTreeSet<&str> = mappings.keys().map(String::as_str).collect();
        if actual_keys != expected_keys {
            return Err(test_error(format!(
                "xfeat_system_image defines keys {actual_keys:?}, expected {expected_keys:?}"
            )));
        }
        for (key, expected_reference) in expected {
            if !ALL.contains(&expected_reference) {
                return Err(test_error(format!(
                    "expected image reference for {key} must be part of images::ALL"
                )));
            }
            let Some(actual_reference) = mappings.get(key) else {
                return Err(test_error(format!(
                    "xfeat_system_image is missing key: {key}"
                )));
            };
            if actual_reference.as_str() != expected_reference {
                return Err(test_error(format!(
                    "xfeat_system_image key {key} maps to {actual_reference}, expected exact pinned reference {expected_reference}"
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn lab_container_log_capture_requires_disposable_container_marker() -> TestResult<()> {
        if lab_container_log_capture_allowed(false, false) {
            return Err(test_error(
                "missing container markers must deny /dev/log capture",
            ));
        }
        if !lab_container_log_capture_allowed(true, false)
            || !lab_container_log_capture_allowed(false, true)
        {
            return Err(test_error(
                "Docker or container marker must allow /dev/log capture",
            ));
        }
        Ok(())
    }

    #[test]
    fn helper_library_contains_every_pinned_shared_image_reference() -> TestResult<()> {
        let system_directory = system_tasks_directory()?;
        let library_path = system_directory.join("_lib.sh");
        let content = read_file(&library_path)?;
        for reference in ALL {
            if !content.contains(reference) {
                return Err(test_error(format!(
                    "{} must contain pinned image reference {reference}",
                    library_path.display()
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn system_task_lines_use_exact_pinned_shared_images() -> TestResult<()> {
        let system_directory = system_tasks_directory()?;
        let mut files = Vec::new();
        collect_files(&system_directory, &mut files)?;
        files.sort();
        if files.is_empty() {
            return Err(test_error(format!(
                "expected task files under {}",
                system_directory.display()
            )));
        }
        let library_path = system_directory.join("_lib.sh");
        if !files.contains(&library_path) {
            return Err(test_error(format!(
                "expected {} in system task scan",
                library_path.display()
            )));
        }
        for file in files {
            let content = read_file(&file)?;
            for (index, line) in content.lines().enumerate() {
                let origin = format!("{}:{}", file.display(), index + 1);
                validate_shared_image_mentions(line, &origin)?;
            }
        }
        Ok(())
    }

    #[test]
    fn compose_files_use_exact_digest_pinned_and_aligned_images() -> TestResult<()> {
        let repository_root = repository_root()?;
        let deploy_directory = repository_root.join("deploy");
        let mut candidates = Vec::new();
        collect_files(&deploy_directory, &mut candidates)?;
        let mut compose_files: Vec<PathBuf> = candidates
            .into_iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(is_compose_file_name)
            })
            .collect();
        compose_files.sort();

        let dev_compose = deploy_directory.join("docker-compose.dev.yml");
        if !compose_files.contains(&dev_compose) {
            return Err(test_error(format!(
                "expected {} in the matched Compose file set",
                dev_compose.display()
            )));
        }
        let non_compose = deploy_directory.join("xtdb").join("config.yaml");
        if !non_compose.is_file() {
            return Err(test_error(format!(
                "expected non-Compose fixture {} to exist",
                non_compose.display()
            )));
        }
        if compose_files.contains(&non_compose) {
            return Err(test_error(format!(
                "{} must not match the Compose image scan",
                non_compose.display()
            )));
        }

        let shared_images = shared_image_references()?;
        let mut found_shared_repositories = BTreeSet::new();
        let mut image_count = 0usize;

        for compose_file in &compose_files {
            let content = read_file(compose_file)?;
            for (index, line) in content.lines().enumerate() {
                let Some(image) = extract_compose_image(line) else {
                    continue;
                };
                let location = format!("{}:{}", compose_file.display(), index + 1);
                let repository = parse_image_repository(&image)
                    .map_err(|error| test_error(format!("{location}: {error}")))?;
                image_count += 1;
                if let Some(expected_reference) = shared_images.get(repository) {
                    if image != *expected_reference {
                        return Err(test_error(format!(
                            "{location}: shared image repository {repository} must use exact pinned reference {expected_reference}, found {image}"
                        )));
                    }
                    found_shared_repositories.insert(repository.to_owned());
                }
            }
        }

        if image_count == 0 {
            return Err(test_error(format!(
                "expected at least one image entry in matched Compose files: {compose_files:?}"
            )));
        }
        for (repository, reference) in shared_images {
            if !found_shared_repositories.contains(repository) {
                return Err(test_error(format!(
                    "expected a Compose image aligned with {reference} for shared image repository {repository}"
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn compose_image_extraction_accepts_tolerant_mapping_keys() -> TestResult<()> {
        let reference = ALL[0];
        let lines = [
            format!("    image: {reference}"),
            format!("    image : {reference}"),
            format!("    image : \"{reference}\""),
            format!("    \"image\": {reference}"),
            format!("    'image' : \"{reference}\" # comment"),
        ];
        for line in lines {
            let Some(extracted) = extract_compose_image(&line) else {
                return Err(test_error(format!(
                    "compose image mapping line must be recognized: {line}"
                )));
            };
            if extracted != reference {
                return Err(test_error(format!(
                    "compose image extraction returned {extracted} for line: {line}"
                )));
            }
        }
        if extract_compose_image("# image: ignored").is_some() {
            return Err(test_error("compose comment must not be read as an image"));
        }
        if extract_compose_image("    name: xfeat-dev").is_some() {
            return Err(test_error("non-image mapping key must be ignored"));
        }
        Ok(())
    }

    #[test]
    fn image_helper_maps_each_key_to_the_matching_shared_pin() -> TestResult<()> {
        let system_directory = system_tasks_directory()?;
        let library_path = system_directory.join("_lib.sh");
        let content = read_file(&library_path)?;
        let mappings = parse_system_image_mapping(&content)?;
        validate_system_image_mappings(&mappings)
    }

    #[test]
    fn image_mapping_validator_rejects_swapped_or_missing_keys() -> TestResult<()> {
        let mut valid = BTreeMap::new();
        valid.insert("postgres".to_owned(), POSTGRES.to_owned());
        valid.insert("xtdb".to_owned(), XTDB.to_owned());
        valid.insert("seaweedfs".to_owned(), SEAWEEDFS.to_owned());
        valid.insert("kafka".to_owned(), KAFKA.to_owned());
        validate_system_image_mappings(&valid)?;

        let mut swapped = valid.clone();
        swapped.insert("postgres".to_owned(), XTDB.to_owned());
        if validate_system_image_mappings(&swapped).is_ok() {
            return Err(test_error(
                "swapped postgres image mapping must be rejected",
            ));
        }

        let mut missing = valid.clone();
        missing.remove("kafka");
        if validate_system_image_mappings(&missing).is_ok() {
            return Err(test_error("missing image mapping key must be rejected"));
        }

        let mut extra = valid;
        extra.insert("unexpected".to_owned(), POSTGRES.to_owned());
        if validate_system_image_mappings(&extra).is_ok() {
            return Err(test_error("unexpected image mapping key must be rejected"));
        }
        Ok(())
    }

    #[test]
    fn image_reference_parser_rejects_unpinned_or_malformed_references() -> TestResult<()> {
        let reference = ALL[0];
        let Some((name_and_tag, digest)) = reference.split_once('@') else {
            return Err(test_error(
                "fixture reference from xfeat-test-support must include a digest",
            ));
        };
        let Some((repository, tag)) = name_and_tag.rsplit_once(':') else {
            return Err(test_error(
                "fixture reference from xfeat-test-support must include a tag",
            ));
        };
        if parse_image_repository(reference)? != repository {
            return Err(test_error(format!(
                "parser must derive repository {repository} from {reference}"
            )));
        }

        let tag_only = format!("{repository}:{tag}");
        let latest = format!("{repository}:latest@{digest}");
        let truncated_digest_value = format!("sha256:{}", "0".repeat(63));
        let truncated_digest = format!("{repository}:{tag}@{truncated_digest_value}");
        let uppercase_digest_value = format!("sha256:{}", "A".repeat(64));
        let uppercase_digest = format!("{repository}:{tag}@{uppercase_digest_value}");
        let missing_tag = format!("{repository}@{digest}");
        let registry_without_tag = format!("localhost:5000/{repository}@{digest}");
        for candidate in [
            tag_only.as_str(),
            latest.as_str(),
            truncated_digest.as_str(),
            uppercase_digest.as_str(),
            missing_tag.as_str(),
            registry_without_tag.as_str(),
        ] {
            if parse_image_repository(candidate).is_ok() {
                return Err(test_error(format!(
                    "parser must reject unpinned or malformed image reference: {candidate}"
                )));
            }
        }

        let wrong_digest_value = format!("sha256:{}", "0".repeat(64));
        let wrong_digest = format!("{repository}:{tag}@{wrong_digest_value}");
        if wrong_digest == reference {
            return Err(test_error(
                "synthetic drifted reference must differ from the real pin",
            ));
        }
        for offending in [wrong_digest.as_str(), tag_only.as_str(), latest.as_str()] {
            if validate_shared_image_mentions(offending, "synthetic script").is_ok() {
                return Err(test_error(format!(
                    "synthetic shared image line must be rejected: {offending}"
                )));
            }
        }
        validate_shared_image_mentions(&format!("  image: {reference}"), "synthetic valid script")?;

        if validate_shared_image_mentions("unrelated command", "synthetic script").is_err() {
            return Err(test_error(
                "lines without shared image references must be accepted",
            ));
        }
        Ok(())
    }

    #[test]
    fn system_task_layout_and_metadata_contract_holds() -> TestResult<()> {
        let system_directory = system_tasks_directory()?;
        for required in ["_default", "smoke", "_lib.sh"] {
            let path = system_directory.join(required);
            if !path.is_file() {
                return Err(test_error(format!(
                    "required system task file is missing: {}",
                    path.display()
                )));
            }
        }

        let mut files = Vec::new();
        collect_files(&system_directory, &mut files)?;
        files.sort();
        if files.is_empty() {
            return Err(test_error(format!(
                "expected task files under {}",
                system_directory.display()
            )));
        }

        let library_path = system_directory.join("_lib.sh");
        if !files.contains(&library_path) {
            return Err(test_error(format!(
                "expected {} in system task files",
                library_path.display()
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let library_mode = fs::metadata(&library_path)?.permissions().mode();
            if library_mode & 0o111 != 0 {
                return Err(test_error(format!(
                    "{} must be non-executable so mise does not expose it as a task",
                    library_path.display()
                )));
            }
            for task_path in &files {
                if task_path == &library_path {
                    continue;
                }
                let task_mode = fs::metadata(task_path)?.permissions().mode();
                if task_mode & 0o777 != 0o755 {
                    return Err(test_error(format!(
                        "{} must have executable mode 0755, found {:o}",
                        task_path.display(),
                        task_mode & 0o777
                    )));
                }
            }
        }

        let mut task_script_count = 0usize;
        for file in &files {
            let content = read_file(file)?;
            let origin = file.display().to_string();
            validate_no_forbidden_environment_contract(&content, &origin)?;
            if file == &library_path {
                if !content
                    .lines()
                    .any(|line| line == "# shellcheck shell=bash")
                {
                    return Err(test_error(format!(
                        "{origin}: helper library must declare # shellcheck shell=bash"
                    )));
                }
            } else {
                validate_task_script_headers(&content, &origin)?;
                task_script_count += 1;
            }
        }

        if task_script_count < 2 {
            return Err(test_error(format!(
                "expected at least the _default and smoke task scripts under {}; found {task_script_count}",
                system_directory.display()
            )));
        }
        Ok(())
    }

    #[test]
    fn task_layout_validator_rejects_malformed_headers_and_environment_contracts() -> TestResult<()>
    {
        let valid_script = "#!/usr/bin/env bash\n#MISE description=\"Example task\"\n#MISE tags=[\"test\"]\nset -euo pipefail\n";
        validate_task_script_headers(valid_script, "synthetic valid task")?;
        validate_no_forbidden_environment_contract(valid_script, "synthetic valid task")?;

        let malformed_scripts = [
            (
                "missing shebang",
                "#MISE description=\"Example task\"\n#MISE tags=[\"test\"]\n",
            ),
            (
                "wrong shebang",
                "#!/bin/sh\n#MISE description=\"Example task\"\n#MISE tags=[\"test\"]\n",
            ),
            (
                "missing description",
                "#!/usr/bin/env bash\n#MISE tags=[\"test\"]\n",
            ),
            (
                "empty description",
                "#!/usr/bin/env bash\n#MISE description=\"\"\n#MISE tags=[\"test\"]\n",
            ),
            (
                "missing test tag",
                "#!/usr/bin/env bash\n#MISE description=\"Example task\"\n",
            ),
            (
                "wrong tag",
                "#!/usr/bin/env bash\n#MISE description=\"Example task\"\n#MISE tags=[\"other\"]\n",
            ),
        ];
        for (label, content) in malformed_scripts {
            if validate_task_script_headers(content, label).is_ok() {
                return Err(test_error(format!(
                    "malformed task script must be rejected: {label}"
                )));
            }
        }

        let offending_contract =
            format!("export {FORBIDDEN_ENVIRONMENT_PREFIX}9_CONNECTION=placeholder\n");
        if validate_no_forbidden_environment_contract(&offending_contract, "synthetic contract")
            .is_ok()
        {
            return Err(test_error(
                "caller environment contract line must be rejected",
            ));
        }
        Ok(())
    }
}
