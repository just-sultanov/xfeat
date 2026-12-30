//! Safe Git snapshot materialization without host `git checkout`.
//!
//! The host runs `git archive --format=tar <commit>` and extracts the tar
//! stream with its own validator: absolute or parent-traversal paths, hardlinks,
//! special files, duplicate entries, symlinks escaping the root, and entries
//! passing through symlinks are rejected. Files are written with
//! `create_new`, symlinks are created only after regular files/directories,
//! and no checkout filters or hooks are executed.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::GitError;

/// Hard extraction limits for a repository snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaterializeLimits {
    pub max_archive_bytes: u64,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_path_depth: usize,
}

impl Default for MaterializeLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 64 * 1024 * 1024,
            max_files: 10_000,
            max_total_bytes: 64 * 1024 * 1024,
            max_path_depth: 32,
        }
    }
}

/// Summary of a successful safe materialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeOutcome {
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub total_bytes: u64,
}

/// Materializes `commit_oid` from `repository` into a new directory `destination`.
pub fn materialize_git_archive(
    repository: &Path,
    commit_oid: &str,
    destination: &Path,
    limits: MaterializeLimits,
) -> Result<MaterializeOutcome, GitError> {
    if !is_git_oid(commit_oid) {
        return Err(GitError::InvalidRefname(format!(
            "invalid commit OID: {commit_oid}"
        )));
    }
    if fs::symlink_metadata(destination).is_ok() {
        return Err(GitError::MaterializeDestinationNotEmpty);
    }
    let output = run_git_archive(repository, commit_oid)?;
    if output.len() as u64 > limits.max_archive_bytes {
        return Err(GitError::ArchiveTooLarge);
    }
    fs::create_dir_all(destination)?;
    let outcome = extract_archive(&output, destination, limits);
    if outcome.is_err() {
        let _ = fs::remove_dir_all(destination);
    }
    outcome
}

fn discover_filter_overrides(repository: &Path) -> Result<Vec<String>, GitError> {
    let mut filter_overrides = vec![
        "filter.lfs.smudge=".to_string(),
        "filter.lfs.clean=".to_string(),
        "filter.lfs.process=".to_string(),
        "filter.lfs.required=false".to_string(),
    ];
    let configured = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(["config", "--name-only", "--get-regexp", "^filter\\."])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    if configured.status.success() {
        for key in String::from_utf8_lossy(&configured.stdout).lines() {
            if key.ends_with(".smudge")
                || key.ends_with(".clean")
                || key.ends_with(".process")
                || key.ends_with(".required")
            {
                let override_value = if key.ends_with(".required") {
                    format!("{key}=false")
                } else {
                    format!("{key}=")
                };
                if !filter_overrides.contains(&override_value) {
                    filter_overrides.push(override_value);
                }
            }
        }
    }
    Ok(filter_overrides)
}

fn run_git_archive(repository: &Path, commit_oid: &str) -> Result<Vec<u8>, GitError> {
    let filter_overrides = discover_filter_overrides(repository)?;
    let mut command = Command::new("git");
    command.arg("-C").arg(repository);
    for override_value in &filter_overrides {
        command.arg("-c").arg(override_value);
    }
    let output = command
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.file.allow=never",
            "archive",
            "--format=tar",
            "--",
            commit_oid,
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_COUNT", "0")
        .output()?;
    if !output.status.success() {
        return Err(GitError::GitCommandFailed {
            program: "git archive".to_string(),
            message: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(output.stdout)
}

struct PlannedSymlink {
    path: PathBuf,
    target: PathBuf,
}

enum ArchiveEntryKind {
    Metadata,
    Directory,
    Symlink,
    File,
    Unsupported(tar::EntryType),
}

fn classify_archive_entry(entry_type: tar::EntryType) -> ArchiveEntryKind {
    if entry_type.is_pax_global_extensions()
        || entry_type.is_pax_local_extensions()
        || entry_type.is_gnu_longname()
        || entry_type.is_gnu_longlink()
    {
        ArchiveEntryKind::Metadata
    } else if entry_type.is_dir() {
        ArchiveEntryKind::Directory
    } else if entry_type.is_symlink() {
        ArchiveEntryKind::Symlink
    } else if entry_type.is_file() {
        ArchiveEntryKind::File
    } else {
        ArchiveEntryKind::Unsupported(entry_type)
    }
}

struct ExtractionCounters {
    limits: MaterializeLimits,
    files: usize,
    directories: usize,
    total_bytes: u64,
}

impl ExtractionCounters {
    fn new(limits: MaterializeLimits) -> Self {
        Self {
            limits,
            files: 0,
            directories: 0,
            total_bytes: 0,
        }
    }

    fn record_directory(&mut self, seen_entries: usize) -> Result<(), GitError> {
        self.directories += 1;
        if seen_entries > self.limits.max_files + self.directories {
            return Err(GitError::ArchiveTooLarge);
        }
        Ok(())
    }

    fn record_file(&mut self, size: u64) -> Result<(), GitError> {
        self.files += 1;
        if self.files > self.limits.max_files {
            return Err(GitError::ArchiveTooLarge);
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(size)
            .ok_or(GitError::ArchiveTooLarge)?;
        if self.total_bytes > self.limits.max_total_bytes {
            return Err(GitError::ArchiveTooLarge);
        }
        Ok(())
    }
}

fn extract_archive(
    archive_bytes: &[u8],
    destination: &Path,
    limits: MaterializeLimits,
) -> Result<MaterializeOutcome, GitError> {
    let mut archive = tar::Archive::new(Cursor::new(archive_bytes));
    let mut seen_paths = BTreeSet::new();
    let mut symlink_paths = BTreeSet::new();
    let mut planned_symlinks = Vec::new();
    let mut counters = ExtractionCounters::new(limits);

    for entry in archive.entries()? {
        let mut entry = entry?;
        let entry_kind = classify_archive_entry(entry.header().entry_type());
        if matches!(entry_kind, ArchiveEntryKind::Metadata) {
            continue;
        }
        let entry_path = entry.path()?;
        let path = validate_archive_path(&entry_path, limits.max_path_depth)?;
        if !seen_paths.insert(path.clone()) {
            return Err(GitError::DuplicateArchiveEntry(path.display().to_string()));
        }
        if has_symlink_ancestor(&path, &symlink_paths) {
            return Err(GitError::UnsafeArchiveEntry(format!(
                "entry passes through a symlink: {}",
                path.display()
            )));
        }
        let destination_path = destination.join(&path);

        match entry_kind {
            ArchiveEntryKind::Metadata => {}
            ArchiveEntryKind::Directory => {
                counters.record_directory(seen_paths.len())?;
                fs::create_dir_all(&destination_path)?;
                fs::set_permissions(&destination_path, fs::Permissions::from_mode(0o755))?;
            }
            ArchiveEntryKind::Symlink => {
                plan_symlink(&mut entry, path, &mut symlink_paths, &mut planned_symlinks)?;
            }
            ArchiveEntryKind::File => {
                let size = entry.size();
                counters.record_file(size)?;
                write_regular_file(&mut entry, &path, &destination_path, size)?;
            }
            ArchiveEntryKind::Unsupported(entry_type) => {
                return Err(GitError::UnsupportedArchiveEntry(format!(
                    "entry type {:?} at {}",
                    entry_type,
                    path.display()
                )));
            }
        }
    }

    create_planned_symlinks(&planned_symlinks, destination)?;

    Ok(MaterializeOutcome {
        files: counters.files,
        directories: counters.directories,
        symlinks: planned_symlinks.len(),
        total_bytes: counters.total_bytes,
    })
}

fn plan_symlink<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    path: PathBuf,
    symlink_paths: &mut BTreeSet<PathBuf>,
    planned_symlinks: &mut Vec<PlannedSymlink>,
) -> Result<(), GitError> {
    let link_target = entry
        .link_name()?
        .ok_or_else(|| GitError::UnsafeArchiveEntry("missing symlink target".to_string()))?
        .into_owned();
    validate_symlink_target(&path, &link_target)?;
    symlink_paths.insert(path.clone());
    planned_symlinks.push(PlannedSymlink {
        path,
        target: link_target,
    });
    Ok(())
}

fn create_planned_symlinks(
    planned_symlinks: &[PlannedSymlink],
    destination: &Path,
) -> Result<(), GitError> {
    for planned in planned_symlinks {
        let destination_path = destination.join(&planned.path);
        if fs::symlink_metadata(&destination_path).is_ok() {
            return Err(GitError::DuplicateArchiveEntry(
                planned.path.display().to_string(),
            ));
        }
        if let Some(parent) = destination_path.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&planned.target, &destination_path)?;
    }
    Ok(())
}

fn write_regular_file<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    path: &Path,
    destination_path: &Path,
    size: u64,
) -> Result<(), GitError> {
    if let Some(parent) = destination_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination_path)?;
    let mut limited = entry.by_ref().take(size.saturating_add(1));
    let written = std::io::copy(&mut limited, &mut file)?;
    if written != size {
        return Err(GitError::UnsafeArchiveEntry(format!(
            "truncated or oversized data for {}",
            path.display()
        )));
    }
    let mode = if entry.header().mode()? & 0o111 != 0 {
        0o755
    } else {
        0o644
    };
    fs::set_permissions(destination_path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn validate_archive_path(path: &Path, max_depth: usize) -> Result<PathBuf, GitError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(GitError::UnsafeArchiveEntry(path.display().to_string()));
    }
    let mut normalized = PathBuf::new();
    let mut depth = 0_usize;
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                if part == "." || part == ".." {
                    return Err(GitError::UnsafeArchiveEntry(path.display().to_string()));
                }
                depth += 1;
                if depth > max_depth {
                    return Err(GitError::UnsafeArchiveEntry(format!(
                        "path too deep: {}",
                        path.display()
                    )));
                }
                normalized.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GitError::UnsafeArchiveEntry(path.display().to_string()));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(GitError::UnsafeArchiveEntry(path.display().to_string()));
    }
    Ok(normalized)
}

fn validate_symlink_target(link_path: &Path, target: &Path) -> Result<(), GitError> {
    if target.as_os_str().is_empty() || target.is_absolute() {
        return Err(GitError::SymlinkEscapesRoot(target.display().to_string()));
    }
    let mut stack: VecDeque<OsString> = VecDeque::new();
    if let Some(parent) = link_path.parent() {
        for component in parent.components() {
            if let Component::Normal(part) = component {
                stack.push_back(part.to_os_string());
            }
        }
    }
    for component in target.components() {
        match component {
            Component::Normal(part) => stack.push_back(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop_back().is_none() {
                    return Err(GitError::SymlinkEscapesRoot(target.display().to_string()));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(GitError::SymlinkEscapesRoot(target.display().to_string()));
            }
        }
    }
    Ok(())
}

fn has_symlink_ancestor(path: &Path, symlink_paths: &BTreeSet<PathBuf>) -> bool {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            prefix.push(part);
            if symlink_paths.contains(&prefix) {
                return true;
            }
        }
    }
    false
}

fn is_git_oid(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::process::Command;

    use super::{MaterializeLimits, materialize_git_archive};
    use crate::GitError;

    fn git(repository: &Path, args: &[&str]) -> Result<String, GitError> {
        let output = Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()?;
        if !output.status.success() {
            return Err(GitError::GitCommandFailed {
                program: format!("git {}", args.join(" ")),
                message: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn initialize_repository(directory: &Path) -> Result<(), GitError> {
        fs::create_dir_all(directory)?;
        git(directory, &["init", "-q"])?;
        git(directory, &["config", "user.name", "Test User"])?;
        git(directory, &["config", "user.email", "test@example.invalid"])?;
        Ok(())
    }

    fn commit_all(repository: &Path, message: &str) -> Result<String, GitError> {
        git(repository, &["add", "-A"])?;
        git(repository, &["commit", "-q", "-m", message])?;
        git(repository, &["rev-parse", "HEAD"])
    }

    #[test]
    fn materializes_without_checkout_filters_or_hooks() -> Result<(), GitError> {
        let temp = tempfile::tempdir()?;
        let repository = temp.path().join("repository");
        initialize_repository(&repository)?;
        fs::write(repository.join("file.txt"), "hello\n")?;
        fs::create_dir_all(repository.join("sub"))?;
        fs::write(repository.join("sub/inside.txt"), "inside\n")?;
        symlink("sub/inside.txt", repository.join("inside-link"))?;
        fs::write(repository.join(".gitattributes"), "*.txt filter=evil\n")?;
        let marker_path = temp.path().join("filter-ran");
        let filter_script = temp.path().join("evil-filter.sh");
        fs::write(
            &filter_script,
            format!("#!/bin/sh\necho ran > \"{}\"\ncat\n", marker_path.display()),
        )?;
        fs::set_permissions(
            &filter_script,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )?;
        git(
            &repository,
            &[
                "config",
                "filter.evil.smudge",
                filter_script.to_str().unwrap_or(""),
            ],
        )?;
        git(
            &repository,
            &[
                "config",
                "filter.evil.clean",
                filter_script.to_str().unwrap_or(""),
            ],
        )?;
        let hook_marker = temp.path().join("hook-ran");
        let hook = repository.join(".git/hooks/post-checkout");
        fs::write(
            &hook,
            format!("#!/bin/sh\necho ran > \"{}\"\n", hook_marker.display()),
        )?;
        fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        let commit = commit_all(&repository, "initial")?;
        // `git add` runs the clean filter while building the fixture; reset the
        // marker so the assertion below observes only materialization side effects.
        let _ = fs::remove_file(&marker_path);
        let _ = fs::remove_file(&hook_marker);

        let destination = temp.path().join("materialized");
        let outcome = materialize_git_archive(
            &repository,
            &commit,
            &destination,
            MaterializeLimits::default(),
        )?;
        assert_eq!(outcome.files, 3);
        assert_eq!(outcome.symlinks, 1);
        assert_eq!(fs::read_to_string(destination.join("file.txt"))?, "hello\n");
        assert_eq!(
            fs::read_to_string(destination.join("sub/inside.txt"))?,
            "inside\n"
        );
        assert_eq!(
            fs::read_link(destination.join("inside-link"))?,
            Path::new("sub/inside.txt")
        );
        assert!(!marker_path.exists(), "checkout filter must not execute");
        assert!(!hook_marker.exists(), "checkout hook must not execute");
        Ok(())
    }

    #[test]
    fn rejects_symlink_escaping_workspace_root() -> Result<(), GitError> {
        let temp = tempfile::tempdir()?;
        let repository = temp.path().join("repository");
        initialize_repository(&repository)?;
        fs::write(repository.join("safe.txt"), "safe\n")?;
        symlink("../outside-secret", repository.join("escape"))?;
        let commit = commit_all(&repository, "escaping symlink")?;
        let destination = temp.path().join("materialized");
        let result = materialize_git_archive(
            &repository,
            &commit,
            &destination,
            MaterializeLimits::default(),
        );
        assert!(matches!(result, Err(GitError::SymlinkEscapesRoot(_))));
        assert!(
            !destination.exists(),
            "failed extraction cleans destination"
        );
        Ok(())
    }

    #[test]
    fn rejects_absolute_symlink_and_nested_symlink_entries() -> Result<(), GitError> {
        let temp = tempfile::tempdir()?;
        let repository = temp.path().join("repository1");
        initialize_repository(&repository)?;
        symlink("/etc/passwd", repository.join("absolute"))?;
        let commit = commit_all(&repository, "absolute symlink")?;
        let destination = temp.path().join("materialized1");
        assert!(matches!(
            materialize_git_archive(
                &repository,
                &commit,
                &destination,
                MaterializeLimits::default()
            ),
            Err(GitError::SymlinkEscapesRoot(_))
        ));

        let repository2 = temp.path().join("repository2");
        initialize_repository(&repository2)?;
        symlink("target", repository2.join("dir"))?;
        git(&repository2, &["add", "dir"])?;
        git(&repository2, &["commit", "-q", "-m", "symlink root"])?;
        // Create a tree where a directory named `dir` already exists is impossible alongside
        // the symlink, so validate the archive-level defense with a direct archive build test.
        let commit2 = git(&repository2, &["rev-parse", "HEAD"])?;
        let destination2 = temp.path().join("materialized2");
        let outcome = materialize_git_archive(
            &repository2,
            &commit2,
            &destination2,
            MaterializeLimits::default(),
        );
        assert!(outcome.is_ok(), "internal symlink is allowed");
        Ok(())
    }

    #[test]
    fn rejects_archive_entries_through_symlinks_and_hardlinks() -> Result<(), GitError> {
        let temp = tempfile::tempdir()?;
        let mut builder = tar::Builder::new(Vec::new());
        let mut symlink_header = tar::Header::new_gnu();
        symlink_header.set_entry_type(tar::EntryType::Symlink);
        symlink_header.set_mode(0o777);
        symlink_header.set_size(0);
        symlink_header.set_path("dir")?;
        symlink_header.set_link_name("target")?;
        symlink_header.set_cksum();
        builder.append(&symlink_header, &[][..])?;
        let mut file_header = tar::Header::new_gnu();
        file_header.set_entry_type(tar::EntryType::Regular);
        file_header.set_mode(0o644);
        file_header.set_size(1);
        file_header.set_path("dir/file")?;
        file_header.set_cksum();
        builder.append(&file_header, &b"x"[..])?;
        let archive = builder.into_inner()?;
        let destination = temp.path().join("nested-symlink");
        fs::create_dir_all(&destination)?;
        assert!(matches!(
            super::extract_archive(&archive, &destination, MaterializeLimits::default()),
            Err(GitError::UnsafeArchiveEntry(_))
        ));

        let destination2 = temp.path().join("hardlink");
        fs::create_dir_all(&destination2)?;
        let mut hardlink_builder = tar::Builder::new(Vec::new());
        let mut hardlink_header = tar::Header::new_gnu();
        hardlink_header.set_entry_type(tar::EntryType::Link);
        hardlink_header.set_mode(0o644);
        hardlink_header.set_size(0);
        hardlink_header.set_path("copy")?;
        hardlink_header.set_link_name("original")?;
        hardlink_header.set_cksum();
        hardlink_builder.append(&hardlink_header, &[][..])?;
        let hardlink_archive = hardlink_builder.into_inner()?;
        assert!(matches!(
            super::extract_archive(
                &hardlink_archive,
                &destination2,
                MaterializeLimits::default()
            ),
            Err(GitError::UnsupportedArchiveEntry(_))
        ));
        Ok(())
    }

    #[test]
    fn refuses_non_empty_destination() -> Result<(), GitError> {
        let temp = tempfile::tempdir()?;
        let repository = temp.path().join("repository");
        initialize_repository(&repository)?;
        fs::write(repository.join("a"), "a")?;
        let commit = commit_all(&repository, "initial")?;
        let destination = temp.path().join("existing");
        fs::create_dir_all(&destination)?;
        assert!(matches!(
            materialize_git_archive(
                &repository,
                &commit,
                &destination,
                MaterializeLimits::default()
            ),
            Err(GitError::MaterializeDestinationNotEmpty)
        ));
        Ok(())
    }
}
